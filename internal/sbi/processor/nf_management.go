package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"github.com/gin-gonic/gin"
	"github.com/mitchellh/mapstructure"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/nrf/internal/util"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/oauth"
	timedecode "github.com/free5gc/util/mapstruct"
)

// sweepBatchSize bounds one pass of either sweep; a larger backlog drains
// over the following ticks.
const sweepBatchSize = 256

// suspendableStatuses are the statuses a silent instance is suspended from. Only REGISTERED is
// discoverable, but an UNDISCOVERABLE instance that stops heart-beating is just as dead.
var suspendableStatuses = []string{
	string(models.Nrf_NFMgmt_NFStatus_REGISTERED),
	string(models.Nrf_NFMgmt_NFStatus_UNDISCOVERABLE),
}

// SuspendStaleNfProfiles suspends instances silent past their suspension deadline and notifies their
// subscribers. Each instance is held to its stored heartBeatTimer, the last one it was given: a new
// timer applies once a heart-beat response has carried it (TS 29.510 clause 5.2.2.3.2).
func (p *Processor) SuspendStaleNfProfiles(ctx context.Context, uptime time.Duration) {
	configured := factory.NrfConfig.GetHeartbeatTimer()
	factor := factory.NrfConfig.GetHeartbeatSuspendFactor()
	now := time.Now().UTC()

	// A profile without lastHeartBeat (an older NRF, a failed stamp) gets one full deadline from now.
	if err := p.Db().BackfillNfHeartbeats(ctx, now); err != nil {
		logger.NfmLog.Errorf("Backfill lastHeartBeat err: %+v", err)
	}

	stored, err := p.Db().ListNfHeartbeatTimers(ctx)
	if err != nil {
		logger.NfmLog.Errorf("Read stored heartBeatTimer err: %+v", err)
		return
	}

	// Claim the whole batch before notifying: discovery drops an instance at its claim, and must
	// not wait on another instance's subscribers.
	var suspended []models.Nrf_NFMgmt_NFProfile
	for _, timer := range heartBeatTimers(stored, configured) {
		deadline := time.Duration(timer * float64(factor) * float64(time.Second))
		if !suspendGraceElapsed(uptime, deadline) {
			continue
		}
		query := db.NfSuspensionQuery{
			Timer: timer, IncludeUnusableTimer: timer == float64(configured), Before: now.Add(-deadline), At: now,
		}
		for _, from := range suspendableStatuses {
			suspended = append(suspended,
				p.claimStaleNfProfiles(ctx, from, query, sweepBatchSize-len(suspended))...)
		}
	}

	forEachConcurrently(suspended, func(profile *models.Nrf_NFMgmt_NFProfile) {
		// A heart-beat that lifted the suspension meanwhile notified on its own; a SUSPENDED sent
		// now would land after its REGISTERED.
		if !p.stillSuspended(ctx, profile.NfInstanceId) {
			return
		}
		p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED, profile)
	})
}

// stillSuspended reports whether the instance is still SUSPENDED. A failed read counts as yes: the
// claim happened, so subscribers must hear of it.
func (p *Processor) stillSuspended(ctx context.Context, nfInstanceID string) bool {
	suspended, err := p.Db().IsNfProfileSuspended(ctx, nfInstanceID)
	return suspended || err != nil
}

// heartBeatTimers returns the configured timer, which also stands for profiles stored without a usable
// one, then the other positive timers among stored, Distinct values of any numeric type.
func heartBeatTimers(stored []interface{}, configured int) []float64 {
	timers := []float64{float64(configured)}
	for _, value := range stored {
		var timer float64
		switch v := value.(type) {
		case int32:
			timer = float64(v)
		case int64:
			timer = float64(v)
		case float64:
			timer = v
		}
		if timer > 0 && !slices.Contains(timers, timer) {
			timers = append(timers, timer)
		}
	}
	return timers
}

// suspendGraceElapsed holds the suspend sweep for one suspension deadline after startup: stamps
// predate the NRF outage, so live instances need that long to heart-beat in again.
func suspendGraceElapsed(uptime, deadline time.Duration) bool {
	return uptime >= deadline
}

// claimStaleNfProfiles suspends up to limit instances in status from that match stale.
// Each findOneAndUpdate claims one instance, so replicas sharing the database notify disjoint sets.
func (p *Processor) claimStaleNfProfiles(
	ctx context.Context, from string, query db.NfSuspensionQuery, limit int,
) []models.Nrf_NFMgmt_NFProfile {
	query.From = from
	var claimed []models.Nrf_NFMgmt_NFProfile
	for i := 0; i < limit; i++ {
		raw, err := p.Db().ClaimStaleNfProfile(ctx, query)
		if errors.Is(err, db.ErrNotFound) {
			break
		}
		if err != nil {
			logger.NfmLog.Errorf("Suspend stale NF profiles err: %+v", err)
			break
		}

		var nfProfiles []models.Nrf_NFMgmt_NFProfile
		if err = timedecode.Decode([]map[string]interface{}{raw}, &nfProfiles); err != nil || len(nfProfiles) == 0 {
			logger.NfmLog.Errorf("Suspended NF profile decode error: %+v", err)
			continue
		}
		logger.NfmLog.Infof("NF suspended, no heart-beat received: %v [%v]",
			nfProfiles[0].NfType, nfProfiles[0].NfInstanceId)
		claimed = append(claimed, nfProfiles[0])
	}
	return claimed
}

// sweepNotifyLimit bounds the instances a sweep notifies for at once, so an unreachable
// subscriber holds up only its own goroutine.
const sweepNotifyLimit = 16

// forEachConcurrently runs fn on every profile, at most sweepNotifyLimit at a time, and waits for all.
func forEachConcurrently(profiles []models.Nrf_NFMgmt_NFProfile, fn func(*models.Nrf_NFMgmt_NFProfile)) {
	slots := make(chan struct{}, sweepNotifyLimit)
	var wg sync.WaitGroup
	for i := range profiles {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() {
				// The sweeper's recover does not cover this goroutine.
				if r := recover(); r != nil {
					logger.NfmLog.Errorf("panic in sweep notification for %s: %v\n%s",
						profiles[i].NfInstanceId, r, debug.Stack())
				}
				<-slots
				wg.Done()
			}()
			fn(&profiles[i])
		}()
	}
	wg.Wait()
}

// notifySubscribers notifies every subscriber of the profile, logging failures so one unreachable
// target does not starve the rest. DEREGISTERED carries no profile.
func (p *Processor) notifySubscribers(
	event models.Nrf_NFMgmt_NotificationEventType,
	nfProfile *models.Nrf_NFMgmt_NFProfile,
) {
	payload := nfProfile
	if event == models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED {
		payload = nil
	}
	nfInstanceUri := nrf_context.GetNfInstanceURI(nfProfile.NfInstanceId)
	for _, target := range nrf_context.GetNotificationUri(context.Background(), p.Db(), nfProfile) {
		if pd := p.Consumer().SendNFStatusNotify(
			event, nfInstanceUri, target.Uri, payload); pd != nil {
			logger.NfmLog.Errorf("Notify %s failed: %+v", target.Uri, pd)
		}
	}
}

// DropStaleSuspendedNfProfiles deregisters instances SUSPENDED and silent for over dropDelay, so NFs
// restarting under fresh IDs leave nothing behind. A live one dropped re-registers on its next 404.
func (p *Processor) DropStaleSuspendedNfProfiles(ctx context.Context) {
	delay := factory.NrfConfig.GetHeartbeatDropDelay()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(delay) * time.Second)

	// SUSPENDED documents without suspendedAt (an older NRF, or an NF that suspended itself) start
	// their clock now, so they are dropped one full delay later, never on sight.
	if err := p.Db().BackfillNfSuspensions(ctx, now); err != nil {
		logger.NfmLog.Errorf("Backfill suspendedAt err: %+v", err)
	}

	var dropped []models.Nrf_NFMgmt_NFProfile
	for i := 0; i < sweepBatchSize; i++ {
		raw, err := p.Db().ClaimStaleSuspendedNfProfile(ctx, cutoff)
		if errors.Is(err, db.ErrNotFound) {
			break
		}
		if err != nil {
			logger.NfmLog.Errorf("Drop stale suspended NF profiles err: %+v", err)
			break
		}

		var nfProfiles []models.Nrf_NFMgmt_NFProfile
		if err = timedecode.Decode([]map[string]interface{}{raw}, &nfProfiles); err != nil || len(nfProfiles) == 0 {
			logger.NfmLog.Errorf("Dropped NF profile decode error: %+v", err)
			continue
		}
		logger.NfmLog.Infof("NF profile dropped, SUSPENDED since %v: %v [%v]",
			raw[nrf_context.SuspendedAtField], nfProfiles[0].NfType, nfProfiles[0].NfInstanceId)
		// Right after the delete, not after the batch's notifications: a re-registration landing later
		// keeps its own entry and certificate. Logged rather than propagated: no client waits on the sweep.
		if err = p.removeDeregisteredState(&nfProfiles[0]); err != nil {
			logger.NfmLog.Errorf("Drop urilist cleanup err: %+v", err)
		}
		dropped = append(dropped, nfProfiles[0])
	}

	forEachConcurrently(dropped, func(profile *models.Nrf_NFMgmt_NFProfile) {
		// An instance registered again meanwhile notified REGISTERED; a DEREGISTERED sent now would land
		// after it.
		if p.registeredAgain(ctx, profile.NfInstanceId) {
			return
		}
		p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED, profile)
	})
}

// registeredAgain reports whether a profile with the instance's ID exists again. A failed read counts as
// no: the drop happened, so subscribers must hear of it.
func (p *Processor) registeredAgain(ctx context.Context, nfInstanceID string) bool {
	exists, err := p.Db().NfProfileExists(ctx, nfInstanceID)
	return err == nil && exists
}

// cleanUpDeregistered removes what the NRF keeps beside a deleted profile, then notifies DEREGISTERED.
// Removing first keeps the window in which it can hit a re-registration short. Only the urilist error is
// returned: certificate and notification failures are logged.
func (p *Processor) cleanUpDeregistered(profile *models.Nrf_NFMgmt_NFProfile) error {
	err := p.removeDeregisteredState(profile)
	p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED, profile)
	return err
}

// removeDeregisteredState removes the urilist entry and, with OAuth, the certificate of a deleted profile.
// Only the urilist error is returned: a certificate failure is logged.
func (p *Processor) removeDeregisteredState(profile *models.Nrf_NFMgmt_NFProfile) error {
	pullErr := p.Db().RemoveUriFromList(
		context.Background(), string(profile.NfType), nrf_context.GetNfInstanceURI(profile.NfInstanceId),
	)
	if factory.NrfConfig.GetOAuth() {
		nfCertPath := oauth.GetNFCertPath(
			factory.NrfConfig.GetCertBasePath(), string(profile.NfType), profile.NfInstanceId)
		if removeErr := os.Remove(nfCertPath); removeErr != nil {
			logger.NfmLog.Warningf("Can not delete NFCertPem file: %v: %v", nfCertPath, removeErr)
		}
	}
	return pullErr
}

// recordHeartBeat stamps lastHeartBeat in fixed-width UTC RFC3339, so $lt order is time order. It also
// re-stamps heartBeatTimer: the 200 response hands it to the NF, and the sweep holds the NF to it from then on.
func (p *Processor) recordHeartBeat(nfInstanceID string) error {
	return p.Db().RecordNfHeartbeat(
		context.Background(), nfInstanceID, factory.NrfConfig.GetHeartbeatTimer(), time.Now().UTC(),
	)
}

type suspensionAction int

const (
	suspensionKeep suspensionAction = iota
	// suspensionClear drops the bookkeeping of an instance no longer SUSPENDED.
	suspensionClear
	// suspensionAdopt forgets suspendedFrom: the NF set SUSPENDED itself, so the suspension is now its own.
	suspensionAdopt
	// suspensionLift restores the status the sweep suspended from.
	suspensionLift
)

// suspensionActionAfter decides what an update means for the stored suspension. One that did not
// write nfStatus (statusWritten false) lifts only a suspension the NRF made, never one the NF chose.
func suspensionActionAfter(profile map[string]interface{}, statusWritten bool) suspensionAction {
	_, stamped := profile[nrf_context.SuspendedAtField]
	_, nrfMade := profile[nrf_context.SuspendedFromField].(string)
	if profile["nfStatus"] != string(models.Nrf_NFMgmt_NFStatus_SUSPENDED) {
		if stamped || nrfMade {
			return suspensionClear
		}
		return suspensionKeep
	}
	switch {
	case !nrfMade:
		return suspensionKeep
	case statusWritten:
		return suspensionAdopt
	default:
		return suspensionLift
	}
}

// settleSuspension applies action to the stored suspension and updates profile to match. Each
// write filters on the status it expects, so racing the sweep is safe in both orders. It reports
// whether the update took the instance out of SUSPENDED.
func (p *Processor) settleSuspension(
	nfInstanceID string, action suspensionAction, profile map[string]interface{},
) (bool, error) {
	ctx := context.Background()
	switch action {
	case suspensionClear:
		return p.Db().ClearNfSuspension(ctx, nfInstanceID)
	case suspensionAdopt:
		return false, p.Db().AdoptNfSuspension(ctx, nfInstanceID)
	case suspensionLift:
		from, _ := profile[nrf_context.SuspendedFromField].(string)
		lifted, err := p.Db().LiftNfSuspension(ctx, nfInstanceID, from)
		if err == nil && lifted {
			profile["nfStatus"] = from
			return true, nil
		}
		return false, err
	default:
		return false, nil
	}
}

func (p *Processor) HandleNFDeregisterRequest(c *gin.Context, nfInstanceId string) {
	logger.NfmLog.Infoln("Handle NFDeregisterRequest")

	problemDetails := p.NFDeregisterProcedure(c.Request.Context(), nfInstanceId)

	if problemDetails != nil {
		util.GinProblemJson(c, problemDetails)
	} else {
		c.Status(http.StatusNoContent)
	}
}

func (p *Processor) HandleGetNFInstanceRequest(c *gin.Context, nfInstanceId string) {
	logger.NfmLog.Infoln("Handle GetNFInstanceRequest")

	p.GetNFInstanceProcedure(c, nfInstanceId)
}

func (p *Processor) HandleNFRegisterRequest(c *gin.Context, nfProfile *models.Nrf_NFMgmt_NFProfile) {
	logger.NfmLog.Infoln("Handle NFRegisterRequest")

	p.NFRegisterProcedure(c, nfProfile)
}

func (p *Processor) HandleUpdateNFInstanceRequest(c *gin.Context, patchJSON []byte, nfInstanceID string) {
	logger.NfmLog.Infoln("Handle UpdateNFInstanceRequest")

	response, problemDetails := p.UpdateNFInstanceProcedure(c.Request.Context(), nfInstanceID, patchJSON)
	if problemDetails != nil {
		util.GinProblemJson(c, problemDetails)
		return
	}
	if response == nil {
		c.Status(http.StatusNoContent)
		return
	}
	c.JSON(http.StatusOK, response)
}

func (p *Processor) HandleGetNFInstancesRequest(c *gin.Context, nfType string, limit int) {
	logger.NfmLog.Infoln("Handle GetNFInstancesRequest")

	response, problemDetails := p.GetNFInstancesProcedure(c.Request.Context(), nfType, limit)
	if response != nil {
		logger.NfmLog.Traceln("GetNFInstances success")
		c.JSON(http.StatusOK, response)
		return
	} else if problemDetails != nil {
		logger.NfmLog.Traceln("GetNFInstances failed")
		util.GinProblemJson(c, problemDetails)
		return
	}
	problemDetails = &models.ProblemDetails{
		Status: http.StatusForbidden,
		Cause:  "UNSPECIFIED",
	}
	logger.NfmLog.Traceln("GetNFInstances failed")
	util.GinProblemJson(c, problemDetails)
}

func (p *Processor) HandleRemoveSubscriptionRequest(c *gin.Context, subscriptionID string) {
	logger.NfmLog.Infoln("Handle RemoveSubscription")

	p.RemoveSubscriptionProcedure(c.Request.Context(), subscriptionID)

	c.Status(http.StatusNoContent)
}

func (p *Processor) HandleUpdateSubscriptionRequest(
	c *gin.Context,
	subscriptionID string,
	patchJSON []byte,
) {
	logger.NfmLog.Infoln("Handle UpdateSubscription")

	response := p.UpdateSubscriptionProcedure(c.Request.Context(), subscriptionID, patchJSON)
	if response == nil {
		c.Status(http.StatusNoContent)
		return
	}
	c.JSON(http.StatusOK, response)
}

func (p *Processor) HandleCreateSubscriptionRequest(
	c *gin.Context,
	subscription models.Nrf_NFMgmt_SubscriptionData,
) {
	logger.NfmLog.Infoln("Handle CreateSubscriptionRequest")

	response, problemDetails := p.CreateSubscriptionProcedure(c.Request.Context(), subscription)
	if response != nil {
		logger.NfmLog.Traceln("CreateSubscription success")
		c.JSON(http.StatusCreated, response)
		return
	} else if problemDetails != nil {
		logger.NfmLog.Traceln("CreateSubscription failed")
		util.GinProblemJson(c, problemDetails)
		return
	}
	problemDetails = &models.ProblemDetails{
		Status: http.StatusForbidden,
		Cause:  "UNSPECIFIED",
	}
	logger.NfmLog.Traceln("CreateSubscription failed")
	util.GinProblemJson(c, problemDetails)
}

func (p *Processor) CreateSubscriptionProcedure(
	ctx context.Context,
	subscription models.Nrf_NFMgmt_SubscriptionData,
) (db.Document, *models.ProblemDetails) {
	subscriptionID, err := nrf_context.SetsubscriptionId()
	if err != nil {
		logger.NfmLog.Errorf("Unable to create subscription ID in CreateSubscriptionProcedure: %+v", err)
		return nil, &models.ProblemDetails{
			Status: http.StatusInternalServerError,
			Cause:  "CREATE_SUBSCRIPTION_ERROR",
		}
	}
	subscription.SubscriptionId = subscriptionID

	tmp, err := json.Marshal(subscription)
	if err != nil {
		logger.NfmLog.Errorln("Marshal error in CreateSubscriptionProcedure: ", err)
		return nil, &models.ProblemDetails{
			Status: http.StatusInternalServerError,
			Cause:  "CREATE_SUBSCRIPTION_ERROR",
		}
	}
	putData := db.Document{}
	err = json.Unmarshal(tmp, &putData)
	if err != nil {
		logger.NfmLog.Errorln("Unmarshal error in CreateSubscriptionProcedure: ", err)
		return nil, &models.ProblemDetails{
			Status: http.StatusInternalServerError,
			Cause:  "CREATE_SUBSCRIPTION_ERROR",
		}
	}

	// TODO: need to store Condition !
	err = p.Db().CreateSubscription(ctx, putData)
	if err != nil {
		if !errors.Is(err, db.ErrAlreadyExists) {
			logger.NfmLog.Errorf("CreateSubscriptionProcedure err: %+v", err)
		}
		problemDetails := &models.ProblemDetails{
			Status: http.StatusInternalServerError,
			Cause:  "CREATE_SUBSCRIPTION_ERROR",
		}
		return nil, problemDetails
	}
	return putData, nil
}

func (p *Processor) UpdateSubscriptionProcedure(
	ctx context.Context, subscriptionID string, patchJSON []byte,
) map[string]interface{} {
	response, err := p.Db().PatchSubscription(ctx, subscriptionID, patchJSON)
	if err != nil {
		return nil
	}
	return response
}

func (p *Processor) RemoveSubscriptionProcedure(ctx context.Context, subscriptionID string) {
	if err := p.Db().DeleteSubscription(ctx, subscriptionID); err != nil {
		logger.NfmLog.Errorf("RemoveSubscriptionProcedure err: %+v", err)
	}
}

func (p *Processor) GetNFInstancesProcedure(
	ctx context.Context, nfType string, limit int,
) (*nrf_context.UriList, *models.ProblemDetails) {
	ULs, err := p.Db().ListUriLists(ctx, nfType)
	if err != nil {
		logger.NfmLog.Errorf("GetNFInstancesProcedure err: %+v", err)
		problemDetail := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		return nil, problemDetail
	}
	logger.NfmLog.Infoln("ULs: ", ULs)
	rspUriList := &nrf_context.UriList{}
	for _, UL := range ULs {
		originalUL := &nrf_context.UriList{}
		if err = mapstructure.Decode(UL, originalUL); err != nil {
			logger.NfmLog.Errorf("Decode error in GetNFInstancesProcedure: %+v", err)
			problemDetail := &models.ProblemDetails{
				Title:  "System failure",
				Status: http.StatusInternalServerError,
				Detail: err.Error(),
				Cause:  "SYSTEM_FAILURE",
			}
			return nil, problemDetail
		}
		rspUriList.Link.Item = append(rspUriList.Link.Item, originalUL.Link.Item...)
		if nfType != "" && rspUriList.NfType == "" {
			rspUriList.NfType = originalUL.NfType
		}
	}

	nrf_context.NnrfUriListLimit(rspUriList, limit)
	return rspUriList, nil
}

func (p *Processor) NFDeregisterProcedure(ctx context.Context, nfInstanceID string) *models.ProblemDetails {
	nfProfilesRaw, err := p.Db().DeleteNfProfile(ctx, nfInstanceID)
	if errors.Is(err, db.ErrNotFound) {
		err = nil
	}
	if err != nil {
		logger.NfmLog.Errorf("NFDeregisterProcedure err: %+v", err)
		problemDetail := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		return problemDetail
	}
	// nfProfile data for response
	var nfProfiles []models.Nrf_NFMgmt_NFProfile
	if err = timedecode.Decode(nfProfilesRaw, &nfProfiles); err != nil {
		logger.NfmLog.Warnln("Time decode error: ", err)
		problemDetails := &models.ProblemDetails{
			Status: http.StatusInternalServerError,
			Cause:  "NOTIFICATION_ERROR",
			Detail: err.Error(),
		}
		return problemDetails
	}

	if len(nfProfiles) == 0 {
		logger.NfmLog.Warnf("NFProfile[%s] not found", nfInstanceID)
		problemDetails := &models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "RESOURCE_URI_STRUCTURE_NOT_FOUND",
			Detail: fmt.Sprintf("NFProfile[%s] not found", nfInstanceID),
		}
		return problemDetails
	}

	// The profile is already deleted: a dead subscriber must not skip the cleanup or fail the request.
	if err = p.cleanUpDeregistered(&nfProfiles[0]); err != nil {
		logger.NfmLog.Errorf("NFDeregisterProcedure err: %+v", err)
		problemDetail := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		return problemDetail
	}
	logger.NfmLog.Infof("NfDeregister Success: %v [%v]", nfProfiles[0].NfType, nfInstanceID)
	return nil
}

func nfProfileNotFound(nfInstanceID string) *models.ProblemDetails {
	return &models.ProblemDetails{
		Status: http.StatusNotFound,
		Cause:  "RESOURCE_URI_STRUCTURE_NOT_FOUND",
		Detail: fmt.Sprintf("NFProfile[%s] not found", nfInstanceID),
	}
}

func (p *Processor) UpdateNFInstanceProcedure(
	ctx context.Context,
	nfInstanceID string,
	patchJSON []byte,
) (map[string]interface{}, *models.ProblemDetails) {
	if err := validateNfProfilePatch(patchJSON); err != nil {
		logger.NfmLog.Warnf("Reject invalid NF profile patch: %v", err)
		return nil, patchRejection(err)
	}

	// read the original NF profile from MongoDB
	nf, err := p.Db().GetNfProfile(ctx, nfInstanceID)
	if errors.Is(err, db.ErrNotFound) {
		err = nil
	}
	if err != nil {
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure err: %+v", err)
		return nil, &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
	}
	if nf == nil {
		logger.NfmLog.Warnf("NFProfile[%s] not found", nfInstanceID)
		return nil, nfProfileNotFound(nfInstanceID)
	}

	// apply the JSON Patch to the original NF profile
	currentJSON, err := json.Marshal(nf)
	if err != nil {
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure err: %+v", err)
		return nil, &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
	}
	patch, err := jsonpatch.DecodePatch(patchJSON)
	if err != nil {
		return nil, &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
	}
	patchedJSON, err := patch.Apply(currentJSON)
	if err != nil {
		return nil, &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
	}

	// validate the patched NF profile
	var patchedProfile models.Nrf_NFMgmt_NFProfile
	if err = json.Unmarshal(patchedJSON, &patchedProfile); err != nil {
		return nil, &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
	}
	if err := validateNfProfileJSON(patchedJSON, &patchedProfile); err != nil {
		logger.NfmLog.Warnf("Reject invalid NF profile patch result: %v", err)
		return nil, &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
	}
	if err := checkPatchInvariants(currentJSON, patchedJSON); err != nil {
		logger.NfmLog.Warnf("Reject invalid NF profile patch result: %v", err)
		return nil, patchRejection(err)
	}

	// The NFUpdate is the heart-beat (TS 29.510 clause 5.2.2.3.2). Stamp it before the patch stores
	// REGISTERED, or a concurrent sweep could re-suspend the instance on its stale timestamp.
	if err = p.recordHeartBeat(nfInstanceID); err != nil {
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure record heart-beat err: %+v", err)
	}

	original := nf
	nf, err = p.Db().PatchNfProfile(ctx, nfInstanceID, patchJSON)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nfProfileNotFound(nfInstanceID)
	}
	if err != nil {
		var patchErr *db.PatchError
		if errors.As(err, &patchErr) {
			if _, getErr := p.Db().GetNfProfile(ctx, nfInstanceID); errors.Is(getErr, db.ErrNotFound) {
				return nil, nfProfileNotFound(nfInstanceID)
			}
			logger.NfmLog.Errorf("UpdateNFInstanceProcedure err: %+v", err)
			return nil, &models.ProblemDetails{
				Title: "Malformed request syntax", Status: http.StatusBadRequest, Detail: err.Error(),
			}
		}
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure err: %+v", err)
		return nil, &models.ProblemDetails{
			Title: "System failure", Status: http.StatusInternalServerError, Detail: err.Error(), Cause: "SYSTEM_FAILURE",
		}
	}
	// Any NFUpdate counts as a heart-beat: without the lift, a suspended instance that keeps sending
	// load-only updates would stay SUSPENDED forever.
	action := suspensionActionAfter(nf, nfStatusPatched(patchJSON))
	suspensionEnded, err := p.settleSuspension(nfInstanceID, action, nf)
	if err != nil {
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure settle suspension err: %+v", err)
	}

	nf = withoutBookkeeping(nf)

	nfProfilesRaw := []map[string]interface{}{
		nf,
	}

	var nfProfiles []models.Nrf_NFMgmt_NFProfile
	if err = timedecode.Decode(nfProfilesRaw, &nfProfiles); err != nil {
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure err: %+v", err)
		return nil, &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
	}

	if len(nfProfiles) == 0 {
		logger.NfmLog.Warnf("NFProfile[%s] not found", nfInstanceID)
		return nil, nfProfileNotFound(nfInstanceID)
	}

	// Most updates are plain heart-beats: notifying on each would flood every subscriber. original can
	// predate a sweep suspension that subscribers already heard (TS 29.510 clause 5.2.2.6.2).
	if suspensionEnded || profileChanged(original, nf) {
		p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED, &nfProfiles[0])
	}
	return nf, nil
}

// profileChanged reports whether an update changed what NFs can read. Comparing JSON makes a
// number the PATCH re-stored as a double equal to its int32 original.
func profileChanged(before, after map[string]interface{}) bool {
	beforeJSON, errBefore := json.Marshal(withoutBookkeeping(before))
	afterJSON, errAfter := json.Marshal(withoutBookkeeping(after))
	return errBefore != nil || errAfter != nil || !bytes.Equal(beforeJSON, afterJSON)
}

func withoutBookkeeping(profile map[string]interface{}) map[string]interface{} {
	exposed := maps.Clone(profile)
	for _, name := range bookkeepingFields {
		delete(exposed, name)
	}
	return exposed
}

// bookkeepingFields are the sweep's own fields, stored beside the profile and never shown to NFs.
var bookkeepingFields = []string{
	nrf_context.LastHeartBeatField, nrf_context.SuspendedAtField, nrf_context.SuspendedFromField,
}

// nrfOwnedFields cannot be written by an NF. heartBeatTimer is among them because NFs reset
// their ticker from the response, so patching it to 0 would self-suspend.
var nrfOwnedFields = append([]string{"nfInstanceId", "heartBeatTimer"}, bookkeepingFields...)

// nrfOwnedField returns the NRF-owned field a profile member names, in any letter case:
// encoding/json decodes a case variant into the same struct field.
func nrfOwnedField(member string) (string, bool) {
	for _, name := range nrfOwnedFields {
		if strings.EqualFold(member, name) {
			return name, true
		}
	}
	return "", false
}

// nrfOwnedFieldError names the NRF-owned field a patch tried to write.
type nrfOwnedFieldError string

func (name nrfOwnedFieldError) Error() string {
	if name == "nfInstanceId" {
		return "nfInstanceId is immutable and cannot be modified"
	}
	return fmt.Sprintf("%s is set by the NRF and cannot be modified", string(name))
}

// patchRejection answers a rejected NF profile patch: 403 MODIFICATION_NOT_ALLOWED for an NRF-owned
// field (3GPP TS 29.500 Table 5.2.7.2-1), 400 for anything else.
func patchRejection(err error) *models.ProblemDetails {
	var owned nrfOwnedFieldError
	if errors.As(err, &owned) {
		return &models.ProblemDetails{
			Title:  "Modification not allowed",
			Status: http.StatusForbidden,
			Detail: err.Error(),
			Cause:  "MODIFICATION_NOT_ALLOWED",
		}
	}
	return &models.ProblemDetails{
		Title:  "Malformed request syntax",
		Status: http.StatusBadRequest,
		Detail: err.Error(),
	}
}

func validateNfProfilePatch(patchJSON []byte) error {
	var operations []map[string]interface{}
	if err := json.Unmarshal(patchJSON, &operations); err != nil {
		return fmt.Errorf("invalid JSON Patch payload")
	}

	for _, operation := range operations {
		for _, member := range []string{"path", "from"} {
			pointer, ok := operation[member].(string)
			if !ok {
				continue
			}
			top, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(pointer), "/"), "/")
			if name, owned := nrfOwnedField(top); owned {
				return nrfOwnedFieldError(name)
			}
		}
	}

	return nil
}

// checkPatchInvariants rejects a patch result that changes an NRF-owned field. The pointer
// guards in validateNfProfilePatch miss whole-document ops (path "", RFC 6901 section 5).
func checkPatchInvariants(originalJSON, patchedJSON []byte) error {
	var original, patched map[string]interface{}
	if err := json.Unmarshal(originalJSON, &original); err != nil {
		return fmt.Errorf("invalid NF profile JSON: %w", err)
	}
	if err := json.Unmarshal(patchedJSON, &patched); err != nil {
		return fmt.Errorf("invalid NF profile JSON: %w", err)
	}

	for key := range patched {
		// An untouched variant stored earlier is tolerated so it cannot lock the instance out of heart-beats.
		if name, owned := nrfOwnedField(key); owned && key != name && !sameMember(original, patched, key) {
			return nrfOwnedFieldError(name)
		}
	}
	for _, name := range nrfOwnedFields {
		// A result may omit a bookkeeping field: the stored $set keeps it.
		_, present := patched[name]
		if (present || !slices.Contains(bookkeepingFields, name)) && !sameMember(original, patched, name) {
			return nrfOwnedFieldError(name)
		}
	}
	return nil
}

func sameMember(a, b map[string]interface{}, key string) bool {
	valueA, inA := a[key]
	valueB, inB := b[key]
	return inA == inB && reflect.DeepEqual(valueA, valueB)
}

// nfStatusPatched reports whether the patch writes nfStatus, the whole-document pointer "" included.
// Exact match on purpose: /NfStatus is a different key (RFC 6901 section 4).
func nfStatusPatched(patchJSON []byte) bool {
	var operations []struct {
		Op   string `json:"op"`
		Path string `json:"path"`
	}
	if err := json.Unmarshal(patchJSON, &operations); err != nil {
		return false
	}
	for _, operation := range operations {
		if operation.Op == "test" {
			// test asserts and never writes (RFC 6902 section 4.6).
			continue
		}
		switch operation.Path {
		case "", "/nfStatus":
			return true
		}
	}
	return false
}

func (p *Processor) GetNFInstanceProcedure(c *gin.Context, nfInstanceID string) {
	response, err := p.Db().GetNfProfile(c.Request.Context(), nfInstanceID)
	if errors.Is(err, db.ErrNotFound) {
		err = nil
	}
	if err != nil {
		logger.NfmLog.Errorf("GetNFInstanceProcedure err: %+v", err)
		return
	}

	if response == nil {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "Mongoapi not found",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}
	c.JSON(http.StatusOK, withoutBookkeeping(response))
}

func (p *Processor) NFRegisterProcedure(c *gin.Context, nfProfile *models.Nrf_NFMgmt_NFProfile) {
	ctx := c.Request.Context()
	logger.NfmLog.Traceln("[NRF] In NFRegisterProcedure")

	if err := validateRegistration(nfProfile); err != nil {
		problemDetails := &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
		util.GinProblemJson(c, problemDetails)
		return
	}

	if nfProfile.NfInstanceId == "" || nfProfile.NfType == "" || nfProfile.NfStatus == "" {
		problemDetails := &models.ProblemDetails{
			Title:  "Mandatory IE missing",
			Status: http.StatusBadRequest,
			Detail: "nfInstanceId, nfType and nfStatus are required",
			Cause:  "MANDATORY_IE_MISSING",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}

	var nf models.Nrf_NFMgmt_NFProfile

	err := nrf_context.NnrfNFManagementDataModel(&nf, nfProfile)
	if err != nil {
		problemDetails := &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
		util.GinProblemJson(c, problemDetails)
		return
	}

	if err := validateNfProfile(&nf); err != nil {
		problemDetails := &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
		util.GinProblemJson(c, problemDetails)
		return
	}

	// make location header
	locationHeaderValue := nrf_context.SetLocationHeader(ctx, p.Db(), nfProfile)
	// Marshal nf to bson
	tmp, err := json.Marshal(nf)
	if err != nil {
		logger.NfmLog.Errorln("Marshal error in NFRegisterProcedure: ", err)
		problemDetails := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}
	putData := db.Document{}
	err = json.Unmarshal(tmp, &putData)
	if err != nil {
		logger.NfmLog.Errorln("Unmarshal error in NFRegisterProcedure: ", err)
		problemDetails := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}
	// set db info
	nfInstanceId := nf.NfInstanceId

	// The heart-beat window opens in the write that stores the status, so no sweep sees one
	// without the other. putData stays the response body, without the bookkeeping field.
	stored := maps.Clone(putData)
	stored[nrf_context.LastHeartBeatField] = time.Now().UTC().Format(time.RFC3339)

	// Update NF Profile case
	existed, err := p.Db().PutNfProfile(ctx, nfInstanceId, stored)
	if err != nil {
		logger.NfmLog.Errorf("NFRegisterProcedure err: %+v", err)
		problemDetails := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}
	// $set keeps the suspension bookkeeping of a profile stored before this PUT.
	if existed {
		action := suspensionClear
		if nf.NfStatus == models.Nrf_NFMgmt_NFStatus_SUSPENDED {
			action = suspensionAdopt
		}
		// Registration notifies in every case below.
		if _, err = p.settleSuspension(nfInstanceId, action, nil); err != nil {
			logger.NfmLog.Errorf("NFRegisterProcedure settle suspension err: %+v", err)
		}
	}

	// The profile is stored: a dead subscriber must not fail the registration, or the NF retries forever.
	if existed {
		logger.NfmLog.Infoln("NFRegister NfProfile Update:", nfInstanceId)
		p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED, &nf)

		// Profiles outlive NRF restarts, so one can outlast its certificate, and without it every access
		// token request of the NF fails. Its re-registration is the moment to sign a new one.
		if factory.NrfConfig.GetOAuth() && nfCertMissing(string(nf.NfType), nfInstanceId) {
			if err = nrf_context.SignNFCert(string(nf.NfType), nfInstanceId); err != nil {
				logger.NfmLog.Warnln(err)
			}
		}

		c.Writer.Header().Add("Location", locationHeaderValue)
		c.JSON(http.StatusOK, putData)
		return
	} else { // Create NF Profile case
		logger.NfmLog.Infoln("Create NF Profile:", nfInstanceId)
		p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_REGISTERED, &nf)
		c.Writer.Header().Add("Location", locationHeaderValue)

		if factory.NrfConfig.GetOAuth() {
			// Generate NF's pubkey certificate with root certificate
			err = nrf_context.SignNFCert(string(nf.NfType), nfInstanceId)
			if err != nil {
				logger.NfmLog.Warnln(err)
			}
		}
		c.JSON(http.StatusCreated, putData)
		return
	}
}

func nfCertMissing(nfType, nfInstanceID string) bool {
	_, err := os.Stat(oauth.GetNFCertPath(factory.NrfConfig.GetCertBasePath(), nfType, nfInstanceID))
	return errors.Is(err, fs.ErrNotExist)
}
