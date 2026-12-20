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
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/nrf/internal/util"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/oauth"
	timedecode "github.com/free5gc/util/mapstruct"
	"github.com/free5gc/util/mongoapi"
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

	coll := nrf_context.NfProfileCollection()

	// A profile without lastHeartBeat (an older NRF, a failed stamp) gets one full deadline from now.
	if _, err := coll.UpdateMany(ctx,
		bson.M{
			"nfStatus":                     bson.M{"$in": suspendableStatuses},
			nrf_context.LastHeartBeatField: bson.M{"$exists": false},
		},
		bson.M{"$set": bson.M{nrf_context.LastHeartBeatField: now.Format(time.RFC3339)}}); err != nil {
		logger.NfmLog.Errorf("Backfill lastHeartBeat err: %+v", err)
	}

	stored, err := coll.Distinct(ctx, "heartBeatTimer", bson.M{"nfStatus": bson.M{"$in": suspendableStatuses}})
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
		timerMatch := bson.A{bson.M{"heartBeatTimer": timer}}
		if timer == float64(configured) {
			// A profile stored by an older NRF may hold no usable timer: the configured one applies.
			timerMatch = append(timerMatch, bson.M{"heartBeatTimer": bson.M{"$not": bson.M{"$gt": 0}}})
		}
		stale := bson.M{
			nrf_context.LastHeartBeatField: bson.M{"$lt": now.Add(-deadline).Format(time.RFC3339)},
			"$or":                          timerMatch,
		}
		for _, from := range suspendableStatuses {
			suspended = append(suspended,
				claimStaleNfProfiles(ctx, coll, from, stale, now, sweepBatchSize-len(suspended))...)
		}
	}

	forEachConcurrently(suspended, func(profile *models.Nrf_NFMgmt_NFProfile) {
		// A heart-beat that lifted the suspension meanwhile notified on its own; a SUSPENDED sent
		// now would land after its REGISTERED.
		if !stillSuspended(ctx, coll, profile.NfInstanceId) {
			return
		}
		p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED, profile)
	})
}

// stillSuspended reports whether the instance is still SUSPENDED. A failed read counts as yes: the
// claim happened, so subscribers must hear of it.
func stillSuspended(ctx context.Context, coll *mongo.Collection, nfInstanceID string) bool {
	err := coll.FindOne(ctx, bson.M{
		"nfInstanceId": nfInstanceID,
		"nfStatus":     string(models.Nrf_NFMgmt_NFStatus_SUSPENDED),
	}).Err()
	return !errors.Is(err, mongo.ErrNoDocuments)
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
func claimStaleNfProfiles(ctx context.Context, coll *mongo.Collection, from string, stale bson.M, now time.Time,
	limit int,
) []models.Nrf_NFMgmt_NFProfile {
	filter := maps.Clone(stale)
	filter["nfStatus"] = from

	var claimed []models.Nrf_NFMgmt_NFProfile
	for i := 0; i < limit; i++ {
		var raw map[string]interface{}
		err := coll.FindOneAndUpdate(ctx,
			filter,
			// suspendedAt starts the drop clock, fresh at every transition as the filter skips SUSPENDED.
			// suspendedFrom marks the suspension as the NRF's, for a heart-beat to lift.
			bson.M{"$set": bson.M{
				"nfStatus":                     string(models.Nrf_NFMgmt_NFStatus_SUSPENDED),
				nrf_context.SuspendedAtField:   now.Format(time.RFC3339),
				nrf_context.SuspendedFromField: from,
			}},
			options.FindOneAndUpdate().SetReturnDocument(options.After),
		).Decode(&raw)
		if errors.Is(err, mongo.ErrNoDocuments) {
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
	p.sendNotifications(event, nfProfile, nrf_context.GetNotificationUri(nfProfile), nil)
}

func (p *Processor) notifyProfileChange(before, after *models.Nrf_NFMgmt_NFProfile) {
	targets := nrf_context.GetProfileChangeNotificationTargets(before, after)
	var removedChanges []models.ChangeItem
	for _, target := range targets {
		if target.ConditionEvent == models.Nrf_NFMgmt_ConditionEventType_REMOVED {
			removedChanges = notificationProfileChanges(before, after)
			break
		}
	}
	p.sendNotifications(models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED, after, targets, removedChanges)
}

func (p *Processor) sendNotifications(
	event models.Nrf_NFMgmt_NotificationEventType,
	nfProfile *models.Nrf_NFMgmt_NFProfile,
	targets []nrf_context.NotificationTarget,
	removedChanges []models.ChangeItem,
) {
	payload := nfProfile
	if event == models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED {
		payload = nil
	}
	nfInstanceUri := nrf_context.GetNfInstanceURI(nfProfile.NfInstanceId)
	for _, target := range targets {
		// R17 requires the full profile for NF_ADDED and prefers less information for NF_REMOVED.
		data := models.Nrf_NFMgmt_NotificationData{
			Event:               event,
			NfInstanceUri:       nfInstanceUri,
			NfProfile:           payload,
			ConditionEvent:      target.ConditionEvent,
			SubscriptionContext: &target.SubscriptionContext,
		}
		if target.ConditionEvent == models.Nrf_NFMgmt_ConditionEventType_REMOVED && len(removedChanges) > 0 {
			data.NfProfile = nil
			data.ProfileChanges = removedChanges
		}
		if pd := p.Consumer().SendNFStatusNotify(target.Uri, data); pd != nil {
			logger.NfmLog.Errorf("Notify %s failed: %+v", target.Uri, pd)
		}
	}
}

// notificationProfileChanges constructs compact ChangeItems for NF_REMOVED. Replacing
// whole top-level values also satisfies the R17 requirement to replace arrays as a whole.
// Return nil when a full profile is smaller or a diff cannot be constructed.
func notificationProfileChanges(before, after *models.Nrf_NFMgmt_NFProfile) []models.ChangeItem {
	beforeJSON, err := json.Marshal(before)
	if err != nil {
		return nil
	}
	afterJSON, err := json.Marshal(after)
	if err != nil {
		return nil
	}
	var old, updated map[string]json.RawMessage
	if json.Unmarshal(beforeJSON, &old) != nil || json.Unmarshal(afterJSON, &updated) != nil {
		return nil
	}
	keys := make(map[string]struct{}, len(old)+len(updated))
	for key := range old {
		keys[key] = struct{}{}
	}
	for key := range updated {
		keys[key] = struct{}{}
	}
	var changes []models.ChangeItem
	escape := strings.NewReplacer("~", "~0", "/", "~1")
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		previous, existed := old[key]
		current, present := updated[key]
		if bytes.Equal(previous, current) {
			continue
		}
		item := models.ChangeItem{Path: "/" + escape.Replace(key)}
		switch {
		case !present:
			item.Op = models.ChangeType_REMOVE
		case !existed:
			item.Op = models.ChangeType_ADD
			item.NewValue = current
		default:
			item.Op = models.ChangeType_REPLACE
			item.NewValue = current
		}
		changes = append(changes, item)
	}
	if diff, err := json.Marshal(changes); err != nil || len(diff) >= len(afterJSON) {
		return nil
	}
	return changes
}

// DropStaleSuspendedNfProfiles deregisters instances SUSPENDED and silent for over dropDelay, so NFs
// restarting under fresh IDs leave nothing behind. A live one dropped re-registers on its next 404.
func (p *Processor) DropStaleSuspendedNfProfiles(ctx context.Context) {
	delay := factory.NrfConfig.GetHeartbeatDropDelay()
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(delay) * time.Second).Format(time.RFC3339)

	coll := nrf_context.NfProfileCollection()

	// SUSPENDED documents without suspendedAt (an older NRF, or an NF that suspended itself) start
	// their clock now, so they are dropped one full delay later, never on sight.
	if _, err := coll.UpdateMany(ctx,
		bson.M{
			"nfStatus":                   string(models.Nrf_NFMgmt_NFStatus_SUSPENDED),
			nrf_context.SuspendedAtField: bson.M{"$exists": false},
		},
		bson.M{"$set": bson.M{nrf_context.SuspendedAtField: now.Format(time.RFC3339)}}); err != nil {
		logger.NfmLog.Errorf("Backfill suspendedAt err: %+v", err)
	}

	var dropped []models.Nrf_NFMgmt_NFProfile
	for i := 0; i < sweepBatchSize; i++ {
		var raw map[string]interface{}
		// The delete is the claim: with several replicas, subscribers hear DEREGISTERED once.
		err := coll.FindOneAndDelete(ctx, bson.M{
			"nfStatus":                   string(models.Nrf_NFMgmt_NFStatus_SUSPENDED),
			nrf_context.SuspendedAtField: bson.M{"$lt": cutoff},
			"$or": []bson.M{
				{nrf_context.LastHeartBeatField: bson.M{"$lt": cutoff}},
				{nrf_context.LastHeartBeatField: bson.M{"$exists": false}},
			},
		}).Decode(&raw)
		if errors.Is(err, mongo.ErrNoDocuments) {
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
		if err = removeDeregisteredState(&nfProfiles[0]); err != nil {
			logger.NfmLog.Errorf("Drop urilist cleanup err: %+v", err)
		}
		dropped = append(dropped, nfProfiles[0])
	}

	forEachConcurrently(dropped, func(profile *models.Nrf_NFMgmt_NFProfile) {
		// An instance registered again meanwhile notified REGISTERED; a DEREGISTERED sent now would land
		// after it.
		if registeredAgain(ctx, coll, profile.NfInstanceId) {
			return
		}
		p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED, profile)
	})
}

// registeredAgain reports whether a profile with the instance's ID exists again. A failed read counts as
// no: the drop happened, so subscribers must hear of it.
func registeredAgain(ctx context.Context, coll *mongo.Collection, nfInstanceID string) bool {
	return coll.FindOne(ctx, bson.M{"nfInstanceId": nfInstanceID}).Err() == nil
}

// cleanUpDeregistered removes what the NRF keeps beside a deleted profile, then notifies DEREGISTERED.
// Removing first keeps the window in which it can hit a re-registration short. Only the urilist error is
// returned: certificate and notification failures are logged.
func (p *Processor) cleanUpDeregistered(profile *models.Nrf_NFMgmt_NFProfile) error {
	err := removeDeregisteredState(profile)
	p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED, profile)
	return err
}

// removeDeregisteredState removes the urilist entry and, with OAuth, the certificate of a deleted profile.
// Only the urilist error is returned: a certificate failure is logged.
func removeDeregisteredState(profile *models.Nrf_NFMgmt_NFProfile) error {
	putData := bson.M{
		"_link.item": bson.M{"href": nrf_context.GetNfInstanceURI(profile.NfInstanceId)},
		"multi":      true,
	}
	pullErr := mongoapi.RestfulAPIPullOne("urilist", bson.M{"nfType": profile.NfType}, putData)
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
func recordHeartBeat(nfInstanceID string) error {
	_, err := nrf_context.NfProfileCollection().UpdateOne(context.Background(),
		bson.M{"nfInstanceId": nfInstanceID},
		bson.M{"$set": bson.M{
			nrf_context.LastHeartBeatField: time.Now().UTC().Format(time.RFC3339),
			"heartBeatTimer":               int32(factory.NrfConfig.GetHeartbeatTimer()),
		}})
	return err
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
func settleSuspension(nfInstanceID string, action suspensionAction, profile map[string]interface{}) (bool, error) {
	coll := nrf_context.NfProfileCollection()
	suspended := string(models.Nrf_NFMgmt_NFStatus_SUSPENDED)

	switch action {
	case suspensionClear:
		result, err := coll.UpdateOne(context.Background(),
			bson.M{"nfInstanceId": nfInstanceID, "nfStatus": bson.M{"$ne": suspended}},
			bson.M{"$unset": bson.M{nrf_context.SuspendedAtField: "", nrf_context.SuspendedFromField: ""}})
		return err == nil && result.ModifiedCount > 0, err
	case suspensionAdopt:
		_, err := coll.UpdateOne(context.Background(),
			bson.M{"nfInstanceId": nfInstanceID, "nfStatus": suspended},
			bson.M{"$unset": bson.M{nrf_context.SuspendedFromField: ""}})
		return false, err
	case suspensionLift:
		from, _ := profile[nrf_context.SuspendedFromField].(string)
		result, err := coll.UpdateOne(context.Background(),
			bson.M{"nfInstanceId": nfInstanceID, "nfStatus": suspended, nrf_context.SuspendedFromField: from},
			bson.M{
				"$set":   bson.M{"nfStatus": from},
				"$unset": bson.M{nrf_context.SuspendedAtField: "", nrf_context.SuspendedFromField: ""},
			})
		if err == nil && result.MatchedCount > 0 {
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

	problemDetails := p.NFDeregisterProcedure(nfInstanceId)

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

	response, problemDetails := p.UpdateNFInstanceProcedure(nfInstanceID, patchJSON)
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

	response, problemDetails := p.GetNFInstancesProcedure(nfType, limit)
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

	p.RemoveSubscriptionProcedure(subscriptionID)

	c.Status(http.StatusNoContent)
}

func (p *Processor) HandleUpdateSubscriptionRequest(
	c *gin.Context,
	subscriptionID string,
	patchJSON []byte,
) {
	logger.NfmLog.Infoln("Handle UpdateSubscription")

	response := p.UpdateSubscriptionProcedure(subscriptionID, patchJSON)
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

	response, problemDetails := p.CreateSubscriptionProcedure(subscription)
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
	subscription models.Nrf_NFMgmt_SubscriptionData,
) (bson.M, *models.ProblemDetails) {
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
	putData := bson.M{}
	err = json.Unmarshal(tmp, &putData)
	if err != nil {
		logger.NfmLog.Errorln("Unmarshal error in CreateSubscriptionProcedure: ", err)
		return nil, &models.ProblemDetails{
			Status: http.StatusInternalServerError,
			Cause:  "CREATE_SUBSCRIPTION_ERROR",
		}
	}

	// TODO: need to store Condition !
	existed, err := mongoapi.RestfulAPIPost("Subscriptions", bson.M{"subscriptionId": subscription.SubscriptionId},
		putData) // subscription id not exist before
	if err != nil || existed {
		if err != nil {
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

func (p *Processor) UpdateSubscriptionProcedure(subscriptionID string, patchJSON []byte) map[string]interface{} {
	collName := "Subscriptions"
	filter := bson.M{"subscriptionId": subscriptionID}

	if err := mongoapi.RestfulAPIJSONPatch(collName, filter, patchJSON); err != nil {
		return nil
	} else {
		if response, err1 := mongoapi.RestfulAPIGetOne(collName, filter); err1 == nil {
			return response
		}
		return nil
	}
}

func (p *Processor) RemoveSubscriptionProcedure(subscriptionID string) {
	collName := "Subscriptions"
	filter := bson.M{"subscriptionId": subscriptionID}

	if err := mongoapi.RestfulAPIDeleteMany(collName, filter); err != nil {
		logger.NfmLog.Errorf("RemoveSubscriptionProcedure err: %+v", err)
	}
}

func (p *Processor) GetNFInstancesProcedure(nfType string, limit int) (*nrf_context.UriList, *models.ProblemDetails) {
	collName := "urilist"
	filter := bson.M{"nfType": nfType}
	if nfType == "" {
		// if the query parameter is not present, do not filter by nfType
		filter = bson.M{}
	}

	ULs, err := mongoapi.RestfulAPIGetMany(collName, filter)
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

func (p *Processor) NFDeregisterProcedure(nfInstanceID string) *models.ProblemDetails {
	collName := nrf_context.NfProfileCollName
	filter := bson.M{"nfInstanceId": nfInstanceID}

	nfProfilesRaw, err := mongoapi.RestfulAPIGetMany(collName, filter)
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
	const dbWaitTime = time.Duration(500) * time.Millisecond
	time.Sleep(dbWaitTime)

	if err = mongoapi.RestfulAPIDeleteMany(collName, filter); err != nil {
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
	nfInstanceID string,
	patchJSON []byte,
) (map[string]interface{}, *models.ProblemDetails) {
	if err := validateNfProfilePatch(patchJSON); err != nil {
		logger.NfmLog.Warnf("Reject invalid NF profile patch: %v", err)
		return nil, patchRejection(err)
	}

	collName := nrf_context.NfProfileCollName
	filter := bson.M{"nfInstanceId": nfInstanceID}

	// read the original NF profile from MongoDB
	nf, err := mongoapi.RestfulAPIGetOne(collName, filter)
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

	var previousProfile models.Nrf_NFMgmt_NFProfile
	if err := json.Unmarshal(currentJSON, &previousProfile); err != nil {
		return nil, &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Cause:  "SYSTEM_FAILURE",
			Detail: err.Error(),
		}
	}

	// The NFUpdate is the heart-beat (TS 29.510 clause 5.2.2.3.2). Stamp it before the patch stores
	// REGISTERED, or a concurrent sweep could re-suspend the instance on its stale timestamp.
	if err = recordHeartBeat(nfInstanceID); err != nil {
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure record heart-beat err: %+v", err)
	}

	if err := storeProfilePatch(filter, currentJSON, patchedJSON, nfStatusPatched(patchJSON)); err != nil {
		// A profile deregistered since the first read fails the patch too; the NF must see 404.
		if current, getErr := mongoapi.RestfulAPIGetOne(collName, filter); getErr == nil && current == nil {
			logger.NfmLog.Warnf("NFProfile[%s] not found", nfInstanceID)
			return nil, nfProfileNotFound(nfInstanceID)
		}
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure err: %+v", err)
		return nil, &models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: err.Error(),
		}
	}
	original := nf
	nf, err = mongoapi.RestfulAPIGetOne(collName, filter)
	if err != nil {
		logger.NfmLog.Errorf("UpdateNFInstanceProcedure err: %+v", err)
		return nil, &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
	}
	// The instance can be deregistered between the writes above and this read.
	if nf == nil {
		logger.NfmLog.Warnf("NFProfile[%s] not found", nfInstanceID)
		return nil, nfProfileNotFound(nfInstanceID)
	}
	// Any NFUpdate counts as a heart-beat: without the lift, a suspended instance that keeps sending
	// load-only updates would stay SUSPENDED forever.
	action := suspensionActionAfter(nf, nfStatusPatched(patchJSON))
	suspensionEnded, err := settleSuspension(nfInstanceID, action, nf)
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
		p.notifyProfileChange(&previousProfile, &nfProfiles[0])
	}
	return nf, nil
}

// storeProfilePatch applies the validated patch as one MongoDB update. Explicitly unset
// removed top-level fields; $set alone would retain old group memberships. Never overwrite
// NRF-owned bookkeeping or unrelated fields from the earlier read.
func storeProfilePatch(filter bson.M, beforeJSON, afterJSON []byte, writeStatus bool) error {
	var before, after map[string]interface{}
	if err := json.Unmarshal(beforeJSON, &before); err != nil {
		return err
	}
	if err := json.Unmarshal(afterJSON, &after); err != nil {
		return err
	}
	set, unset := bson.M{}, bson.M{}
	for key, value := range after {
		if _, owned := nrfOwnedField(key); owned || key == "_id" {
			continue
		}
		if !sameMember(before, after, key) || (key == "nfStatus" && writeStatus) {
			set[key] = value
		}
	}
	for key := range before {
		if _, owned := nrfOwnedField(key); owned || key == "_id" {
			continue
		}
		if _, present := after[key]; !present {
			unset[key] = ""
		}
	}
	update := bson.M{}
	if len(set) > 0 {
		update["$set"] = set
	}
	if len(unset) > 0 {
		update["$unset"] = unset
	}
	if len(update) == 0 {
		return nil
	}
	_, err := nrf_context.NfProfileCollection().UpdateOne(context.Background(), filter, update)
	return err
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
	collName := nrf_context.NfProfileCollName
	filter := bson.M{"nfInstanceId": nfInstanceID}
	response, err := mongoapi.RestfulAPIGetOne(collName, filter)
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
	locationHeaderValue := nrf_context.SetLocationHeader(nfProfile)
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
	putData := bson.M{}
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
	filter := bson.M{"nfInstanceId": nfInstanceId}

	// The heart-beat window opens in the write that stores the status, so no sweep sees one
	// without the other. putData stays the response body, without the bookkeeping field.
	stored := maps.Clone(putData)
	stored[nrf_context.LastHeartBeatField] = time.Now().UTC().Format(time.RFC3339)

	// Capture the previous profile in the same write that stores the new one.
	// Omitted membership fields must not survive a replacement registration.
	var previousProfile models.Nrf_NFMgmt_NFProfile
	existed, err := storeRegistrationProfile(filter, stored, &previousProfile)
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
		if _, err = settleSuspension(nfInstanceId, action, nil); err != nil {
			logger.NfmLog.Errorf("NFRegisterProcedure settle suspension err: %+v", err)
		}
	}

	// The profile is stored: a dead subscriber must not fail the registration, or the NF retries forever.
	if existed {
		logger.NfmLog.Infoln("NFRegister NfProfile Update:", nfInstanceId)
		if previousProfile.NfInstanceId != "" {
			p.notifyProfileChange(&previousProfile, &nf)
		} else {
			p.notifySubscribers(models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED, &nf)
		}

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

// storeRegistrationProfile atomically upserts the supplied profile and returns the
// previous membership. Clear omitted fields involved in notification matching while
// retaining NRF suspension bookkeeping and the existing handling of other fields.
func storeRegistrationProfile(
	filter bson.M, stored bson.M, previous *models.Nrf_NFMgmt_NFProfile,
) (bool, error) {
	unset := bson.M{}
	for _, field := range []string{
		"udrInfo", "udrInfoList", "udmInfo", "udmInfoList", "ausfInfo", "ausfInfoList",
		"pcfInfo", "pcfInfoList", "chfInfo", "chfInfoList", "hssInfoList",
		"nfServices", "amfInfo", "sNssais", "nsiList",
	} {
		if _, present := stored[field]; !present {
			unset[field] = ""
		}
	}
	update := bson.M{"$set": stored}
	if len(unset) > 0 {
		update["$unset"] = unset
	}
	var old map[string]interface{}
	err := nrf_context.NfProfileCollection().FindOneAndUpdate(
		context.Background(), filter, update,
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.Before).
			SetProjection(bson.M{"_id": 0}),
	).Decode(&old)
	if errors.Is(err, mongo.ErrNoDocuments) {
		// An upsert with ReturnDocument Before has no previous document.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err = timedecode.Decode(old, previous); err != nil {
		// The profile has already been stored; keep registration successful even
		// if a legacy document cannot be decoded. Avoid false membership events.
		logger.NfmLog.Errorf("Decode previous registration profile: %+v", err)
		*previous = models.Nrf_NFMgmt_NFProfile{}
	}
	return true, nil
}

func nfCertMissing(nfType, nfInstanceID string) bool {
	_, err := os.Stat(oauth.GetNFCertPath(factory.NrfConfig.GetCertBasePath(), nfType, nfInstanceID))
	return errors.Is(err, fs.ErrNotExist)
}
