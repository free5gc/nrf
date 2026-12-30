// Package dbtest defines the backend-independent NRF persistence contract.
package dbtest

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/openapi/models"
)

// RunSuite requires an empty, isolated database. It closes impl at the end.
// Every assertion uses NrfDbOperation; it never accesses a database driver.
func RunSuite(t *testing.T, impl db.NrfDbOperation) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(func() { require.NoError(t, impl.Close(ctx)) })

	t.Run("profile lifecycle and legacy merge semantics", func(t *testing.T) {
		_, err := impl.GetNfProfile(ctx, "missing")
		require.ErrorIs(t, err, db.ErrNotFound)
		_, err = impl.GetNfProfileByType(ctx, "MISSING")
		require.ErrorIs(t, err, db.ErrNotFound)
		err = impl.DeleteNfProfile(ctx, "missing")
		require.ErrorIs(t, err, db.ErrNotFound)

		profile := db.Document{"nfInstanceId": "profile-1", "nfType": "AMF", "nfStatus": "REGISTERED", "keep": "old"}
		existed, err := impl.PutNfProfile(ctx, "profile-1", profile)
		require.NoError(t, err)
		require.False(t, existed)
		existed, err = impl.PutNfProfile(ctx, "profile-1", db.Document{"nfStatus": "SUSPENDED"})
		require.NoError(t, err)
		require.True(t, existed)
		got, err := impl.GetNfProfile(ctx, "profile-1")
		require.NoError(t, err)
		require.Equal(t, "old", got["keep"])
		require.Equal(t, "SUSPENDED", got["nfStatus"])
		require.NotContains(t, got, "_id")
		byType, err := impl.GetNfProfileByType(ctx, "AMF")
		require.NoError(t, err)
		require.Equal(t, normalized(t, got), normalized(t, byType))

		patched, err := impl.PatchNfProfile(ctx, "profile-1", json.RawMessage(
			`[{"op":"replace","path":"/nfStatus","value":"REGISTERED"},{"op":"add","path":"/nullable","value":null}]`))
		require.NoError(t, err)
		require.Equal(t, "REGISTERED", patched["nfStatus"])
		require.Contains(t, patched, "nullable")
		require.Nil(t, patched["nullable"])
		patched, err = impl.PatchNfProfile(ctx, "profile-1", json.RawMessage(`[{"op":"remove","path":"/keep"}]`))
		require.NoError(t, err)
		// Phase one deliberately preserves the legacy $set behavior for remove.
		require.Equal(t, "old", patched["keep"])
		_, err = impl.PatchNfProfile(ctx, "profile-1", json.RawMessage(`[{"op":"remove","path":"/absent"}]`))
		var patchErr *db.PatchError
		require.ErrorAs(t, err, &patchErr)

		query := db.NfDiscoveryQuery{TargetNfType: []string{"AMF"}, RequesterNfType: []string{"SMF"}}
		found, err := impl.DiscoverNfProfiles(ctx, query)
		require.NoError(t, err)
		require.Len(t, found, 1)
		require.Equal(t, "profile-1", found[0]["nfInstanceId"])
		query.TargetNfType = []string{"AUSF"}
		found, err = impl.DiscoverNfProfiles(ctx, query)
		require.NoError(t, err)
		require.Empty(t, found)
		query.ExternalGroupIdentity = []string{"invalid"}
		_, err = impl.DiscoverNfProfiles(ctx, query)
		var queryErr *db.InvalidQueryError
		require.ErrorAs(t, err, &queryErr)

		ids, err := impl.ListNfInstanceIDs(ctx, "")
		require.NoError(t, err)
		require.Contains(t, ids, "profile-1")
		profiles, err := impl.GetNfProfilesByID(ctx, "profile-1")
		require.NoError(t, err)
		require.Len(t, profiles, 1)
		require.Equal(t, normalized(t, patched), normalized(t, profiles[0]))
		require.NoError(t, impl.DeleteNfProfile(ctx, "profile-1"))
		_, err = impl.GetNfProfile(ctx, "profile-1")
		require.ErrorIs(t, err, db.ErrNotFound)
	})

	t.Run("subscriptions reject duplicates without updating", func(t *testing.T) {
		sub := db.Document{"subscriptionId": "sub-1", "nfStatusNotificationUri": "http://original/notify"}
		require.NoError(t, impl.CreateSubscription(ctx, sub))
		err := impl.CreateSubscription(ctx, db.Document{
			"subscriptionId": "sub-1", "nfStatusNotificationUri": "http://changed/notify",
		})
		require.ErrorIs(t, err, db.ErrAlreadyExists)
		// Read via the public patch method; the failed duplicate must not have changed the URI.
		got, err := impl.PatchSubscription(ctx, "sub-1", json.RawMessage(`[]`))
		require.NoError(t, err)
		require.Equal(t, normalized(t, sub), normalized(t, got))
		got, err = impl.PatchSubscription(ctx, "sub-1", json.RawMessage(
			`[{"op":"replace","path":"/nfStatusNotificationUri","value":"http://patched/notify"}]`))
		require.NoError(t, err)
		require.Equal(t, "http://patched/notify", got["nfStatusNotificationUri"])
		_, err = impl.PatchSubscription(ctx, "sub-1", json.RawMessage(`not-json`))
		var patchErr *db.PatchError
		require.ErrorAs(t, err, &patchErr)
		require.NoError(t, impl.DeleteSubscription(ctx, "sub-1"))
		require.NoError(t, impl.DeleteSubscription(ctx, "sub-1"))
		_, err = impl.PatchSubscription(ctx, "sub-1", json.RawMessage(`[{"op":"replace","path":"/missing","value":1}]`))
		require.ErrorAs(t, err, &patchErr)
	})

	t.Run("all seven subscription matching conditions", func(t *testing.T) {
		guamiDoc := db.Document{"plmnId": db.Document{"mcc": "208", "mnc": "93"}, "amfId": "cafe00"}
		var guami models.Guami
		raw, err := json.Marshal(guamiDoc)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &guami))
		sub := db.Document{"subscriptionId": "match-sub", "subscrCond": db.Document{
			"nfType": "AMF", "nfInstanceId": "match-profile", "serviceName": "namf-comm",
			"amfSetId": "001", "amfRegionId": "ca", "guamiList": []interface{}{guamiDoc},
			"snssaiList": []interface{}{db.Document{"sst": float64(1), "sd": "010203"}},
			"nsiList":    []string{"nsi-1"}, "nfGroupId": "group-1",
		}}
		require.NoError(t, impl.CreateSubscription(ctx, sub))
		matches := []db.SubscriptionMatch{
			{Kind: db.MatchNfType, NfType: models.Nrf_NFMgmt_NFType_AMF},
			{Kind: db.MatchNfInstanceID, NfInstanceID: "match-profile"},
			{Kind: db.MatchService, ServiceNames: []models.Nrf_NFMgmt_ServiceName{models.Nrf_NFMgmt_ServiceName_NAMF_COMM}},
			{Kind: db.MatchAmf, AmfSetID: "001", AmfRegionID: "ca"},
			{Kind: db.MatchGuami, GuamiList: []models.Guami{guami}},
			{Kind: db.MatchNetworkSlice, Snssais: []models.ExtSnssai{{Sst: 1, Sd: "010203"}}, NsiList: []string{"nsi-1"}},
			{Kind: db.MatchNfGroup, NfType: models.Nrf_NFMgmt_NFType_AMF, NfGroupID: "group-1"},
		}
		for _, match := range matches {
			t.Run(string(match.Kind), func(t *testing.T) {
				got, findErr := impl.ListSubscriptionsByFilter(ctx, match)
				require.NoError(t, findErr)
				require.Len(t, got, 1)
				require.Equal(t, normalized(t, sub), normalized(t, got[0]))
			})
		}
		got, err := impl.ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{
			Kind: db.MatchNfInstanceID, NfInstanceID: "missing",
		})
		require.NoError(t, err)
		require.Empty(t, got)
		require.NoError(t, impl.DeleteSubscription(ctx, "match-sub"))
	})

	t.Run("GUAMI identity", func(t *testing.T) { runGuamiSuite(t, impl) })
	t.Run("heartbeat suspension lifecycle", func(t *testing.T) { runHeartbeatSuite(t, impl) })
	t.Run("legacy heartbeat timer values", func(t *testing.T) { runHeartbeatTimerSuite(t, impl) })
	t.Run("discovery conditions", func(t *testing.T) { runDiscoverySuite(t, impl) })

	t.Run("Drop only clears NF profiles", func(t *testing.T) {
		_, err := impl.PutNfProfile(ctx, "drop-profile", db.Document{"nfInstanceId": "drop-profile", "nfType": "AMF"})
		require.NoError(t, err)
		require.NoError(t, impl.CreateSubscription(ctx, db.Document{"subscriptionId": "surviving-sub"}))
		require.NoError(t, impl.DeleteAllNfProfiles(ctx))
		_, err = impl.GetNfProfile(ctx, "drop-profile")
		require.ErrorIs(t, err, db.ErrNotFound)
		_, err = impl.PatchSubscription(ctx, "surviving-sub", json.RawMessage(`[]`))
		require.NoError(t, err)
	})
}

func runHeartbeatSuite(t *testing.T, impl db.NrfDbOperation) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	stale := now.Add(-time.Minute)
	_, err := impl.PutNfProfile(ctx, "hb", db.Document{
		"nfInstanceId": "hb", "nfType": "AMF", "nfStatus": "REGISTERED", "heartBeatTimer": int32(10),
	})
	require.NoError(t, err)
	require.NoError(t, impl.BackfillNfHeartbeats(ctx, stale))
	profile, err := impl.GetNfProfile(ctx, "hb")
	require.NoError(t, err)
	require.Equal(t, stale.Format(time.RFC3339), profile["lastHeartBeat"])
	timers, err := impl.ListNfHeartbeatTimers(ctx)
	require.NoError(t, err)
	raw, err := json.Marshal(timers)
	require.NoError(t, err)
	var numericTimers []interface{}
	require.NoError(t, json.Unmarshal(raw, &numericTimers))
	require.Contains(t, numericTimers, float64(10))
	query := db.NfSuspensionQuery{
		From: "REGISTERED", Timer: 10, IncludeUnusableTimer: true,
		Before: now.Add(-20 * time.Second), At: now.Add(-10 * time.Second),
	}
	claimed, err := impl.ClaimStaleNfProfile(ctx, query)
	require.NoError(t, err)
	require.Equal(t, "SUSPENDED", claimed["nfStatus"])
	require.Equal(t, "REGISTERED", claimed["suspendedFrom"])
	_, err = impl.ClaimStaleNfProfile(ctx, query)
	require.ErrorIs(t, err, db.ErrNotFound, "a claimed profile cannot be claimed twice")
	suspended, err := impl.IsNfProfileSuspended(ctx, "hb")
	require.NoError(t, err)
	require.True(t, suspended)
	lifted, err := impl.LiftNfSuspension(ctx, "hb", "UNDISCOVERABLE")
	require.NoError(t, err)
	require.False(t, lifted, "a mismatched previous status must not lift the suspension")
	lifted, err = impl.LiftNfSuspension(ctx, "hb", "REGISTERED")
	require.NoError(t, err)
	require.True(t, lifted)
	_, err = impl.PutNfProfile(ctx, "hb", db.Document{"suspendedAt": "old", "suspendedFrom": "REGISTERED"})
	require.NoError(t, err)
	cleared, err := impl.ClearNfSuspension(ctx, "hb")
	require.NoError(t, err)
	require.True(t, cleared)
	profile, err = impl.GetNfProfile(ctx, "hb")
	require.NoError(t, err)
	require.NotContains(t, profile, "suspendedAt")
	require.NotContains(t, profile, "suspendedFrom")
	_, err = impl.PutNfProfile(ctx, "hb", db.Document{
		"nfStatus": "SUSPENDED", "suspendedFrom": "REGISTERED",
	})
	require.NoError(t, err)
	require.NoError(t, impl.AdoptNfSuspension(ctx, "hb"))
	require.NoError(t, impl.BackfillNfSuspensions(ctx, stale))
	require.NoError(t, impl.RecordNfHeartbeat(ctx, "hb", 10, now))
	profile, err = impl.GetNfProfile(ctx, "hb")
	require.NoError(t, err)
	require.NotContains(t, profile, "suspendedFrom")
	require.Equal(t, stale.Format(time.RFC3339), profile["suspendedAt"])
	_, err = impl.ClaimStaleSuspendedNfProfile(ctx, now.Add(-5*time.Second))
	require.ErrorIs(t, err, db.ErrNotFound, "a fresh heartbeat protects a suspended profile")
	require.NoError(t, impl.RecordNfHeartbeat(ctx, "hb", 10, stale))
	dropped, err := impl.ClaimStaleSuspendedNfProfile(ctx, now.Add(-5*time.Second))
	require.NoError(t, err)
	require.Equal(t, "hb", dropped["nfInstanceId"])
	exists, err := impl.NfProfileExists(ctx, "hb")
	require.NoError(t, err)
	require.False(t, exists)
	suspended, err = impl.IsNfProfileSuspended(ctx, "hb")
	require.NoError(t, err)
	require.False(t, suspended)
	_, err = impl.ClaimStaleSuspendedNfProfile(ctx, now)
	require.ErrorIs(t, err, db.ErrNotFound)
}

func normalized(t *testing.T, doc db.Document) db.Document {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var result db.Document
	require.NoError(t, json.Unmarshal(raw, &result))
	return result
}

func runGuamiSuite(t *testing.T, impl db.NrfDbOperation) {
	ctx := t.Context()
	guami := func(amf, mcc, nid string) models.Guami {
		return models.Guami{AmfId: amf, PlmnId: &models.PlmnIdNid{Mcc: mcc, Mnc: "93", Nid: nid}}
	}
	plain := guami("cafe00", "208", "")
	private := guami("cafe00", "208", "123456789ab")
	for id, list := range map[string][]models.Guami{
		"plain": {plain}, "private": {private},
		"split": {guami("cafe00", "209", ""), guami("cafe01", "208", "")},
	} {
		sub := db.Document{"subscriptionId": id, "subscrCond": db.Document{"guamiList": list}}
		require.NoError(t, impl.CreateSubscription(ctx, normalized(t, sub)))
	}
	for _, tc := range []struct {
		list []models.Guami
		want []string
	}{
		{[]models.Guami{plain}, []string{"plain"}},
		{[]models.Guami{private}, []string{"private"}},
		{[]models.Guami{private, plain}, []string{"plain", "private"}},
		{[]models.Guami{guami("cafe00", "208", "123456789ac")}, nil},
		{nil, nil},
	} {
		got, err := impl.ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{Kind: db.MatchGuami, GuamiList: tc.list})
		require.NoError(t, err)
		var ids []string
		for _, sub := range got {
			ids = append(ids, sub["subscriptionId"].(string))
		}
		require.ElementsMatch(t, tc.want, ids)
	}
	for _, id := range []string{"plain", "private", "split"} {
		require.NoError(t, impl.DeleteSubscription(ctx, id))
	}
}
