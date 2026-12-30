package dbtest

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/nrf/internal/db"
)

func runHeartbeatTimerSuite(t *testing.T, store db.NrfDbOperation) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, store.DeleteAllNfProfiles(ctx))
	now := time.Now().UTC().Truncate(time.Second)
	for _, record := range []struct {
		id    string
		timer interface{}
		omit  bool
	}{
		{"array", []int{10, 20}, false},
		{"positive", 20, false},
		{"zero", 0, false},
		{"null", nil, false},
		{"string", "10", false},
		{"missing", nil, true},
	} {
		profile := db.Document{
			"nfInstanceId": record.id, "nfStatus": "REGISTERED",
			"lastHeartBeat": now.Add(-time.Minute).Format(time.RFC3339),
		}
		if !record.omit {
			profile["heartBeatTimer"] = record.timer
		}
		_, err := store.PutNfProfile(ctx, record.id, profile)
		require.NoError(t, err)
	}
	timers, err := store.ListNfHeartbeatTimers(ctx)
	require.NoError(t, err)
	raw, err := json.Marshal(timers)
	require.NoError(t, err)
	var normalized []interface{}
	require.NoError(t, json.Unmarshal(raw, &normalized))
	require.ElementsMatch(t, []interface{}{float64(10), float64(20), float64(0), nil, "10"}, normalized)
	q := db.NfSuspensionQuery{From: "REGISTERED", Timer: 10, Before: now, At: now}
	doc, err := store.ClaimStaleNfProfile(ctx, q)
	require.NoError(t, err)
	require.Equal(t, "array", doc["nfInstanceId"])
	q.Timer, q.IncludeUnusableTimer = 30, true
	var claimed []string
	for i := 0; i < 4; i++ {
		doc, err = store.ClaimStaleNfProfile(ctx, q)
		require.NoError(t, err)
		claimed = append(claimed, doc["nfInstanceId"].(string))
	}
	require.ElementsMatch(t, []string{"zero", "null", "string", "missing"}, claimed)
	_, err = store.ClaimStaleNfProfile(ctx, q)
	require.ErrorIs(t, err, db.ErrNotFound)
}
