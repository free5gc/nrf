package postgresql

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/db/dbtest"
	"github.com/free5gc/nrf/pkg/factory"
)

// Each test owns a random schema, never tables in an existing NRF installation.
func testStore(t *testing.T) (*nrfPostgres, *factory.PostgresqlConfig) {
	t.Helper()
	raw := os.Getenv("POSTGRESQL_URL")
	if raw == "" {
		t.Skip("POSTGRESQL_URL is not set; PostgreSQL integration tests require an isolated test instance")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, raw)
	require.NoError(t, err)
	name := "nrf_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+identifier)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, cleanupErr := admin.Exec(ctx, "DROP SCHEMA "+identifier+" CASCADE")
		admin.Close()
		require.NoError(t, cleanupErr)
	})
	u, err := url.Parse(raw)
	require.NoError(t, err)
	params := u.Query()
	params.Set("search_path", name)
	u.RawQuery = params.Encode()
	cfg := &factory.PostgresqlConfig{Url: u.String()}
	impl, err := NewNrf(ctx, cfg)
	require.NoError(t, err)
	n := impl.(*nrfPostgres)
	t.Cleanup(func() { require.NoError(t, n.Close(ctx)) })
	return n, cfg
}

func TestPostgresqlContract(t *testing.T) {
	n, _ := testStore(t)
	dbtest.RunSuite(t, n)
}

func TestIndependentPoolsAndPersistence(t *testing.T) {
	n, cfg := testStore(t)
	ctx := context.Background()
	_, err := n.PutNfProfile(ctx, "saved", db.Document{"nfType": "AMF", "unknown": map[string]interface{}{"nested": true}})
	require.NoError(t, err)
	require.NoError(t, n.Close(ctx))
	reopened, err := NewNrf(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close(ctx)) })
	doc, err := reopened.GetNfProfile(ctx, "saved")
	require.NoError(t, err)
	require.Equal(t, "AMF", doc["nfType"])
	require.Equal(t, map[string]interface{}{"nested": true}, doc["unknown"])
	other, _ := testStore(t)
	_, err = other.GetNfProfile(ctx, "saved")
	require.ErrorIs(t, err, db.ErrNotFound)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = reopened.GetNfProfile(cancelled, "saved")
	require.ErrorIs(t, err, context.Canceled)
	_, err = NewNrf(cancelled, cfg)
	require.ErrorIs(t, err, context.Canceled)
}

func TestAtomicConcurrentOperations(t *testing.T) {
	n, _ := testStore(t)
	ctx := context.Background()
	const workers = 16
	run := func(work func(int) error) {
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) { defer wg.Done(); errs <- work(i) }(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
	}
	var inserts atomic.Int32
	run(func(i int) error {
		existed, err := n.PutNfProfile(ctx, "shared", db.Document{fmt.Sprintf("field%d", i): i})
		if err == nil && !existed {
			inserts.Add(1)
		}
		return err
	})
	require.EqualValues(t, 1, inserts.Load())
	doc, err := n.GetNfProfile(ctx, "shared")
	require.NoError(t, err)
	for i := 0; i < workers; i++ {
		require.Equal(t, float64(i), doc[fmt.Sprintf("field%d", i)])
	}
	var subscriptions atomic.Int32
	run(func(i int) error {
		err := n.CreateSubscription(ctx, db.Document{"subscriptionId": "shared", "winner": i})
		if err == nil {
			subscriptions.Add(1)
			return nil
		}
		if errors.Is(err, db.ErrAlreadyExists) {
			return nil
		}
		return err
	})
	require.EqualValues(t, 1, subscriptions.Load())
	now := time.Now().UTC().Truncate(time.Second)
	_, err = n.PutNfProfile(ctx, "stale", db.Document{
		"nfStatus": "REGISTERED", "heartBeatTimer": 10, "lastHeartBeat": now.Add(-time.Minute).Format(time.RFC3339),
	})
	require.NoError(t, err)
	var claims atomic.Int32
	run(func(i int) error {
		_, claimErr := n.ClaimStaleNfProfile(ctx, db.NfSuspensionQuery{
			From: "REGISTERED", Timer: 10, Before: now, At: now.Add(-time.Second),
		})
		if claimErr == nil {
			claims.Add(1)
			return nil
		}
		if errors.Is(claimErr, db.ErrNotFound) {
			return nil
		}
		return claimErr
	})
	require.EqualValues(t, 1, claims.Load())
	claims.Store(0)
	run(func(i int) error {
		_, claimErr := n.ClaimStaleSuspendedNfProfile(ctx, now)
		if claimErr == nil {
			claims.Add(1)
			return nil
		}
		if errors.Is(claimErr, db.ErrNotFound) {
			return nil
		}
		return claimErr
	})
	require.EqualValues(t, 1, claims.Load())
}

func TestConfigurationRequired(t *testing.T) {
	for _, cfg := range []*factory.PostgresqlConfig{nil, {}, {Url: "mongodb://localhost/test"}} {
		_, err := NewNrf(context.Background(), cfg)
		require.Error(t, err)
	}
}

func TestProfileSelectionSurvivesHeartbeatAndMigration(t *testing.T) {
	n, _ := testStore(t)
	ctx := t.Context()
	// Simulate the previous schema in this test's private database namespace.
	_, err := n.pool.Exec(ctx, "ALTER TABLE nrf_profiles DROP COLUMN seq")
	require.NoError(t, err)
	_, err = n.PutNfProfile(ctx, "z-first",
		db.Document{"nfType": "UDM", "nfServices": []db.Document{{"serviceName": "nudm-uecm"}}})
	require.NoError(t, err)
	require.NoError(t, n.initialize(ctx))
	_, err = n.PutNfProfile(ctx, "a-next",
		db.Document{"nfType": "UDM", "nfServices": []db.Document{{"serviceName": "nudm-sdm"}}})
	require.NoError(t, err)
	require.NoError(t, n.initialize(ctx))
	for i := range 100 {
		id := []string{"z-first", "a-next"}[i%2]
		require.NoError(t, n.RecordNfHeartbeat(ctx, id, 10, time.Now()))
		profile, getErr := n.GetNfProfileByType(ctx, "UDM")
		require.NoError(t, getErr)
		require.Equal(t, "z-first", profile["nfInstanceId"])
		require.NotContains(t, profile, "seq")
	}
	require.NoError(t, n.DeleteNfProfile(ctx, "z-first"))
	profile, err := n.GetNfProfileByType(ctx, "UDM")
	require.NoError(t, err)
	require.Equal(t, "a-next", profile["nfInstanceId"])
}

func TestDiscoveryListQuerySize(t *testing.T) {
	query := func(count int) db.NfDiscoveryQuery {
		return db.NfDiscoveryQuery{
			ServiceNames:   []string{strings.Repeat("other,", count) + "namf-comm"},
			NsiList:        []string{strings.Repeat("one,", count) + "two"},
			TargetPlmnList: []string{"[" + strings.Repeat(`{"mcc":"001","mnc":"01"},`, count) + `{"mcc":"208","mnc":"93"}]`},
			Snssais:        []string{"[" + strings.Repeat(`{"sst":2},`, count) + `{"sst":1}]`},
		}
	}
	small, large := &sqlFilter{}, &sqlFilter{}
	want, err := discoveryFilter(small, query(0))
	require.NoError(t, err)
	got, err := discoveryFilter(large, query(9999))
	require.NoError(t, err)
	require.NoError(t, large.err)
	require.Equal(t, want, got)
	require.Len(t, large.args, len(small.args))
}

func TestLargeDiscoveryLists(t *testing.T) {
	n, _ := testStore(t)
	ctx := t.Context()
	profile := db.Document{
		"nfStatus": "REGISTERED", "nfType": "AMF",
		"nfServices": []db.Document{{"serviceName": "namf-comm", "nfServiceStatus": "REGISTERED"}},
		"plmnList":   []db.Document{{"mcc": "208", "mnc": "93"}},
		"sNssais":    []db.Document{{"sst": 1, "sd": "010203"}},
		"nsiList":    []string{"one", "two"},
	}
	_, err := n.PutNfProfile(ctx, "match", profile)
	require.NoError(t, err)
	q := db.NfDiscoveryQuery{
		ServiceNames: []string{strings.Repeat("other,", 9999) + "namf-comm"},
		NsiList:      []string{"one,two"}, Snssais: []string{`[{"sst":2},{"sst":1}]`},
		TargetPlmnList: []string{`[{"mcc":"001","mnc":"01"},{"mcc":"208","mnc":"93"}]`},
	}
	docs, err := n.DiscoverNfProfiles(ctx, q)
	require.NoError(t, err)
	require.Len(t, docs, 1)
	q.NsiList = []string{"one,three"}
	docs, err = n.DiscoverNfProfiles(ctx, q)
	require.NoError(t, err)
	require.Empty(t, docs)
}
