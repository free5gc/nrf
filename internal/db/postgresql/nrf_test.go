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
	run(func(i int) error { return n.AddUriToList(ctx, "AMF", fmt.Sprintf("http://nrf/%d", i)) })
	run(func(i int) error { return n.AddUriToList(ctx, "AMF", fmt.Sprintf("http://nrf/%d", i)) })
	list, err := n.GetUriList(ctx, "AMF")
	require.NoError(t, err)
	require.Len(t, list["_link"].(map[string]interface{})["item"], workers)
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
