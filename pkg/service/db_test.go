package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db/mocks"
	"github.com/free5gc/nrf/internal/sbi"
	"github.com/free5gc/nrf/pkg/factory"
)

func TestShutdownPreservesRegistryAndClosesWithUncancelledContext(t *testing.T) {
	type traceKey struct{}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), traceKey{}, "trace"))
	cancel()
	store := mocks.NewMockNrfDbOperation(gomock.NewController(t))
	a := &NrfApp{
		db: store, ctx: ctx, nrfCtx: &nrf_context.NRFContext{},
		cfg: &factory.Config{Configuration: &factory.Configuration{
			Sbi: &factory.Sbi{Scheme: "http", BindingIPv4: "127.0.0.1"},
		}},
	}
	server, err := sbi.NewServer(a, "")
	require.NoError(t, err)
	a.sbiServer = server
	// No DeleteAllNfProfiles expectation: any attempted registry drop fails this test.
	store.EXPECT().Close(gomock.Any()).DoAndReturn(func(cleanup context.Context) error {
		require.NoError(t, cleanup.Err())
		require.Equal(t, "trace", cleanup.Value(traceKey{}))
		return errors.New("close failed")
	})
	a.terminateProcedure()
	a.WaitRoutineStopped()
}
