package dbfactory

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/nrf/pkg/factory"
)

func TestPostgresqlSelectionAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	impl, err := NewNrfDb(ctx, &factory.DbConfig{
		Type: "postgresql", Postgresql: &factory.PostgresqlConfig{Url: "postgres://localhost/nrf"},
	})
	require.Nil(t, impl)
	require.ErrorIs(t, err, context.Canceled)
	for _, cfg := range []*factory.DbConfig{nil, {Type: "unknown"}, {Type: "postgresql"}, {Type: "mongodb"}} {
		impl, err = NewNrfDb(context.Background(), cfg)
		require.Nil(t, impl)
		require.Error(t, err)
	}
}
