package mongodb

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/nrf/internal/db/dbtest"
	"github.com/free5gc/nrf/pkg/factory"
)

func TestMongoContract(t *testing.T) {
	url := os.Getenv("MONGODB_URL")
	if url == "" {
		t.Skip("MONGODB_URL is not set; MongoDB contract requires an isolated test instance")
	}
	ctx := context.Background()
	name := "nrf_contract_" + uuid.NewString()
	impl, err := NewNrf(ctx, &factory.MongodbConfig{Name: name, Url: url})
	require.NoError(t, err)
	n := impl.(*nrfMongo)
	dbtest.RunSuite(t, impl)
	// Registered after the suite so LIFO cleanup drops this database before Close.
	t.Cleanup(func() { require.NoError(t, n.client.Database(name).Drop(ctx)) })
}
