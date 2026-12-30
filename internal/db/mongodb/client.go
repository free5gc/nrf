package mongodb

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/util/mongoapi"
)

type nrfMongo struct {
	client       *mongo.Client
	databaseName string
}

var _ db.NrfDbOperation = (*nrfMongo)(nil)

// WithClient wraps an already configured mongoapi client without creating indexes.
func WithClient(client *mongo.Client, name string) db.NrfDbOperation {
	return &nrfMongo{client: client, databaseName: name}
}

// NewNrf encapsulates mongoapi's legacy process-wide client for phase one.
func NewNrf(ctx context.Context, cfg *factory.MongodbConfig) (db.NrfDbOperation, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := mongoapi.SetMongoDB(cfg.Name, cfg.Url); err != nil {
		return nil, fmt.Errorf("could not initialize MongoDB")
	}
	n := &nrfMongo{client: mongoapi.Client, databaseName: cfg.Name}
	n.ensureNfProfileIndexes(ctx)
	return n, nil
}

func (n *nrfMongo) Close(ctx context.Context) error {
	return n.client.Disconnect(ctx)
}

// createNfProfileIndexes indexes the NfProfile lookups. Creation is idempotent, and a missing
// index only costs performance, so a failure is logged and not fatal.
func (n *nrfMongo) ensureNfProfileIndexes(ctx context.Context) {
	coll := n.profiles()
	indexes := []mongo.IndexModel{
		// Discovery matches amfInfo.guamiList with $elemMatch; unindexed, every query scans the collection.
		{Keys: bson.D{{Key: "amfInfo.guamiList", Value: 1}}},
		// NF management looks instances up by nfInstanceId, several times per heart-beat.
		{Keys: bson.D{{Key: "nfInstanceId", Value: 1}}},
		// The heart-beat sweep lists the stored timers, then claims per timer; unindexed, each scans the collection.
		{Keys: bson.D{
			{Key: "nfStatus", Value: 1},
			{Key: "heartBeatTimer", Value: 1},
			{Key: nrf_context.LastHeartBeatField, Value: 1},
		}},
		{Keys: bson.D{
			{Key: "nfStatus", Value: 1},
			{Key: nrf_context.SuspendedAtField, Value: 1},
			{Key: nrf_context.LastHeartBeatField, Value: 1},
		}},
	}
	// One at a time, so a conflict on one index does not block the others.
	for _, index := range indexes {
		if _, err := coll.Indexes().CreateOne(ctx, index); err != nil {
			logger.InitLog.Warnf("Create NfProfile index %v failed: %+v", index.Keys, err)
		}
	}
}
