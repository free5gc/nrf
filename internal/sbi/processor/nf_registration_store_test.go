package processor

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/util/mongoapi"
)

func TestAtomicRegistrationPersistence(t *testing.T) {
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	t.Cleanup(func() { factory.NrfConfig, mongoapi.Client = savedConfig, savedClient })
	factory.NrfConfig = &factory.Config{Configuration: &factory.Configuration{MongoDBName: "registration_store"}}
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	previous := bson.D{{Key: "nfInstanceId", Value: "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"}}
	for _, tc := range []struct {
		name                       string
		responses                  []bson.D
		existed, conflict, failure bool
	}{
		{name: "create", responses: []bson.D{mtest.CreateSuccessResponse(bson.E{Key: "value", Value: nil})}},
		{name: "replace", existed: true, responses: []bson.D{
			mtest.CreateSuccessResponse(bson.E{Key: "value", Value: previous}),
		}},
		{name: "concurrent create winner", existed: true, responses: []bson.D{
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 11000, Message: "duplicate key"}),
			mtest.CreateSuccessResponse(bson.E{Key: "value", Value: previous}),
		}},
		{name: "immutable stored type", conflict: true, responses: []bson.D{
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 11000, Message: "duplicate key"}),
			mtest.CreateSuccessResponse(bson.E{Key: "value", Value: nil}),
		}},
		{name: "storage failure", failure: true, responses: []bson.D{
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 13, Message: "unauthorized"}),
		}},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			mt.AddMockResponses(tc.responses...)
			stored := bson.M{
				"nfInstanceId": previous[0].Value, "nfType": "AMF", "nfStatus": "REGISTERED",
				"lastHeartBeat": "2026-11-29T00:00:00Z", "fqdn": "$literal.example.test",
			}
			existed, err := storeRegistration(context.Background(), stored)
			if tc.conflict {
				require.ErrorIs(mt, err, errRegistrationTypeConflict)
			} else if tc.failure {
				require.Error(mt, err)
			} else {
				require.NoError(mt, err)
			}
			require.Equal(mt, tc.existed, existed)
			events := mt.GetAllStartedEvents()
			require.Len(mt, events, len(tc.responses))
			for i, event := range events {
				require.Equal(mt, "findAndModify", event.CommandName)
				query := event.Command.Lookup("query").Document()
				require.Equal(mt, "AMF", query.Lookup("nfType").StringValue())
				require.Equal(mt, stored["nfInstanceId"], query.Lookup("nfInstanceId").StringValue())
				if i == 1 {
					value, _ := event.Command.Lookup("upsert").BooleanOK()
					require.False(mt, value)
				}
				update := event.Command.Lookup("update").Array().Index(0).Value().Document()
				parts := update.Lookup("$replaceWith").Document().Lookup("$mergeObjects").Array()
				fqdn := parts.Index(0).Value().Document().Lookup("$literal").Document().Lookup("fqdn").StringValue()
				require.Equal(mt, "$literal.example.test", fqdn)
			}
		})
	}
}
