package context

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/util/mongoapi"
)

func TestRegistrationIndexFailsClosed(t *testing.T) {
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	t.Cleanup(func() { factory.NrfConfig, mongoapi.Client = savedConfig, savedClient })
	factory.NrfConfig = &factory.Config{Configuration: &factory.Configuration{MongoDBName: "registration_index"}}
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	ns := "registration_index.NfProfile"
	empty := mtest.CreateCursorResponse(0, ns, mtest.FirstBatch)
	for _, tc := range []struct {
		name      string
		responses []bson.D
		want      string
	}{
		{name: "unique", responses: []bson.D{empty, empty, mtest.CreateSuccessResponse()}},
		{name: "duplicate IDs", responses: []bson.D{
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, bson.D{{Key: "count", Value: 2}}),
		}, want: "duplicate NF IDs"},
		{name: "noncanonical ID", responses: []bson.D{
			empty,
			mtest.CreateCursorResponse(0, ns, mtest.FirstBatch, bson.D{{Key: "nfInstanceId", Value: "INVALID"}}),
		}, want: "noncanonical NF IDs"},
		{name: "index denied", responses: []bson.D{
			empty, empty,
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 13, Message: "denied"}),
		}, want: "mandatory unique"},
		{name: "preflight denied", responses: []bson.D{
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 13, Message: "denied"}),
		}, want: "check duplicate"},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			mt.AddMockResponses(tc.responses...)
			err := EnsureRegistrationIndex(context.Background())
			if tc.want == "" {
				require.NoError(mt, err)
			} else {
				require.ErrorContains(mt, err, tc.want)
			}
			events := mt.GetAllStartedEvents()
			require.Len(mt, events, len(tc.responses))
			for _, event := range events {
				require.NotContains(mt, []string{"delete", "drop", "dropIndexes", "update"}, event.CommandName)
			}
			if len(events) == 3 {
				require.Equal(mt, "createIndexes", events[2].CommandName)
				index := events[2].Command.Lookup("indexes").Array().Index(0).Value().Document()
				require.True(mt, index.Lookup("unique").Boolean())
			}
		})
	}
}
