package mongodb

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/nrf/internal/db"
)

func TestAtomicHeartbeatClaims(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("suspend is an atomic findAndModify returning the claimed profile", func(mt *mtest.T) {
		n := &nrfMongo{client: mt.Client, databaseName: mt.DB.Name()}
		at := time.Date(2026, 11, 28, 0, 1, 0, 0, time.UTC)
		mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "value", Value: bson.D{
			{Key: "nfInstanceId", Value: "nf-1"}, {Key: "nfStatus", Value: "SUSPENDED"},
		}}))
		profile, err := n.ClaimStaleNfProfile(context.Background(), db.NfSuspensionQuery{
			From: "REGISTERED", Timer: 10, IncludeUnusableTimer: true, Before: at.Add(-20 * time.Second), At: at,
		})
		require.NoError(mt, err)
		require.Equal(mt, "nf-1", profile["nfInstanceId"])
		events := mt.GetAllStartedEvents()
		require.Len(mt, events, 1)
		require.Equal(mt, "findAndModify", events[0].CommandName)
		command := events[0].Command
		require.True(mt, command.Lookup("new").Boolean())
		require.Equal(mt, "REGISTERED", command.Lookup("query").Document().Lookup("nfStatus").StringValue())
		update := command.Lookup("update").Document().Lookup("$set").Document()
		require.Equal(mt, "SUSPENDED", update.Lookup("nfStatus").StringValue())
		require.Equal(mt, at.Format(time.RFC3339), update.Lookup("suspendedAt").StringValue())
		require.Equal(mt, "REGISTERED", update.Lookup("suspendedFrom").StringValue())
	})
	mt.Run("drop atomically deletes and reports an empty claim", func(mt *mtest.T) {
		n := &nrfMongo{client: mt.Client, databaseName: mt.DB.Name()}
		mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "value", Value: nil}))
		_, err := n.ClaimStaleSuspendedNfProfile(context.Background(), time.Now().UTC())
		require.ErrorIs(mt, err, db.ErrNotFound)
		events := mt.GetAllStartedEvents()
		require.Len(mt, events, 1)
		require.Equal(mt, "findAndModify", events[0].CommandName)
		require.True(mt, events[0].Command.Lookup("remove").Boolean())
	})
	mt.Run("lift uses matched count while clear uses modified count", func(mt *mtest.T) {
		n := &nrfMongo{client: mt.Client, databaseName: mt.DB.Name()}
		mt.AddMockResponses(
			mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}, bson.E{Key: "nModified", Value: 0}),
			mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}, bson.E{Key: "nModified", Value: 0}),
		)
		lifted, err := n.LiftNfSuspension(context.Background(), "nf-1", "REGISTERED")
		require.NoError(mt, err)
		require.True(mt, lifted)
		cleared, err := n.ClearNfSuspension(context.Background(), "nf-1")
		require.NoError(mt, err)
		require.False(mt, cleared)
		updateCommand := mt.GetAllStartedEvents()[0].Command.Lookup("updates").Array().Index(0).Value()
		query := updateCommand.Document().Lookup("q")
		require.Equal(mt, "REGISTERED", query.Document().Lookup("suspendedFrom").StringValue())
	})
}

func TestFourBaselineIndexesRemainIndependent(t *testing.T) {
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	mt.Run("all indexes attempted even after an index conflict", func(mt *mtest.T) {
		n := &nrfMongo{client: mt.Client, databaseName: mt.DB.Name()}
		mt.AddMockResponses(
			mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 85, Message: "index conflict"}),
			mtest.CreateSuccessResponse(), mtest.CreateSuccessResponse(), mtest.CreateSuccessResponse(),
		)
		n.ensureNfProfileIndexes(context.Background())
		events := mt.GetAllStartedEvents()
		require.Len(mt, events, 4)
		for _, event := range events {
			require.Equal(mt, "createIndexes", event.CommandName)
		}
	})
}
