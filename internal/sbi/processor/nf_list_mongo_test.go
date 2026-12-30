package processor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

// Run against a disposable MongoDB database when NRF_ISSUE1389_MONGO_URI is set.
// The only database dropped is the fresh, randomly named database owned by this test.
func TestNFListSingleSourceMongo(t *testing.T) {
	uri := os.Getenv("NRF_ISSUE1389_MONGO_URI")
	if uri == "" {
		t.Skip("set NRF_ISSUE1389_MONGO_URI to run the MongoDB integration test")
	}
	dbName := "nrf_issue1389_" + primitive.NewObjectID().Hex()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	mongoapi.Client = nil
	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
		mongoapi.Client = savedClient
	})
	require.NoError(t, mongoapi.SetMongoDB(dbName, uri))
	client := mongoapi.Client
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		require.NoError(t, client.Disconnect(cleanupCtx))
	})
	require.NoError(t, client.Ping(ctx, nil))
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		require.NoError(t, client.Database(dbName).Drop(cleanupCtx))
	})
	factory.NrfConfig = &factory.Config{Configuration: &factory.Configuration{
		MongoDBName: dbName,
		Sbi:         &factory.Sbi{Scheme: "http", RegisterIPv4: "127.0.0.1", Port: 8000},
	}}
	const orphanID = "3c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"
	legacy := client.Database(dbName).Collection("urilist")
	_, err := legacy.InsertOne(ctx, bson.M{"nfType": "AMF", "_link": bson.M{"item": bson.A{
		bson.M{"href": nrf_context.GetNfInstanceURI(orphanID)},
		bson.M{"href": nrf_context.GetNfInstanceURI(listTestID)},
	}}})
	require.NoError(t, err)
	p := &Processor{}
	checkList := func(nfType string, limit, total int, selfQuery string, ids ...string) {
		t.Helper()
		got, pd := p.GetNFInstancesProcedure(nfType, limit)
		require.Nil(t, pd)
		require.Equal(t, total, got.TotalItemCount)
		if len(ids) == 0 {
			require.Nil(t, got.Link)
			return
		}
		require.NotNil(t, got.Link)
		require.Equal(t, listTestURI+selfQuery, got.Link.Self.Href)
		require.Len(t, got.Link.Item, len(ids))
		for i, id := range ids {
			require.Equal(t, nrf_context.GetNfInstanceURI(id), got.Link.Item[i].Href)
		}
	}

	// Existing orphan URI entries must never become visible, even before any repair.
	checkList("", 0, 0, "")
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	p.NFRegisterProcedure(c, &models.Nrf_NFMgmt_NFProfile{
		NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_AMF,
		NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Equal(t, nrf_context.GetNfInstanceURI(listTestID), rec.Header().Get("Location"))

	t.Run("stale deregistration", func(t *testing.T) {
		coll := nrf_context.NfProfileCollection()
		filter := bson.M{"nfInstanceId": listTestID}
		before, readErr := coll.FindOne(ctx, filter).Raw()
		require.NoError(t, readErr)

		// Repeat the same PUT between the read and delete, without a timing dependency.
		w := httptest.NewRecorder()
		ginCtx, _ := gin.CreateTestContext(w)
		p.NFRegisterProcedure(ginCtx, &models.Nrf_NFMgmt_NFProfile{
			NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_AMF,
			NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
		})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.NotContains(t, w.Body.String(), registrationRevision)
		after, readErr := coll.FindOne(ctx, filter).Raw()
		require.NoError(t, readErr)
		require.Equal(t, before.Lookup("_id"), after.Lookup("_id"))
		require.NotEqual(t, before.Lookup(registrationRevision), after.Lookup(registrationRevision))
		pd := p.deregisterSnapshots(ctx, coll, listTestID, []bson.Raw{before})
		require.NotNil(t, pd)
		require.EqualValues(t, http.StatusInternalServerError, pd.Status)
		require.Equal(t, "SYSTEM_FAILURE", pd.Cause)

		// A profile update without a new registration revision must also survive.
		_, updateErr := coll.UpdateOne(ctx, filter, bson.M{"$set": bson.M{"load": 42}})
		require.NoError(t, updateErr)
		require.NotNil(t, p.deregisterSnapshots(ctx, coll, listTestID, []bson.Raw{after}))
		var current bson.M
		require.NoError(t, coll.FindOne(ctx, filter).Decode(&current))
		require.EqualValues(t, 42, current["load"])
		require.Equal(t, "REGISTERED", current["nfStatus"])
		require.NotContains(t, withoutBookkeeping(current), registrationRevision)
		require.Error(t, validateNfProfilePatch([]byte(
			`[{"op":"replace","path":"/registrationRevision","value":"changed"}]`)))
	})

	// A still-registered but suspended profile is part of NFListRetrieval.
	dropDelay := time.Duration(factory.NrfConfig.GetHeartbeatDropDelay()+60) * time.Second
	old := time.Now().UTC().Add(-dropDelay).Format(time.RFC3339)
	_, err = nrf_context.NfProfileCollection().InsertOne(ctx, bson.M{
		"nfInstanceId": listTestOtherID, "nfType": "SMF", "nfStatus": "SUSPENDED",
		nrf_context.SuspendedAtField: old, nrf_context.LastHeartBeatField: old,
	})
	require.NoError(t, err)
	checkList("", 0, 2, "", listTestID, listTestOtherID)
	checkList("", 1, 2, "?limit=1", listTestID)
	checkList("SMF", 0, 1, "?nf-type=SMF", listTestOtherID)
	checkList("AMF", 0, 1, "?nf-type=AMF", listTestID)
	checkList("AMF", 1, 1, "?limit=1&nf-type=AMF", listTestID)
	checkList("UPF", 1, 0, "")

	// An unchanged legacy duplicate has no revision. Both copies must go.
	_, err = nrf_context.NfProfileCollection().InsertOne(ctx, bson.M{
		"nfInstanceId": listTestID, "nfType": "AMF", "nfStatus": "REGISTERED",
	})
	require.NoError(t, err)
	deleted := httptest.NewRecorder()
	deleteCtx, _ := gin.CreateTestContext(deleted)
	p.HandleNFDeregisterRequest(deleteCtx, listTestID)
	deleteCtx.Writer.WriteHeaderNow()
	require.Equal(t, http.StatusNoContent, deleted.Code)
	require.Empty(t, deleted.Body.String())
	checkList("", 0, 1, "", listTestOtherID)
	require.EqualValues(t, http.StatusNotFound, p.NFDeregisterProcedure(listTestID).Status)
	p.DropStaleSuspendedNfProfiles(ctx)
	checkList("", 0, 0, "")

	// Neither registration, deregistration nor the sweep edits the legacy document.
	var oldList bson.M
	require.NoError(t, legacy.FindOne(ctx, bson.M{"nfType": "AMF"}).Decode(&oldList))
	links := oldList["_link"].(bson.M)["item"].(bson.A)
	require.Len(t, links, 2)
	require.Equal(t, nrf_context.GetNfInstanceURI(orphanID), links[0].(bson.M)["href"])
	require.Equal(t, nrf_context.GetNfInstanceURI(listTestID), links[1].(bson.M)["href"])
}
