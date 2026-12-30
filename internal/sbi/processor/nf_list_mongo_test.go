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
	"github.com/free5gc/nrf/internal/db/mongodb"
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

	p := &Processor{ProcessorNrf: &dbTestApp{store: mongodb.WithClient(client, dbName)}}
	checkList := func(nfType string, limit, total int, selfQuery string, ids ...string) {
		t.Helper()
		got, pd := p.GetNFInstancesProcedure(context.Background(), nfType, limit)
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
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	p.NFRegisterProcedure(c, &models.Nrf_NFMgmt_NFProfile{
		NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_AMF,
		NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Equal(t, nrf_context.GetNfInstanceURI(listTestID), rec.Header().Get("Location"))

	// A still-registered but suspended profile is part of NFListRetrieval.
	dropDelay := time.Duration(factory.NrfConfig.GetHeartbeatDropDelay()+60) * time.Second
	old := time.Now().UTC().Add(-dropDelay).Format(time.RFC3339)
	_, err = client.Database(dbName).Collection("NfProfile").InsertOne(ctx, bson.M{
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

	require.Nil(t, p.NFDeregisterProcedure(ctx, listTestID))
	checkList("", 0, 1, "", listTestOtherID)
	require.EqualValues(t, http.StatusNotFound, p.NFDeregisterProcedure(ctx, listTestID).Status)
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
