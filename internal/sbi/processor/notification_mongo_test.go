package processor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/sbi/consumer"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

type notificationApp struct {
	ProcessorNrf
	client *consumer.Consumer
}

func (a notificationApp) Consumer() *consumer.Consumer {
	return a.client
}

// Run against a disposable MongoDB database when NRF_ISSUE1439_MONGO_URI is set.
// The only database dropped is the fresh, randomly named database owned by this test.
func TestNotificationLifecycleMongo(t *testing.T) {
	uri := os.Getenv("NRF_ISSUE1439_MONGO_URI")
	if uri == "" {
		t.Skip("set NRF_ISSUE1439_MONGO_URI to run the MongoDB integration test")
	}
	dbName := "nrf_issue1439_" + primitive.NewObjectID().Hex()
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
	c, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	p := &Processor{ProcessorNrf: notificationApp{client: c}}
	var mu sync.Mutex
	var events []string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data models.Nrf_NFMgmt_NotificationData
		if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
			t.Errorf("decode notification: %v", err)
		}
		if data.NfInstanceUri != nrf_context.GetNfInstanceURI(listTestID) {
			t.Errorf("unexpected NF URI %q", data.NfInstanceUri)
		}
		mu.Lock()
		events = append(events, r.URL.Path+":"+string(data.Event))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)
	check := func(want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		require.ElementsMatch(t, want, events)
		events = nil
	}

	rec := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(rec)
	p.HandleCreateSubscriptionRequest(ginCtx, models.Nrf_NFMgmt_SubscriptionData{
		NfStatusNotificationUri: server.URL + "/all",
		ReqNfType:               models.Nrf_NFMgmt_NFType_AMF,
	})
	require.Equal(t, http.StatusCreated, rec.Code)
	var sub models.Nrf_NFMgmt_SubscriptionData
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sub))
	require.NotEmpty(t, sub.SubscriptionId)
	require.Nil(t, sub.SubscrCond)

	profile := models.Nrf_NFMgmt_NFProfile{
		NfInstanceId:   listTestID,
		NfType:         models.Nrf_NFMgmt_NFType_PCF,
		NfStatus:       models.Nrf_NFMgmt_NFStatus_REGISTERED,
		AllowedNfTypes: []models.Nrf_NFMgmt_NFType{models.Nrf_NFMgmt_NFType_AMF},
	}
	register := func() {
		t.Helper()
		w := httptest.NewRecorder()
		gc, _ := gin.CreateTestContext(w)
		p.NFRegisterProcedure(gc, &profile)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	}
	register()
	check("/all:NF_REGISTERED")
	_, pd := p.UpdateNFInstanceProcedure(listTestID, []byte(`[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`))
	require.Nil(t, pd)
	check()
	_, pd = p.UpdateNFInstanceProcedure(listTestID, []byte(`[{"op":"add","path":"/priority","value":10}]`))
	require.Nil(t, pd)
	check("/all:NF_PROFILE_CHANGED")
	require.Nil(t, p.NFDeregisterProcedure(listTestID))
	check("/all:NF_DEREGISTERED")
	p.RemoveSubscriptionProcedure(sub.SubscriptionId)
	register()
	check()

	// Exercise stored null and explicit conditions alongside restricted subscriptions.
	coll := client.Database(dbName).Collection("Subscriptions")
	for path, doc := range map[string]bson.M{
		"/null":    {"subscrCond": nil},
		"/empty":   {"subscrCond": bson.M{}},
		"/pcf":     {"subscrCond": bson.M{"nfType": "PCF"}},
		"/smf":     {"subscrCond": bson.M{"nfType": "SMF"}},
		"/id":      {"subscrCond": bson.M{"nfInstanceId": listTestID}},
		"/other":   {"subscrCond": bson.M{"nfInstanceId": listTestOtherID}},
		"/denied":  {"reqNfType": "SMF"},
		"/limited": {"reqNotifEvents": bson.A{"NF_REGISTERED"}},
	} {
		if path != "/denied" {
			doc["reqNfType"] = "AMF"
		}
		doc["subscriptionId"] = primitive.NewObjectID().Hex()
		doc["nfStatusNotificationUri"] = server.URL + path
		_, err = coll.InsertOne(ctx, doc)
		require.NoError(t, err)
	}
	require.Nil(t, p.NFDeregisterProcedure(listTestID))
	check("/null:NF_DEREGISTERED", "/pcf:NF_DEREGISTERED", "/id:NF_DEREGISTERED")
	register()
	check("/null:NF_REGISTERED", "/pcf:NF_REGISTERED", "/id:NF_REGISTERED", "/limited:NF_REGISTERED")
}
