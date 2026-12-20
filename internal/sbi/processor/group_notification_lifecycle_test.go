package processor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/sbi/consumer"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

// Reproduce the registration-to-notification flow reported in PR #118.
// Run with NRF_TEST_MONGODB_URI against a disposable MongoDB instance.
func TestPCFGroupNotificationLifecycleMongo(t *testing.T) {
	uri := os.Getenv("NRF_TEST_MONGODB_URI")
	if uri == "" {
		t.Skip("set NRF_TEST_MONGODB_URI to run the MongoDB integration test")
	}

	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
		mongoapi.Client = savedClient
	})
	dbName := "nrf_pcf_group_test_" + uuid.NewString()
	factory.NrfConfig = &factory.Config{
		Configuration: &factory.Configuration{
			MongoDBName: dbName,
			MongoDBUrl:  uri,
			Sbi: &factory.Sbi{
				Scheme:       "http",
				RegisterIPv4: "127.0.0.1",
			},
			DefaultPlmnId: models.PlmnId{Mcc: "208", Mnc: "93"},
		},
	}
	mongoapi.Client = nil
	require.NoError(t, mongoapi.SetMongoDB(dbName, uri))
	dbClient := mongoapi.Client
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, dbClient.Database(dbName).Drop(ctx))
		assert.NoError(t, dbClient.Disconnect(ctx))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, dbClient.Ping(ctx, nil))

	type callback struct {
		path string
		data models.Nrf_NFMgmt_NotificationData
	}
	received := make(chan callback, 32)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		var data models.Nrf_NFMgmt_NotificationData
		if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
			t.Errorf("decode notification: %v", err)
		}
		received <- callback{path: r.URL.Path, data: data}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()

	client, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	p := &Processor{ProcessorNrf: &notificationTestNRF{client: client}}
	const pcfType = "PCF"

	for _, tc := range []struct {
		path string
		cond models.Nrf_NFMgmt_SubscrCond
	}{
		{"/type", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType}},
		{"/group-a", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType, NfGroupId: "group-A"}},
		{"/group-b", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType, NfGroupId: "group-B"}},
		{
			"/group-list",
			models.Nrf_NFMgmt_SubscrCond{
				ConditionType: "NF_GROUP_LIST_COND",
				NfType:        pcfType,
				NfGroupIdList: []string{"group-B", "group-C"},
			},
		},
		{"/wrong-type", models.Nrf_NFMgmt_SubscrCond{NfType: "UDR", NfGroupId: "group-A"}},
	} {
		response, pd := p.CreateSubscriptionProcedure(models.Nrf_NFMgmt_SubscriptionData{
			NfStatusNotificationUri: server.URL + tc.path,
			ReqNfInstanceId:         uuid.NewString(),
			ReqNfType:               models.Nrf_NFMgmt_NFType_AMF,
			SubscrCond:              &tc.cond,
		})
		require.Nil(t, pd)
		require.NotEmpty(t, response["subscriptionId"])
	}

	profile := &models.Nrf_NFMgmt_NFProfile{
		NfInstanceId: uuid.NewString(),
		NfType:       models.Nrf_NFMgmt_NFType_PCF,
		NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
		Load:         10,
		PcfInfo:      &models.Nrf_NFMgmt_PcfInfo{GroupId: "group-A", DnnList: []string{"internet"}},
		PcfInfoList:  map[string]models.Nrf_NFMgmt_PcfInfo{"c": {GroupId: "group-C"}},
	}

	nfURI := nrf_context.GetNfInstanceURI(profile.NfInstanceId)
	expectCallbacks := func(event models.Nrf_NFMgmt_NotificationEventType) {
		t.Helper()
		require.Len(t, received, 3, "each matching subscription must receive exactly one notification")
		var paths []string
		for i := 0; i < 3; i++ {
			msg := <-received
			paths = append(paths, msg.path)
			require.Equal(t, event, msg.data.Event)
			require.Equal(t, nfURI, msg.data.NfInstanceUri)
			if event == models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED {
				require.Nil(t, msg.data.NfProfile)
			} else {
				require.NotNil(t, msg.data.NfProfile)
				require.NotNil(t, msg.data.NfProfile.PcfInfo)
				require.Equal(t, profile.PcfInfo, msg.data.NfProfile.PcfInfo)
				require.Equal(t, profile.PcfInfoList, msg.data.NfProfile.PcfInfoList)
			}
		}
		require.ElementsMatch(t, []string{"/type", "/group-a", "/group-list"}, paths)
	}
	collection := nrf_context.NfProfileCollection()
	filter := bson.M{"nfInstanceId": profile.NfInstanceId}
	assertStoredProfile := func(wantLoad int) {
		t.Helper()
		var stored models.Nrf_NFMgmt_NFProfile
		require.NoError(t, collection.FindOne(ctx, filter).Decode(&stored))
		require.Equal(t, profile.PcfInfo, stored.PcfInfo)
		require.Equal(t, profile.PcfInfoList, stored.PcfInfoList)
		require.EqualValues(t, wantLoad, stored.Load)
	}

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPut, nfURI, nil)
	p.HandleNFRegisterRequest(c, profile)
	require.Equal(t, http.StatusCreated, recorder.Code, recorder.Body.String())
	require.Equal(t, nfURI, recorder.Header().Get("Location"))
	var registered models.Nrf_NFMgmt_NFProfile
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &registered))
	require.Equal(t, profile.PcfInfo, registered.PcfInfo)
	require.Equal(t, profile.PcfInfoList, registered.PcfInfoList)
	assertStoredProfile(10)
	expectCallbacks(models.Nrf_NFMgmt_NotificationEventType_REGISTERED)

	recorder = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPatch, nfURI, nil)
	p.HandleUpdateNFInstanceRequest(c, []byte(`[{"op":"replace","path":"/load","value":42}]`), profile.NfInstanceId)
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	assertStoredProfile(42)
	expectCallbacks(models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED)

	recorder = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodDelete, nfURI, nil)
	p.HandleNFDeregisterRequest(c, profile.NfInstanceId)
	// Flush the status as Gin's router normally does after the handler returns.
	c.Writer.WriteHeaderNow()
	require.Equal(t, http.StatusNoContent, recorder.Code, recorder.Body.String())
	require.Empty(t, recorder.Body.String())
	count, err := collection.CountDocuments(ctx, filter)
	require.NoError(t, err)
	require.Zero(t, count)
	expectCallbacks(models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED)
}
