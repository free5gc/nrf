package processor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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

	type conditionEvent = models.Nrf_NFMgmt_ConditionEventType
	const (
		added   = models.Nrf_NFMgmt_ConditionEventType_ADDED
		removed = models.Nrf_NFMgmt_ConditionEventType_REMOVED
	)
	type subscription struct {
		name string
		path string
		cond models.Nrf_NFMgmt_SubscrCond
	}
	subscriptions := map[string]subscription{}
	for _, tc := range []subscription{
		{"type", "/type", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType}},
		{"a", "/shared", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType, NfGroupId: "group-A"}},
		{"b", "/shared", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType, NfGroupId: "group-B"}},
		{"c", "/group-c", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType, NfGroupId: "group-C"}},
		{"other", "/other", models.Nrf_NFMgmt_SubscrCond{NfType: pcfType, NfGroupId: "group-D"}},
		{
			"bc", "/group-list-bc",
			models.Nrf_NFMgmt_SubscrCond{
				ConditionType: "NF_GROUP_LIST_COND",
				NfType:        pcfType,
				NfGroupIdList: []string{"group-B", "group-C"},
			},
		},
		{
			"ab", "/group-list-ab",
			models.Nrf_NFMgmt_SubscrCond{
				ConditionType: "NF_GROUP_LIST_COND",
				NfType:        pcfType,
				NfGroupIdList: []string{"group-A", "group-B"},
			},
		},
		{"wrong-type", "/wrong-type", models.Nrf_NFMgmt_SubscrCond{NfType: "UDR", NfGroupId: "group-A"}},
	} {
		response, pd := p.CreateSubscriptionProcedure(models.Nrf_NFMgmt_SubscriptionData{
			NfStatusNotificationUri: server.URL + tc.path,
			ReqNfInstanceId:         uuid.NewString(),
			ReqNfType:               models.Nrf_NFMgmt_NFType_AMF,
			SubscrCond:              &tc.cond,
		})
		require.Nil(t, pd)
		id, ok := response["subscriptionId"].(string)
		require.True(t, ok)
		require.NotEmpty(t, id)
		subscriptions[id] = tc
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
	var previousResponse, currentResponse models.Nrf_NFMgmt_NFProfile
	expectCallbacks := func(event models.Nrf_NFMgmt_NotificationEventType, want map[string]conditionEvent) {
		t.Helper()
		require.Len(t, received, len(want), "each affected subscription must receive exactly one notification")
		got := map[string]conditionEvent{}
		for range want {
			msg := <-received
			require.NotNil(t, msg.data.SubscriptionContext)
			sub, exists := subscriptions[msg.data.SubscriptionContext.SubscriptionId]
			require.True(t, exists, "unknown subscription ID")
			require.Equal(t, sub.path, msg.path)
			require.Equal(t, &sub.cond, msg.data.SubscriptionContext.SubscrCond)
			require.NotContains(t, got, sub.name)
			got[sub.name] = msg.data.ConditionEvent
			require.Equal(t, event, msg.data.Event)
			require.Equal(t, nfURI, msg.data.NfInstanceUri)
			if event == models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED {
				require.Nil(t, msg.data.NfProfile)
				require.Empty(t, msg.data.ProfileChanges)
			} else if msg.data.ConditionEvent == removed && msg.data.NfProfile == nil {
				assertNotificationChanges(t, previousResponse, currentResponse, msg.data.ProfileChanges)
			} else {
				require.NotNil(t, msg.data.NfProfile)
				require.Empty(t, msg.data.ProfileChanges)
				require.Equal(t, profile.PcfInfo, msg.data.NfProfile.PcfInfo)
				require.Equal(t, profile.PcfInfoList, msg.data.NfProfile.PcfInfoList)
				require.Equal(t, profile.Load, msg.data.NfProfile.Load)
			}
		}
		require.Equal(t, want, got)
	}
	collection := nrf_context.NfProfileCollection()
	filter := bson.M{"nfInstanceId": profile.NfInstanceId}
	assertStoredProfile := func() {
		t.Helper()
		var stored models.Nrf_NFMgmt_NFProfile
		require.NoError(t, collection.FindOne(ctx, filter).Decode(&stored))
		require.Equal(t, profile.PcfInfo, stored.PcfInfo)
		require.Equal(t, profile.PcfInfoList, stored.PcfInfoList)
		require.Equal(t, profile.Load, stored.Load)
	}
	assertResponseProfile := func(recorder *httptest.ResponseRecorder) {
		t.Helper()
		var returned models.Nrf_NFMgmt_NFProfile
		require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &returned))
		require.Equal(t, profile.PcfInfo, returned.PcfInfo)
		require.Equal(t, profile.PcfInfoList, returned.PcfInfoList)
		require.Equal(t, profile.Load, returned.Load)
		previousResponse, currentResponse = currentResponse, returned
	}
	register := func(status int) {
		t.Helper()
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequestWithContext(ctx, http.MethodPut, nfURI, nil)
		p.HandleNFRegisterRequest(c, profile)
		require.Equal(t, status, recorder.Code, recorder.Body.String())
		require.Equal(t, nfURI, recorder.Header().Get("Location"))
		assertResponseProfile(recorder)
		assertStoredProfile()
	}
	update := func(patch string) {
		t.Helper()
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequestWithContext(ctx, http.MethodPatch, nfURI, nil)
		p.HandleUpdateNFInstanceRequest(c, []byte(patch), profile.NfInstanceId)
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
		assertResponseProfile(recorder)
		assertStoredProfile()
	}
	const changed = models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED
	register(http.StatusCreated)
	expectCallbacks(models.Nrf_NFMgmt_NotificationEventType_REGISTERED,
		map[string]conditionEvent{"type": "", "a": "", "c": "", "ab": "", "bc": ""})

	// Ordinary changes and heartbeats do not imply membership changes.
	profile.Load = 42
	update(`[{"op":"replace","path":"/load","value":42}]`)
	expectCallbacks(changed, map[string]conditionEvent{"type": "", "a": "", "c": "", "ab": "", "bc": ""})
	update(`[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`)
	require.Empty(t, received)

	// A -> B: different subscriptions sharing the same URI get distinct condition events.
	profile.PcfInfo.GroupId = "group-B"
	update(`[{"op":"replace","path":"/pcfInfo/groupId","value":"group-B"}]`)
	expectCallbacks(changed, map[string]conditionEvent{
		"type": "", "a": removed, "b": added, "c": "", "ab": "", "bc": "",
	})

	// Removing an optional info map must actually remove the stored field.
	profile.PcfInfoList = nil
	update(`[{"op":"remove","path":"/pcfInfoList"}]`)
	expectCallbacks(changed, map[string]conditionEvent{"type": "", "b": "", "c": removed, "ab": "", "bc": ""})

	// Leaving all groups: only the type subscription remains.
	profile.PcfInfo = nil
	update(`[{"op":"remove","path":"/pcfInfo"}]`)
	expectCallbacks(changed, map[string]conditionEvent{"type": "", "b": removed, "ab": removed, "bc": removed})

	// Join two groups through a list-only profile; the overlapping list is notified once.
	profile.PcfInfoList = map[string]models.Nrf_NFMgmt_PcfInfo{
		"a": {GroupId: "group-A"},
		"b": {GroupId: "group-B"},
	}
	update(`[{"op":"add","path":"/pcfInfoList","value":{"a":{"groupId":"group-A"},"b":{"groupId":"group-B"}}}]`)
	expectCallbacks(changed, map[string]conditionEvent{"type": "", "a": added, "b": added, "ab": added, "bc": added})

	// PUT re-registration is a profile change too. Omitted info lists must not leave stale groups.
	profile.PcfInfo = &models.Nrf_NFMgmt_PcfInfo{GroupId: "group-C"}
	profile.PcfInfoList = nil
	register(http.StatusOK)
	expectCallbacks(changed, map[string]conditionEvent{
		"type": "", "a": removed, "b": removed, "c": added, "ab": removed, "bc": "",
	})

	// A second PUT removes all group memberships.
	profile.PcfInfo = nil
	register(http.StatusOK)
	expectCallbacks(changed, map[string]conditionEvent{"type": "", "c": removed, "bc": removed})

	profile.PcfInfo = &models.Nrf_NFMgmt_PcfInfo{GroupId: "group-A"}
	register(http.StatusOK)
	expectCallbacks(changed, map[string]conditionEvent{"type": "", "a": added, "ab": added})

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodDelete, nfURI, nil)
	p.HandleNFDeregisterRequest(c, profile.NfInstanceId)
	// Flush the status as Gin's router normally does after the handler returns.
	c.Writer.WriteHeaderNow()
	require.Equal(t, http.StatusNoContent, recorder.Code, recorder.Body.String())
	require.Empty(t, recorder.Body.String())
	count, err := collection.CountDocuments(ctx, filter)
	require.NoError(t, err)
	require.Zero(t, count)
	expectCallbacks(models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED,
		map[string]conditionEvent{"type": "", "a": "", "ab": ""})
}

func assertNotificationChanges(
	t *testing.T,
	before, after models.Nrf_NFMgmt_NFProfile,
	changes []models.ChangeItem,
) {
	t.Helper()
	require.NotEmpty(t, changes)
	toMap := func(profile models.Nrf_NFMgmt_NFProfile) map[string]interface{} {
		t.Helper()
		raw, err := json.Marshal(profile)
		require.NoError(t, err)
		var data map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &data))
		return data
	}
	got := toMap(before)
	for _, change := range changes {
		require.True(t, strings.HasPrefix(change.Path, "/"))
		key := strings.TrimPrefix(change.Path, "/")
		require.NotContains(t, key, "/")
		switch change.Op {
		case models.ChangeType_REMOVE:
			require.Contains(t, got, key)
			delete(got, key)
		case models.ChangeType_ADD:
			require.NotContains(t, got, key)
			got[key] = change.NewValue
		case models.ChangeType_REPLACE:
			require.Contains(t, got, key)
			got[key] = change.NewValue
		default:
			t.Fatalf("unexpected notification change operation %q", change.Op)
		}
	}
	require.Equal(t, toMap(after), got)
}
