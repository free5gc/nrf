package processor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/sbi/consumer"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

type notificationTestNRF struct {
	ProcessorNrf
	client *consumer.Consumer
}

func (n *notificationTestNRF) Consumer() *consumer.Consumer {
	return n.client
}

// Exercise the real GetNotificationUri and NFStatusNotify HTTP client, using
// mocked MongoDB results to force one subscription to appear in two queries.
func TestNotifySubscribersDeduplicatesSubscription(t *testing.T) {
	const dbName = "nrf_notify_test"
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
		mongoapi.Client = savedClient
	})
	factory.NrfConfig = &factory.Config{}
	mongoapi.Client = nil
	require.NoError(t, mongoapi.SetMongoDB(dbName, "mongodb://127.0.0.1:1"))
	require.NoError(t, mongoapi.Client.Disconnect(context.Background()))

	client, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	p := &Processor{ProcessorNrf: &notificationTestNRF{client: client}}
	profile := &models.Nrf_NFMgmt_NFProfile{
		NfInstanceId: "85eb217f-b989-4039-b445-ee5d77dc4ff2",
		NfType:       models.Nrf_NFMgmt_NFType_UDR,
		NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
		UdrInfo:      &models.Nrf_NFMgmt_UdrInfo{GroupId: "group-A"},
	}

	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, event := range []models.Nrf_NFMgmt_NotificationEventType{
		models.Nrf_NFMgmt_NotificationEventType_REGISTERED,
		models.Nrf_NFMgmt_NotificationEventType_PROFILE_CHANGED,
		models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED,
	} {
		mt.Run(string(event), func(mt *mtest.T) {
			mongoapi.Client = mt.Client

			received := make(chan models.Nrf_NFMgmt_NotificationData, 8)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(mt, http.MethodPost, r.Method)
				assert.Equal(mt, "/notify", r.URL.Path)
				var data models.Nrf_NFMgmt_NotificationData
				if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
					mt.Errorf("decode notification: %v", err)
				}
				received <- data
				w.WriteHeader(http.StatusNoContent)
			}))
			server.Config.Protocols = new(http.Protocols)
			server.Config.Protocols.SetHTTP1(true)
			server.Config.Protocols.SetUnencryptedHTTP2(true)
			server.Start()
			defer server.Close()

			subscription := func(id string) bson.D {
				return bson.D{
					{Key: "subscriptionId", Value: id},
					{Key: "nfStatusNotificationUri", Value: server.URL + "/notify"},
					{Key: "reqNfType", Value: "AMF"},
				}
			}
			// The two unique IDs share the same callback URI; only a repeated
			// subscription ID is suppressed. The mock intentionally overlaps
			// the results to exercise the defensive cross-filter deduplication.
			mt.AddMockResponses(
				mtest.CreateCursorResponse(0, dbName+".Subscriptions", mtest.FirstBatch, subscription("sub-1")),
				mtest.CreateCursorResponse(0, dbName+".Subscriptions", mtest.FirstBatch, subscription("sub-1")),
				mtest.CreateCursorResponse(0, dbName+".Subscriptions", mtest.FirstBatch,
					subscription("sub-2"), subscription(""), subscription("sub-2")),
			)
			p.notifySubscribers(event, profile)

			require.Len(mt, mt.GetAllStartedEvents(), 3)
			require.Len(mt, received, 2, "two subscription IDs, not two occurrences of the same ID")
			var ids []string
			for i := 0; i < 2; i++ {
				data := <-received
				require.NotNil(mt, data.SubscriptionContext)
				ids = append(ids, data.SubscriptionContext.SubscriptionId)
				assert.Empty(mt, data.ConditionEvent)
				assert.Equal(mt, event, data.Event)
				assert.Equal(mt, nrf_context.GetNfInstanceURI(profile.NfInstanceId), data.NfInstanceUri)
				if event == models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED {
					assert.Nil(mt, data.NfProfile)
				} else {
					assert.Equal(mt, profile, data.NfProfile)
				}
			}
			require.ElementsMatch(mt, []string{"sub-1", "sub-2"}, ids)
		})
	}
}
