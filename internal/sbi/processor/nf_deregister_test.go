package processor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/sbi/consumer"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

const (
	listTestDB      = "nrf_single_source_test"
	listTestURI     = "http://127.0.0.1:8000/nnrf-nfm/v1/nf-instances"
	listTestID      = "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"
	listTestOtherID = "2c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"
)

func setupSingleSourceMock(t *testing.T) *mtest.T {
	t.Helper()
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
		mongoapi.Client = savedClient
	})
	mongoapi.Client = nil
	require.NoError(t, mongoapi.SetMongoDB(listTestDB, "mongodb://127.0.0.1:1"))
	require.NoError(t, mongoapi.Client.Disconnect(context.Background()))
	factory.NrfConfig = &factory.Config{Configuration: &factory.Configuration{
		MongoDBName: listTestDB,
		Sbi:         &factory.Sbi{Scheme: "http", RegisterIPv4: "127.0.0.1", Port: 8000},
	}}
	return mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
}

func profileBatch(records ...bson.D) bson.D {
	return mtest.CreateCursorResponse(0, listTestDB+".NfProfile", mtest.FirstBatch, records...)
}

func noSubscriberBatch() bson.D {
	return mtest.CreateCursorResponse(0, listTestDB+".Subscriptions", mtest.FirstBatch)
}

func testProfile(id, nfType, status string) bson.D {
	return bson.D{
		{Key: "nfInstanceId", Value: id},
		{Key: "nfType", Value: nfType},
		{Key: "nfStatus", Value: status},
	}
}

func assertCollections(mt *mtest.T, expected ...string) {
	mt.Helper()
	events := mt.GetAllStartedEvents()
	var collections []string
	for _, event := range events {
		collections = append(collections, event.CommandName+":"+event.Command.Lookup(event.CommandName).StringValue())
	}
	require.Equal(mt, expected, collections)
}

func TestNFDeregisterSingleSource(t *testing.T) {
	mt := setupSingleSourceMock(t)
	p := &Processor{}
	profile := profileBatch(testProfile(listTestID, "AMF", "REGISTERED"))
	failure := mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "injected database failure"})
	for _, tc := range []struct {
		name      string
		responses []bson.D
		status    int
		commands  []string
	}{
		{
			name: "success",
			responses: []bson.D{
				profile, mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}),
				noSubscriberBatch(), noSubscriberBatch(),
			},
			status:   http.StatusNoContent,
			commands: []string{"find:NfProfile", "delete:NfProfile", "find:Subscriptions", "find:Subscriptions"},
		},
		{
			name: "already missing", responses: []bson.D{profileBatch()},
			status: http.StatusNotFound, commands: []string{"find:NfProfile"},
		},
		{
			name:      "concurrent delete",
			responses: []bson.D{profile, mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0})},
			status:    http.StatusNotFound, commands: []string{"find:NfProfile", "delete:NfProfile"},
		},
		{
			name: "lookup failure", responses: []bson.D{failure},
			status: http.StatusInternalServerError, commands: []string{"find:NfProfile"},
		},
		{
			name: "delete failure", responses: []bson.D{profile, failure},
			status: http.StatusInternalServerError, commands: []string{"find:NfProfile", "delete:NfProfile"},
		},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			mt.AddMockResponses(tc.responses...)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			p.HandleNFDeregisterRequest(c, listTestID)
			c.Writer.WriteHeaderNow()
			require.Equal(mt, tc.status, rec.Code)
			if tc.status == http.StatusNoContent {
				require.Empty(mt, rec.Body.String())
			} else {
				require.Contains(mt, rec.Header().Get("Content-Type"), "application/problem+json")
				if tc.status == http.StatusInternalServerError {
					require.Contains(mt, rec.Body.String(), "SYSTEM_FAILURE")
				} else {
					require.NotContains(mt, rec.Body.String(), "RESOURCE_URI_STRUCTURE_NOT_FOUND")
				}
			}
			assertCollections(mt, tc.commands...)
		})
	}
}

func TestNFListSingleSource(t *testing.T) {
	mt := setupSingleSourceMock(t)
	p := &Processor{}
	a := testProfile(listTestID, "AMF", "REGISTERED")
	b := testProfile(listTestOtherID, "SMF", "SUSPENDED")
	aURL := nrf_context.GetNfInstanceURI(listTestID)
	bURL := nrf_context.GetNfInstanceURI(listTestOtherID)

	for _, tc := range []struct {
		name, nfType string
		limit        int
		records      []bson.D
		expected     string
	}{
		{
			name: "all registered profiles", records: []bson.D{a, b},
			expected: `{"_links":{"self":{"href":"` + listTestURI + `"},` +
				`"item":[{"href":"` + aURL + `"},{"href":"` + bURL + `"}]},"totalItemCount":2}`,
		},
		{
			name: "type filter", nfType: "SMF", records: []bson.D{b},
			expected: `{"_links":{"self":{"href":"` + listTestURI + `?nf-type=SMF"},` +
				`"item":[{"href":"` + bURL + `"}]},"totalItemCount":1}`,
		},
		{
			name: "limit keeps total", limit: 1, records: []bson.D{a, b},
			expected: `{"_links":{"self":{"href":"` + listTestURI + `?limit=1"},` +
				`"item":[{"href":"` + aURL + `"}]},"totalItemCount":2}`,
		},
		{
			name: "combined type and limit", nfType: "AMF", limit: 1, records: []bson.D{a},
			expected: `{"_links":{"self":{"href":"` + listTestURI + `?limit=1&nf-type=AMF"},` +
				`"item":[{"href":"` + aURL + `"}]},"totalItemCount":1}`,
		},
		{
			name: "deduplicates legacy records", records: []bson.D{a, a, b},
			expected: `{"_links":{"self":{"href":"` + listTestURI + `"},` +
				`"item":[{"href":"` + aURL + `"},{"href":"` + bURL + `"}]},"totalItemCount":2}`,
		},
		{name: "empty", expected: `{"totalItemCount":0}`},
		{name: "empty filtered", nfType: "UPF", limit: 1, expected: `{"totalItemCount":0}`},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			mt.AddMockResponses(profileBatch(tc.records...))
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			p.HandleGetNFInstancesRequest(c, tc.nfType, tc.limit)
			require.Equal(mt, http.StatusOK, rec.Code)
			require.Equal(mt, "application/3gppHal+json", rec.Header().Get("Content-Type"))
			require.JSONEq(mt, tc.expected, rec.Body.String())
			assertCollections(mt, "find:NfProfile")
			cmd := mt.GetAllStartedEvents()[0].Command
			require.EqualValues(mt, 1, cmd.Lookup("projection", "nfInstanceId").Int32())
			require.EqualValues(mt, 1, cmd.Lookup("sort", "nfInstanceId").Int32())
			if tc.nfType != "" {
				require.Equal(mt, tc.nfType, cmd.Lookup("filter", "nfType").StringValue())
			}
		})
	}
	mt.Run("database failure is not empty success", func(mt *mtest.T) {
		mongoapi.Client = mt.Client
		mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{
			Code: 2, Message: "injected database failure",
		}))
		list, problem := p.GetNFInstancesProcedure("", 0)
		require.Nil(mt, list)
		require.EqualValues(mt, http.StatusInternalServerError, problem.Status)
		require.Equal(mt, "SYSTEM_FAILURE", problem.Cause)
		assertCollections(mt, "find:NfProfile")
	})
	mt.Run("invalid stored record", func(mt *mtest.T) {
		mongoapi.Client = mt.Client
		mt.AddMockResponses(profileBatch(bson.D{{Key: "nfType", Value: "AMF"}}))
		list, problem := p.GetNFInstancesProcedure("", 0)
		require.Nil(mt, list)
		require.EqualValues(mt, http.StatusInternalServerError, problem.Status)
		assertCollections(mt, "find:NfProfile")
	})
}

func TestNFRegisterSingleSource(t *testing.T) {
	mt := setupSingleSourceMock(t)
	p := &Processor{}
	for _, tc := range []struct {
		name      string
		responses []bson.D
		status    int
		commands  []string
	}{
		{
			name: "success",
			responses: []bson.D{
				profileBatch(), mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}),
				noSubscriberBatch(), noSubscriberBatch(),
			},
			status:   http.StatusCreated,
			commands: []string{"find:NfProfile", "insert:NfProfile", "find:Subscriptions", "find:Subscriptions"},
		},
		{
			name: "failed insert",
			responses: []bson.D{
				profileBatch(),
				mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 2, Message: "injected database failure"}),
			},
			status: http.StatusInternalServerError, commands: []string{"find:NfProfile", "insert:NfProfile"},
		},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			mt.AddMockResponses(tc.responses...)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			p.NFRegisterProcedure(c, &models.Nrf_NFMgmt_NFProfile{
				NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_AMF,
				NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
			})
			require.Equal(mt, tc.status, rec.Code, rec.Body.String())
			if tc.status == http.StatusCreated {
				require.Equal(mt, nrf_context.GetNfInstanceURI(listTestID), rec.Header().Get("Location"))
			} else {
				require.Empty(mt, rec.Header().Get("Location"))
			}
			assertCollections(mt, tc.commands...)
		})
	}
}

func TestNFSweepSingleSource(t *testing.T) {
	mt := setupSingleSourceMock(t)
	mt.Run("drops suspended profile without URI write", func(mt *mtest.T) {
		mongoapi.Client = mt.Client
		mt.AddMockResponses(
			mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0}, bson.E{Key: "nModified", Value: 0}),
			mtest.CreateSuccessResponse(bson.E{Key: "value", Value: testProfile(listTestID, "AMF", "SUSPENDED")}),
			mtest.CreateSuccessResponse(bson.E{Key: "value", Value: nil}),
			profileBatch(), noSubscriberBatch(), noSubscriberBatch(),
		)
		p := &Processor{}
		p.DropStaleSuspendedNfProfiles(context.Background())
		assertCollections(mt, "update:NfProfile", "findAndModify:NfProfile", "findAndModify:NfProfile",
			"find:NfProfile", "find:Subscriptions", "find:Subscriptions")
	})
}

type notificationApp struct {
	ProcessorNrf
	client *consumer.Consumer
}

func (a notificationApp) Consumer() *consumer.Consumer {
	return a.client
}

func TestSweepNotificationBeforeReregistration(t *testing.T) {
	mt := setupSingleSourceMock(t)
	mt.Run("in-flight deregistration", func(mt *mtest.T) {
		mongoapi.Client = mt.Client
		client, err := consumer.NewConsumer(nil)
		require.NoError(mt, err)
		p := &Processor{ProcessorNrf: notificationApp{client: client}}

		factory.NrfConfig.Configuration.DefaultPlmnId = models.PlmnId{Mcc: "208", Mnc: "93"}
		const base = "http://subscriber.test"
		subs := mtest.CreateCursorResponse(0, listTestDB+".Subscriptions", mtest.FirstBatch, bson.D{
			{Key: "subscriptionId", Value: "observer"},
			{Key: "nfStatusNotificationUri", Value: base + "/observer"},
			{Key: "subscrCond", Value: bson.M{"nfType": "UDR"}},
			{Key: "reqNfType", Value: "SMF"},
		})
		dropped := append(testProfile(listTestID, "UDR", "SUSPENDED"),
			bson.E{Key: "ipv4Addresses", Value: bson.A{"127.0.0.12"}},
			bson.E{Key: "suspendedAt", Value: "1999-01-01T00:00:00Z"})
		mt.AddMockResponses(
			mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 0}, bson.E{Key: "nModified", Value: 0}),
			mtest.CreateSuccessResponse(bson.E{Key: "value", Value: dropped}),
			mtest.CreateSuccessResponse(bson.E{Key: "value", Value: nil}),
			profileBatch(), subs, noSubscriberBatch(),
			profileBatch(), mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}), subs, noSubscriberBatch(),
		)

		synctest.Test(mt.T, func(t *testing.T) {
			openapi.InterceptInnerHttp2Client(t, false)
			defer gock.Off()
			release := make(chan struct{})
			var received []models.Nrf_NFMgmt_NotificationData
			gock.New(base).Post("/observer").Times(2).Reply(http.StatusNoContent).Map(func(r *http.Response) *http.Response {
				var data models.Nrf_NFMgmt_NotificationData
				if err := json.NewDecoder(r.Request.Body).Decode(&data); err != nil {
					t.Error(err)
				}
				if data.Event == models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED {
					<-release
				}
				received = append(received, data)
				return r
			})

			go p.DropStaleSuspendedNfProfiles(context.Background())
			synctest.Wait() // The sweep passed the existence check and is waiting for the subscriber.
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			go p.HandleNFRegisterRequest(c, &models.Nrf_NFMgmt_NFProfile{
				NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_UDR,
				NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED, Ipv4Addresses: []string{"127.0.0.13"},
			})
			synctest.Wait()
			close(release)
			synctest.Wait()

			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			require.Len(t, received, 2)
			require.Equal(t, models.Nrf_NFMgmt_NotificationEventType_DEREGISTERED, received[0].Event)
			require.Nil(t, received[0].NfProfile)
			require.Equal(t, models.Nrf_NFMgmt_NotificationEventType_REGISTERED, received[1].Event)
			require.NotNil(t, received[1].NfProfile)
			require.Equal(t, []string{"127.0.0.13"}, received[1].NfProfile.Ipv4Addresses)
			for _, data := range received {
				require.Equal(t, listTestURI+"/"+listTestID, data.NfInstanceUri)
				require.NotNil(t, data.SubscriptionContext)
				require.Equal(t, "observer", data.SubscriptionContext.SubscriptionId)
			}
		})
	})
}
