package processor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/db/mocks"
	"github.com/free5gc/nrf/internal/sbi/consumer"
	"github.com/free5gc/nrf/pkg/app"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

type dbTestApp struct {
	app.App
	store db.NrfDbOperation
	nrf   nrf_context.NRFContext
}

func (a *dbTestApp) Db() db.NrfDbOperation            { return a.store }
func (a *dbTestApp) Context() *nrf_context.NRFContext { return &a.nrf }
func (a *dbTestApp) Consumer() *consumer.Consumer     { return nil }

func dbTestProcessor(t *testing.T) (*Processor, *mocks.MockNrfDbOperation) {
	t.Helper()
	if factory.NrfConfig == nil {
		factory.NrfConfig = &factory.Config{Configuration: &factory.Configuration{Sbi: &factory.Sbi{Scheme: "http"}}}
		t.Cleanup(func() { factory.NrfConfig = nil })
	}
	store := mocks.NewMockNrfDbOperation(gomock.NewController(t))
	return &Processor{ProcessorNrf: &dbTestApp{store: store}}, store
}

func dbTestRequest() (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	return c, w
}

func TestDiscoveryPreservesQueryValuesAndErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		cause  string
	}{
		{"query", &db.InvalidQueryError{Err: errors.New("legacy filter text")}, 400, "INVALID_QUERY_PARAM"},
		{"database", errors.New("legacy database text"), 500, "SYSTEM_FAILURE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, store := dbTestProcessor(t)
			c, w := dbTestRequest()
			values := url.Values{
				"target-nf-type": {"AMF"}, "requester-nf-type": {"SMF"},
				"dnn": {""}, "data-set": {"SUBSCRIPTION", "POLICY"}, "upf-iwk-eps-ind": {"false"},
			}
			store.EXPECT().DiscoverNfProfiles(c.Request.Context(), db.NfDiscoveryQuery{
				TargetNfType: []string{"AMF"}, RequesterNfType: []string{"SMF"},
				Dnn: []string{""}, DataSet: []string{"SUBSCRIPTION", "POLICY"}, UpfIwkEpsInd: []string{"false"},
			}).Return(nil, tc.err)
			p.NFDiscoveryProcedure(c, values)
			require.Equal(t, tc.status, w.Code)
			require.Contains(t, w.Body.String(), tc.cause)
			require.Contains(t, w.Body.String(), tc.err.Error())
		})
	}
}

func TestSubscriptionPatchPreservesRawJSONAndLegacy204(t *testing.T) {
	p, store := dbTestProcessor(t)
	c, w := dbTestRequest()
	raw := []byte(`[{"op":"add","path":"","value":null,"extra":9007199254740993}]`)
	store.EXPECT().PatchSubscription(c.Request.Context(), "sub", json.RawMessage(raw)).
		Return(nil, &db.PatchError{Err: errors.New("legacy patch error")})
	p.HandleUpdateSubscriptionRequest(c, "sub", raw)
	c.Writer.WriteHeaderNow()
	require.Equal(t, http.StatusNoContent, w.Code)
}

func TestDuplicateSubscriptionKeepsLegacy500(t *testing.T) {
	p, store := dbTestProcessor(t)
	c, w := dbTestRequest()
	store.EXPECT().CreateSubscription(c.Request.Context(), gomock.Any()).Return(db.ErrAlreadyExists)
	p.HandleCreateSubscriptionRequest(c, models.Nrf_NFMgmt_SubscriptionData{})
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.Contains(t, w.Body.String(), "CREATE_SUBSCRIPTION_ERROR")
}

func TestProfilePatchDistinguishesWriteAndReadbackErrors(t *testing.T) {
	profile := validTestNfProfile()
	rawProfile, err := json.Marshal(profile)
	require.NoError(t, err)
	var document db.Document
	require.NoError(t, json.Unmarshal(rawProfile, &document))
	patch := json.RawMessage(`[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`)
	for _, tc := range []struct {
		name   string
		err    error
		status int32
	}{
		{"write", &db.PatchError{Err: errors.New("legacy patch text")}, 400},
		{"readback", errors.New("legacy readback text"), 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, store := dbTestProcessor(t)
			ctx := context.Background()
			store.EXPECT().GetNfProfile(ctx, profile.NfInstanceId).Return(document, nil)
			store.EXPECT().RecordNfHeartbeat(gomock.Any(), profile.NfInstanceId, gomock.Any(), gomock.Any()).Return(nil)
			store.EXPECT().PatchNfProfile(ctx, profile.NfInstanceId, patch).Return(nil, tc.err)
			if tc.name == "write" {
				store.EXPECT().GetNfProfile(ctx, profile.NfInstanceId).Return(document, nil)
			}
			_, pd := p.UpdateNFInstanceProcedure(ctx, profile.NfInstanceId, patch)
			require.NotNil(t, pd)
			require.Equal(t, tc.status, pd.Status)
			require.Equal(t, tc.err.Error(), pd.Detail)
		})
	}
}

func TestProfileNotFoundAndLegacyReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"missing", db.ErrNotFound, 404},
		{"log only", errors.New("offline"), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, store := dbTestProcessor(t)
			c, w := dbTestRequest()
			store.EXPECT().GetNfProfile(c.Request.Context(), "profile").Return(nil, tc.err)
			p.GetNFInstanceProcedure(c, "profile")
			require.Equal(t, tc.status, w.Code)
			if tc.status == 200 {
				require.Empty(t, w.Body.String())
			}
		})
	}
}

func TestRegistrationKeeps201And200(t *testing.T) {
	previous := factory.NrfConfig
	factory.NrfConfig = &factory.Config{Configuration: &factory.Configuration{
		Sbi: &factory.Sbi{}, DefaultPlmnId: models.PlmnId{Mcc: "208", Mnc: "93"},
	}}
	t.Cleanup(func() { factory.NrfConfig = previous })
	for _, existed := range []bool{false, true} {
		t.Run(map[bool]string{false: "create", true: "update"}[existed], func(t *testing.T) {
			p, store := dbTestProcessor(t)
			c, w := dbTestRequest()
			profile := validTestNfProfile()
			store.EXPECT().AddUriToList(c.Request.Context(), "AMF", gomock.Any()).Return(nil)
			store.EXPECT().PutNfProfile(c.Request.Context(), profile.NfInstanceId, gomock.Any()).Return(existed, nil)
			store.EXPECT().ListSubscriptionsByFilter(c.Request.Context(), gomock.Any()).Return(nil, nil).AnyTimes()
			if existed {
				store.EXPECT().ClearNfSuspension(gomock.Any(), profile.NfInstanceId).Return(false, nil)
			}
			p.NFRegisterProcedure(c, &profile)
			if existed {
				require.Equal(t, http.StatusOK, w.Code)
			} else {
				require.Equal(t, http.StatusCreated, w.Code)
			}
		})
	}
}
