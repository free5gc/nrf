package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

func TestValidateQueryParametersNFTypes(t *testing.T) {
	tests := []struct {
		name      string
		target    string
		requester string
		want      bool
	}{
		{"existing types", "UDM", "AMF", true},
		{"HSS requester", "UDM", "HSS", true},
		{"SCP requester", "UDM", "SCP", true},
		{"NSACF requester", "UDM", "NSACF", true},
		{"NSSAAF target", "NSSAAF", "AMF", true},
		{"PCSCF requester", "UDM", "PCSCF", true},
		{"ICSCF requester", "UDM", "ICSCF", true},
		{"SCSCF requester", "UDM", "SCSCF", true},
		{"TSCTSF requester", "UDM", "TSCTSF", true},
		{"IP_SM_GW requester", "UDM", "IP_SM_GW", true},
		{"SMS_ROUTER target", "SMS_ROUTER", "AMF", true},
		{"invalid target", "NOT_AN_NF", "AMF", false},
		{"invalid requester", "UDM", "NOT_AN_NF", false},
		{"missing target", "", "AMF", false},
		{"missing requester", "UDM", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query := url.Values{
				"target-nf-type":    {tt.target},
				"requester-nf-type": {tt.requester},
			}

			if got := validateQueryParameters(query); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidNfTypeAdditionalModelValues(t *testing.T) {
	for _, nfType := range []models.Nrf_NFMgmt_NFType{
		models.Nrf_NFMgmt_NFType_IP_SM_GW,
		models.Nrf_NFMgmt_NFType_SMS_ROUTER,
	} {
		if !validNfType(nfType) {
			t.Errorf("validNfType(%q) = false; want true", nfType)
		}
	}
}

func TestBSFIPv6PrefixDiscovery(t *testing.T) {
	mt := setupSingleSourceMock(t)
	p := &Processor{}
	prefixRange := func(start, end string) bson.M {
		return bson.M{"start": start, "end": end}
	}
	profile := func(id string, ranges ...bson.M) bson.D {
		record := testProfile(id, "BSF", "REGISTERED")
		if ranges != nil {
			record = append(record, bson.E{Key: "bsfInfo", Value: bson.M{"ipv6PrefixRanges": ranges}})
		}
		return record
	}

	// TS 29.510, Table 6.1.6.2.23-1: the range includes all addresses in both endpoint prefixes.
	const query = "8000::/64"
	cidr := profile(listTestID, prefixRange("7fff::/16", query))
	// An existing registration from 2001:db8:: to the largest IPv6 address.
	legacy := profile(listTestOtherID, prefixRange(
		"42540766411282592856903984951653826560", "340282366920938463463374607431768211455"))
	split := profile("3c4e0707-4f7d-4c20-9b7a-27ea3777cbbb",
		prefixRange("8000::/128", "8000::/65"),
		prefixRange("8000::8000:0:0:1/128", "8000::ffff:ffff:ffff:ffff/128"))
	unrestricted := profile("4c4e0707-4f7d-4c20-9b7a-27ea3777cbbb")

	for _, tc := range []struct {
		name   string
		prefix string
		reply  []bson.D
		status int
		cause  string
	}{
		{
			"matching ranges and unrestricted BSF", query,
			[]bson.D{profileBatch(cidr, legacy, split, unrestricted)},
			http.StatusOK, "",
		},
		{"no single range covers the prefix", query, []bson.D{profileBatch(split)}, http.StatusOK, ""},
		{"invalid prefix", "8000::/129", nil, http.StatusBadRequest, "OPTIONAL_QUERY_PARAM_INCORRECT"},
		{"database failure", query, []bson.D{mtest.CreateCommandErrorResponse(mtest.CommandError{
			Code: 2, Message: "injected database failure",
		})}, http.StatusInternalServerError, "SYSTEM_FAILURE"},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			mt.AddMockResponses(tc.reply...)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			p.HandleNFDiscoveryRequest(c, url.Values{
				"target-nf-type": {"BSF"}, "requester-nf-type": {"PCF"}, "ue-ipv6-prefix": {tc.prefix},
			})
			require.Equal(mt, tc.status, rec.Code, rec.Body.String())

			if tc.status != http.StatusOK {
				require.Contains(mt, rec.Header().Get("Content-Type"), "application/problem+json")
				var problem models.ProblemDetails
				require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &problem))
				require.Equal(mt, tc.cause, problem.Cause)
				if tc.status == http.StatusBadRequest {
					require.Equal(mt, []models.InvalidParam{{Param: "query: ue-ipv6-prefix"}}, problem.InvalidParams)
					assertCollections(mt)
				}
				return
			}

			assertCollections(mt, "find:NfProfile")
			filter := mt.GetAllStartedEvents()[0].Command.Lookup("filter").Document().String()
			require.NotContains(mt, filter, "ipv6PrefixRanges")
			var result models.Nrf_NFDisc_SearchResult
			require.NoError(mt, json.Unmarshal(rec.Body.Bytes(), &result))
			require.NotNil(mt, result.NfInstances, "NFDiscover must send an array even when no profile matches")
			if tc.name == "no single range covers the prefix" {
				require.Empty(mt, result.NfInstances)
				return
			}
			require.Len(mt, result.NfInstances, 3)
			require.Equal(mt, listTestID, result.NfInstances[0].NfInstanceId)
			require.Equal(mt, query, result.NfInstances[0].BsfInfo.Ipv6PrefixRanges[0].End)
			require.Equal(mt, listTestOtherID, result.NfInstances[1].NfInstanceId)
			require.Equal(mt, "2001:db8::/128", result.NfInstances[1].BsfInfo.Ipv6PrefixRanges[0].Start)
			require.Equal(mt, "4c4e0707-4f7d-4c20-9b7a-27ea3777cbbb", result.NfInstances[2].NfInstanceId)
		})
	}
}

func TestRegisterBSFIPv6PrefixRange(t *testing.T) {
	mt := setupSingleSourceMock(t)
	p := &Processor{}
	mt.Run("replace profile without bsfInfo", func(mt *mtest.T) {
		mongoapi.Client = mt.Client
		mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}),
			noSubscriberBatch(), noSubscriberBatch())
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		p.NFRegisterProcedure(c, &models.Nrf_NFMgmt_NFProfile{
			NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_BSF,
			NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
		})
		require.Equal(mt, http.StatusOK, rec.Code, rec.Body.String())
		assertCollections(mt, "update:NfProfile", "find:Subscriptions", "find:Subscriptions")
		updates, err := mt.GetAllStartedEvents()[0].Command.Lookup("updates").Array().Values()
		require.NoError(mt, err)
		replacement := updates[0].Document().Lookup("u").Document()
		require.Equal(mt, listTestID, replacement.Lookup("nfInstanceId").StringValue())
		require.Zero(mt, replacement.Lookup("bsfInfo").Type)
	})

	for _, tc := range []struct {
		end    string
		status int
	}{
		{"8000::/64", http.StatusCreated},
		{"8000::/129", http.StatusBadRequest},
	} {
		mt.Run(tc.end, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			if tc.status == http.StatusCreated {
				mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1},
					bson.E{Key: "upserted", Value: bson.A{bson.M{"index": 0, "_id": listTestID}}}),
					noSubscriberBatch(), noSubscriberBatch())
			}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			p.NFRegisterProcedure(c, &models.Nrf_NFMgmt_NFProfile{
				NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_BSF,
				NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
				BsfInfo: &models.Nrf_NFMgmt_BsfInfo{
					Ipv6PrefixRanges: []models.Nrf_NFMgmt_Ipv6PrefixRange{{Start: "7fff::/16", End: tc.end}},
				},
			})
			require.Equal(mt, tc.status, rec.Code, rec.Body.String())
			if tc.status == http.StatusBadRequest {
				assertCollections(mt)
				return
			}
			require.Equal(mt, nrf_context.GetNfInstanceURI(listTestID), rec.Header().Get("Location"))
			assertCollections(mt, "update:NfProfile", "find:Subscriptions", "find:Subscriptions")
			docs, err := mt.GetAllStartedEvents()[0].Command.Lookup("updates").Array().Values()
			require.NoError(mt, err)
			ranges, err := docs[0].Document().Lookup("u", "bsfInfo", "ipv6PrefixRanges").Array().Values()
			require.NoError(mt, err)
			require.Len(mt, ranges, 1)
			bounds := ranges[0].Document()
			require.Equal(mt, "170135991163610696904058773219554885632", bounds.Lookup("start").StringValue())
			require.Equal(mt, "170141183460469231750134047789593657343", bounds.Lookup("end").StringValue())
			require.Equal(mt, "7fff::/16", bounds.Lookup("prefixes", "start").StringValue())
			require.Equal(mt, tc.end, bounds.Lookup("prefixes", "end").StringValue())
			require.Contains(mt, rec.Body.String(), tc.end)
		})
	}
}
