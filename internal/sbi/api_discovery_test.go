package sbi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/sbi/processor"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

type discoveryTestServer struct {
	ServerNrf
}

func (discoveryTestServer) Processor() *processor.Processor {
	return &processor.Processor{}
}

// This test runs the HTTP discovery route against a fresh, disposable database.
func TestDiscoveryServiceDomainsMongo(t *testing.T) {
	uri := os.Getenv("NRF_DISCOVERY_MONGO_URI")
	if uri == "" {
		t.Skip("set NRF_DISCOVERY_MONGO_URI to run the MongoDB discovery test")
	}
	dbName := "nrf_discovery_" + primitive.NewObjectID().Hex()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	mongoapi.Client = nil
	factory.NrfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
		mongoapi.Client = savedClient
	})
	require.NoError(t, mongoapi.SetMongoDB(dbName, uri))
	client := mongoapi.Client
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		defer func() { require.NoError(t, client.Disconnect(cleanupCtx)) }()
		require.NoError(t, client.Database(dbName).Drop(cleanupCtx))
	})
	require.NoError(t, client.Ping(ctx, nil))

	const requestedName = "nudm-sdm"
	const otherName = "nudm-uecm"
	const fqdn = "amf.core.example"
	service := func(id, name, status string, domains ...string) bson.M {
		svc := bson.M{
			"serviceInstanceId": id, "serviceName": name, "nfServiceStatus": status, "scheme": "http",
			"versions": bson.A{bson.M{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}},
		}
		if len(domains) > 0 {
			svc["allowedNfDomains"] = domains
		}
		return svc
	}
	denied := service("denied", requestedName, "REGISTERED", `^other\.core\.example$`)
	allowedOther := service("other", otherName, "REGISTERED", fqdn)
	unrestricted := service("unrestricted", requestedName, "REGISTERED")
	tests := []struct {
		name      string
		services  bson.A
		domains   []string
		queryName string
		queryFQDN string
		want      []string
	}{
		{"split match", bson.A{denied, allowedOther}, nil, requestedName, fqdn, nil},
		{
			"same service with a domain pattern",
			bson.A{denied, allowedOther, service("allowed", requestedName, "REGISTERED", `^(?=amf\.)amf\.core\.example$`)},
			[]string{`^other\.core\.example$`},
			requestedName, fqdn,
			[]string{"allowed"},
		},
		{"no domain restriction", bson.A{unrestricted}, nil, requestedName, fqdn, []string{"unrestricted"}},
		{"inherited domain matches", bson.A{unrestricted}, []string{fqdn}, requestedName, fqdn, []string{"unrestricted"}},
		{
			"inherited domain denies",
			bson.A{unrestricted, allowedOther},
			[]string{`^other\.core\.example$`},
			requestedName, fqdn, nil,
		},
		{
			"suspended service",
			bson.A{service("suspended", requestedName, "SUSPENDED", fqdn), allowedOther},
			nil, requestedName, fqdn, nil,
		},
		{"name only", bson.A{unrestricted, allowedOther}, nil, requestedName, "", []string{"unrestricted"}},
		{"FQDN only", bson.A{denied, allowedOther}, nil, "", fqdn, []string{"other"}},
	}

	server := &Server{ServerNrf: discoveryTestServer{}}
	router := gin.New()
	applyRoutes(router.Group(factory.NrfDiscResUriPrefix), server.getNfDiscoveryRoutes())
	const id = "62af7645-b1b1-4029-981f-8b3ea2026b0c"
	collection := client.Database(dbName).Collection(nrf_context.NfProfileCollName)
	search := func(query url.Values) *httptest.ResponseRecorder {
		query.Set("target-nf-type", "UDM")
		query.Set("requester-nf-type", "AMF")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx,
			http.MethodGet, factory.NrfDiscResUriPrefix+"/nf-instances?"+query.Encode(), nil,
		))
		return rec
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := bson.M{
				"nfInstanceId": id, "nfType": "UDM", "nfStatus": "REGISTERED",
				"fqdn": "udm.core.example", "nfServices": tt.services,
			}
			if tt.domains != nil {
				profile["allowedNfDomains"] = tt.domains
			}
			_, err := collection.DeleteMany(ctx, bson.M{"nfInstanceId": id})
			require.NoError(t, err)
			_, err = collection.InsertOne(ctx, profile)
			require.NoError(t, err)

			query := url.Values{}
			if tt.queryName != "" {
				query.Set("service-names", tt.queryName)
			}
			if tt.queryFQDN != "" {
				query.Set("requester-nf-instance-fqdn", tt.queryFQDN)
			}
			rec := search(query)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var result models.Nrf_NFDisc_SearchResult
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
			require.NotNil(t, result.NfInstances, "nfInstances must be a JSON array")
			if len(tt.want) == 0 {
				require.Empty(t, result.NfInstances)
				return
			}
			require.Len(t, result.NfInstances, 1)
			require.Equal(t, id, result.NfInstances[0].NfInstanceId)
			var services []string
			for _, svc := range result.NfInstances[0].NfServices {
				services = append(services, svc.ServiceInstanceId)
			}
			require.Equal(t, tt.want, services)
			require.NotContains(t, rec.Body.String(), "allowedNfDomains")
		})
	}

	t.Run("service map response", func(t *testing.T) {
		const mapID = "adc6a063-8327-42dc-a5f6-d3f5ad9cef26"
		_, err := collection.InsertOne(ctx, bson.M{
			"nfInstanceId": mapID, "nfType": "UDM", "nfStatus": "REGISTERED", "fqdn": "udm-map.core.example",
			"nfServiceList": bson.M{"unrestricted": unrestricted, "denied": denied, "other": allowedOther},
		})
		require.NoError(t, err)
		rec := search(url.Values{
			"target-nf-instance-id":      {mapID},
			"requester-features":         {"20"}, // Service-Map is feature 6.
			"service-names":              {requestedName},
			"requester-nf-instance-fqdn": {fqdn},
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var result models.Nrf_NFDisc_SearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
		require.Len(t, result.NfInstances, 1)
		require.Equal(t, mapID, result.NfInstances[0].NfInstanceId)
		require.Len(t, result.NfInstances[0].NfServiceList, 1)
		require.Contains(t, result.NfInstances[0].NfServiceList, "unrestricted")
	})

	t.Run("empty requester FQDN", func(t *testing.T) {
		rec := search(url.Values{"requester-nf-instance-fqdn": {""}})
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var problem models.ProblemDetails
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem))
		require.Equal(t, "INVALID_QUERY_PARAM", problem.Cause)
	})
}
