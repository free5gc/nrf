package processor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

func TestNFRegisterRejectsUnauthorizedBeforeDatabase(t *testing.T) {
	const targetID = "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"
	const otherID = "f7790e3e-b251-4dc5-9fa4-6efee9248a80"

	savedConfig := factory.NrfConfig
	savedClient := mongoapi.Client

	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
		mongoapi.Client = savedClient
	})

	// Initialize the mongoapi database name without
	// requiring a running MongoDB server.
	mongoapi.Client = nil
	require.NoError(t, mongoapi.SetMongoDB(
		"nrf_issue_1222_test",
		"mongodb://127.0.0.1:1",
	))
	require.NoError(t,
		mongoapi.Client.Disconnect(context.Background()))

	factory.NrfConfig = &factory.Config{
		Configuration: &factory.Configuration{
			Sbi: &factory.Sbi{
				Scheme:               "https",
				OAuth:                true,
				RegistrationAuthMode: "mtls",
			},
			DefaultPlmnId: models.PlmnId{
				Mcc: "001",
				Mnc: "01",
			},
		},
	}

	// This represents an authenticated NF with
	// a different NF Instance ID.
	otherCert := &x509.Certificate{
		URIs: []*url.URL{
			{Scheme: "urn", Opaque: "uuid:" + otherID},
		},
		DNSNames:   []string{"amf.example.com"},
		Extensions: []pkix.Extension{nfTypesTestExtension(t, "AMF")},
	}

	verifiedNonOwner := &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{
			{otherCert},
		},
	}

	tests := []struct {
		name     string
		scheme   string
		oauth    bool
		tlsState *tls.ConnectionState
		want     int
	}{
		{
			name:     "OAuth HTTPS missing identity",
			scheme:   "https",
			oauth:    true,
			tlsState: nil,
			want:     http.StatusUnauthorized,
		},
		{
			name:     "OAuth HTTPS non-owner",
			scheme:   "https",
			oauth:    true,
			tlsState: verifiedNonOwner,
			want:     http.StatusForbidden,
		},
		{
			name:     "HTTPS without authenticated client",
			scheme:   "https",
			oauth:    false,
			tlsState: &tls.ConnectionState{},
			want:     http.StatusUnauthorized,
		},
		{
			name:     "HTTP without authenticated client",
			scheme:   "http",
			oauth:    false,
			tlsState: nil,
			want:     http.StatusUnauthorized,
		},
		{
			name:     "OAuth enabled over untrusted HTTP",
			scheme:   "http",
			oauth:    true,
			tlsState: nil,
			want:     http.StatusUnauthorized,
		},
	}

	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))

	for _, tt := range tests {
		mt.Run(tt.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			factory.NrfConfig.Configuration.Sbi.Scheme = tt.scheme
			factory.NrfConfig.Configuration.Sbi.OAuth = tt.oauth
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)

			c.Request = httptest.NewRequestWithContext(
				context.Background(), http.MethodPut,
				"/nnrf-nfm/v1/nf-instances/"+targetID,
				nil,
			)
			c.Request.TLS = tt.tlsState
			c.Request.Header.Set("X-SSL-Client-Verify", "SUCCESS")
			c.Request.Header.Set("X-NF-Instance-ID", targetID)

			profile := &models.Nrf_NFMgmt_NFProfile{
				NfInstanceId: targetID,
				NfType:       models.Nrf_NFMgmt_NFType_AMF,
				NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
			}

			p := &Processor{}
			p.NFRegisterProcedure(c, profile)
			require.Empty(mt, recorder.Header().Get("Location"))
			require.Equal(mt, targetID, profile.NfInstanceId)
			require.Zero(mt, profile.HeartBeatTimer)

			if recorder.Code != tt.want {
				mt.Errorf(
					"HTTP status = %d, want %d; body = %s",
					recorder.Code, tt.want,
					recorder.Body.String(),
				)
			}
			if tt.want == http.StatusUnauthorized {
				require.Equal(mt, `TLS-Client-Cert realm="nnrf-nfm"`, recorder.Header().Get("WWW-Authenticate"))
				require.Equal(mt, "no-store", recorder.Header().Get("Cache-Control"))
			} else {
				require.Empty(mt, recorder.Header().Get("WWW-Authenticate"))
			}

			// Unauthorized requests must not reach
			// MongoDB, including the urilist collection.
			events := mt.GetAllStartedEvents()
			if len(events) != 0 {
				mt.Errorf(
					"unauthorized request executed %d MongoDB commands; want 0",
					len(events),
				)
			}
		})
	}
}
