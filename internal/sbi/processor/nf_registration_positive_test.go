package processor

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/oauth"
	"github.com/free5gc/util/mongoapi"
)

func TestNFRegisterAuthorizedResponses(t *testing.T) {
	const (
		nfID   = "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"
		dbName = "nrf_issue_1222_positive"
	)

	savedConfig := factory.NrfConfig
	savedClient := mongoapi.Client
	savedContext := *nrf_context.GetSelf()

	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
		mongoapi.Client = savedClient
		*nrf_context.GetSelf() = savedContext
	})

	// Initialize mongoapi without a running database.
	mongoapi.Client = nil
	require.NoError(t, mongoapi.SetMongoDB(
		dbName, "mongodb://127.0.0.1:1",
	))
	require.NoError(t,
		mongoapi.Client.Disconnect(context.Background()))

	// Prepare the root CA used by the existing
	// SignNFCert() registration behavior.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	root, err := oauth.GenerateRootCertificate("", key)
	require.NoError(t, err)

	root.IsCA = true
	root.BasicConstraintsValid = true
	root.KeyUsage = x509.KeyUsageCertSign

	rootDER, err := x509.CreateCertificate(
		rand.Reader, root, root, &key.PublicKey, key,
	)
	require.NoError(t, err)

	root, err = x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	nrf_context.GetSelf().RootCert = root
	nrf_context.GetSelf().RootPrivKey = key

	factory.NrfConfig = &factory.Config{
		Configuration: &factory.Configuration{
			MongoDBName: dbName,
			Sbi: &factory.Sbi{
				Scheme:               "https",
				OAuth:                true,
				NfCertBasePath:       t.TempDir(),
				RegistrationAuthMode: "mtls",
			},
			DefaultPlmnId: models.PlmnId{
				Mcc: "001",
				Mnc: "01",
			},
		},
	}

	identity, err := url.Parse("urn:uuid:" + nfID)
	require.NoError(t, err)

	cert := &x509.Certificate{
		URIs:       []*url.URL{identity},
		DNSNames:   []string{"amf.example.com"},
		Extensions: []pkix.Extension{nfTypesTestExtension(t, "AMF")},
	}

	// Simulated authenticated TLS state.
	// A real handshake test will be needed separately.
	verifiedOwner := &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{cert}},
	}

	mt := mtest.New(t, mtest.NewOptions().
		ClientType(mtest.Mock))

	for _, tc := range []struct {
		name     string
		existing bool
		scheme   string
		oauth    bool
		want     int
	}{
		{
			"HTTPS mTLS first registration",
			false, "https", true, http.StatusCreated,
		},
		{
			"HTTPS mTLS re-registration",
			true, "https", true, http.StatusOK,
		},
		{
			"Default HTTP OAuth first registration",
			false, "http", true, http.StatusCreated,
		},
		{
			"Default HTTP OAuth re-registration",
			true, "http", true, http.StatusOK,
		},
		{
			"HTTP without OAuth first registration",
			false, "http", false, http.StatusCreated,
		},
		{
			"HTTP without OAuth re-registration",
			true, "http", false, http.StatusOK,
		},
		{
			"HTTPS mTLS without OAuth first registration",
			false, "https", false, http.StatusCreated,
		},
		{
			"HTTPS mTLS without OAuth re-registration",
			true, "https", false, http.StatusOK,
		},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			factory.NrfConfig.Configuration.Sbi.Scheme = tc.scheme
			factory.NrfConfig.Configuration.Sbi.OAuth = tc.oauth
			if tc.scheme == "http" {
				factory.NrfConfig.Configuration.Sbi.RegistrationAuthMode = "legacy"
			} else {
				factory.NrfConfig.Configuration.Sbi.RegistrationAuthMode = "mtls"
			}

			subNS := dbName + ".Subscriptions"

			if tc.existing {
				// Atomic replacement returns the preimage for a registered NF.
				mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "value", Value: bson.D{
					{Key: "nfInstanceId", Value: nfID},
					{Key: "nfType", Value: "AMF"},
					{Key: "nfStatus", Value: "REGISTERED"},
				}}))
			} else {
				mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "value", Value: nil}))
			}

			// No NF status subscribers in this test.
			mt.AddMockResponses(
				mtest.CreateCursorResponse(
					0, subNS, mtest.FirstBatch,
				),
				mtest.CreateCursorResponse(
					0, subNS, mtest.FirstBatch,
				),
			)

			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequestWithContext(
				context.Background(), http.MethodPut,
				"/nnrf-nfm/v1/nf-instances/"+nfID,
				nil,
			)
			if tc.scheme == "https" {
				c.Request.TLS = verifiedOwner
			} else {
				c.Request.TLS = nil
			}

			profile := &models.Nrf_NFMgmt_NFProfile{
				NfInstanceId: nfID,
				NfType:       models.Nrf_NFMgmt_NFType_AMF,
				NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
			}

			p := &Processor{}
			p.NFRegisterProcedure(c, profile)

			require.Equal(mt, tc.want, recorder.Code,
				recorder.Body.String())
			require.Contains(mt,
				recorder.Header().Get("Location"), nfID)

			// Assert the expected MongoDB command sequence.
			var commands []string
			for _, event := range mt.GetAllStartedEvents() {
				commands = append(commands, event.CommandName)
			}

			wantCommands := []string{
				"findAndModify",
				"find", "find",
			}

			require.Equal(mt, wantCommands, commands)
		})
	}
}
