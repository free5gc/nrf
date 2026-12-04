package sbi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"golang.org/x/net/http2"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/sbi/processor"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

// Set NRF_TEST_MONGODB_URI to run against a laboratory MongoDB. This test only
// creates and drops its own randomly named database, using the production router,
// HTTP/2, verified mTLS and the unchanged registration persistence procedure.
func TestNFRegisterNFTypesRealMongo(t *testing.T) {
	uri := os.Getenv("NRF_TEST_MONGODB_URI")
	if uri == "" {
		t.Skip("set NRF_TEST_MONGODB_URI to run the real MongoDB regression")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dbName := "nrf_nftypes_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	savedContext := *nrf_context.GetSelf()
	t.Cleanup(func() {
		factory.NrfConfig, mongoapi.Client = savedConfig, savedClient
		*nrf_context.GetSelf() = savedContext
	})
	mongoapi.Client = nil
	require.NoError(t, mongoapi.SetMongoDB(dbName, uri))
	dbClient := mongoapi.Client
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		dropErr := dbClient.Database(dbName).Drop(cleanupCtx)
		disconnectErr := dbClient.Disconnect(cleanupCtx)
		require.NoError(t, dropErr)
		require.NoError(t, disconnectErr)
	})
	require.NoError(t, dbClient.Ping(ctx, nil))
	pki := newRegistrationPKI(t)
	cfg := &factory.Config{Configuration: &factory.Configuration{
		MongoDBName: dbName, DefaultPlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		Sbi: &factory.Sbi{
			Scheme: "https", BindingIPv4: "127.0.0.1", RegisterIPv4: "127.0.0.1", Port: 8000,
			RegistrationAuthMode: "mtls", RootCert: &factory.Cert{Pem: pki.pem},
		},
	}}
	factory.NrfConfig = cfg
	require.NoError(t, nrf_context.EnsureRegistrationIndex(ctx))
	s, err := NewServer(&registrationApp{cfg: cfg, p: &processor.Processor{}}, "")
	require.NoError(t, err)
	ts := httptest.NewUnstartedServer(s.router)
	ts.EnableHTTP2, ts.TLS = true, s.httpServer.TLSConfig.Clone()
	ts.TLS.Certificates = []tls.Certificate{pki.issue(t, registrationOwnerID, "NRF", false, true)}
	ts.StartTLS()
	defer ts.Close()

	register := func(t *testing.T, id, nfType, fqdn string, modify ...func(*x509.Certificate)) int {
		t.Helper()
		transport := &http2.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: pki.pool,
			Certificates: []tls.Certificate{pki.issue(t, id, nfType, false, false, modify...)},
		}}
		defer transport.CloseIdleConnections()
		body, err := json.Marshal(models.Nrf_NFMgmt_NFProfile{
			NfInstanceId: registrationOwnerID, NfType: models.Nrf_NFMgmt_NFType_AMF,
			NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED, Fqdn: fqdn,
		})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut,
			ts.URL+factory.NrfNfmResUriPrefix+"/nf-instances/"+registrationOwnerID, strings.NewReader(string(body)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer func() {
			require.NoError(t, resp.Body.Close())
		}()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, 2, resp.ProtoMajor, string(raw))
		if resp.StatusCode == http.StatusForbidden {
			require.Empty(t, resp.Header.Get("Location"))
		}
		return resp.StatusCode
	}
	coll := nrf_context.NfProfileCollection()
	readProfile := func(t *testing.T) bson.M {
		t.Helper()
		var stored bson.M
		require.NoError(t, coll.FindOne(ctx, bson.M{"nfInstanceId": registrationOwnerID}).Decode(&stored))
		return stored
	}

	// Review A: an ordinary FQDN plus nfTypes=AMF permits both creation and replacement.
	require.Equal(t, http.StatusCreated, register(t, registrationOwnerID, "AMF", "before.example.com"))
	require.Equal(t, "before.example.com", readProfile(t)["fqdn"])
	require.Equal(t, http.StatusOK, register(t, registrationOwnerID, "AMF", "updated.example.com"))
	require.Equal(t, "updated.example.com", readProfile(t)["fqdn"])

	for _, tc := range []struct {
		name, id, nfType string
		modify           func(*x509.Certificate)
	}{
		{"review B DNS AMF with SMF extension", registrationOwnerID, "SMF", func(c *x509.Certificate) {
			c.DNSNames = []string{"AMF"}
		}},
		{"unauthorized NF type", registrationOwnerID, "SMF", nil},
		{"wrong UUID", "f7790e3e-b251-4dc5-9fa4-6efee9248a80", "AMF", nil},
		{"missing extension", registrationOwnerID, "AMF", func(c *x509.Certificate) { c.ExtraExtensions = nil }},
		{"malformed extension", registrationOwnerID, "AMF", func(c *x509.Certificate) {
			c.ExtraExtensions[0].Value = []byte{0x30, 5, 0x16, 3, 'A'}
		}},
		{"duplicate NF type", registrationOwnerID, "AMF", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{registrationNFTypes(t, "AMF", "AMF")}
		}},
		{"invalid character after AMF", registrationOwnerID, "AMF", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{registrationNFTypes(t, "AMF", "SM F")}
		}},
		{"incorrect order", registrationOwnerID, "AMF", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{registrationNFTypes(t, "SMF", "AMF")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := readProfile(t)
			var modify []func(*x509.Certificate)
			if tc.modify != nil {
				modify = append(modify, tc.modify)
			}
			require.Equal(t, http.StatusForbidden, register(t, tc.id, tc.nfType, "forbidden.example.com", modify...))
			require.Equal(t, before, readProfile(t), "rejection must preserve every stored field including bookkeeping")
			count, err := coll.CountDocuments(ctx, bson.M{})
			require.NoError(t, err)
			require.EqualValues(t, 1, count)
		})
	}
}
