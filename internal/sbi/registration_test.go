package sbi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"golang.org/x/net/http2"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/sbi/processor"
	"github.com/free5gc/nrf/pkg/app"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/nrf/NFMgmt"
	"github.com/free5gc/util/mongoapi"
)

const registrationOwnerID = "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"

type registrationApp struct {
	app.App
	cfg *factory.Config
	p   *processor.Processor
}

func (a *registrationApp) Config() *factory.Config          { return a.cfg }
func (a *registrationApp) Context() *nrf_context.NRFContext { return nrf_context.GetSelf() }
func (a *registrationApp) Processor() *processor.Processor  { return a.p }

type registrationPKI struct {
	root *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
	pem  string
}

func newRegistrationPKI(t *testing.T) *registrationPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	require.NoError(t, err)
	root, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return &registrationPKI{root, key, pool, path}
}

func (p *registrationPKI) issue(t *testing.T, id, nfType string, expired, server bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	identity, err := url.Parse("urn:uuid:" + id)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{identity}, DNSNames: []string{nfType},
	}
	if expired {
		template.NotAfter = time.Now().Add(-time.Minute)
	}
	if server {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.root, &key.PublicKey, p.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der, p.root.Raw}, PrivateKey: key}
}

func registrationMockSuccess(mt *mtest.T, existing bool) {
	var previous any
	if existing {
		previous = bson.D{{Key: "nfInstanceId", Value: registrationOwnerID}, {Key: "nfType", Value: "AMF"}}
	}
	mt.AddMockResponses(mtest.CreateSuccessResponse(bson.E{Key: "value", Value: previous}),
		mtest.CreateCursorResponse(0, "registration_router.Subscriptions", mtest.FirstBatch),
		mtest.CreateCursorResponse(0, "registration_router.Subscriptions", mtest.FirstBatch))
}

func TestNFRegisterRouterRealMTLS(t *testing.T) {
	savedConfig, savedClient := factory.NrfConfig, mongoapi.Client
	savedContext := *nrf_context.GetSelf()
	t.Cleanup(func() {
		factory.NrfConfig, mongoapi.Client = savedConfig, savedClient
		*nrf_context.GetSelf() = savedContext
	})
	mongoapi.Client = nil
	require.NoError(t, mongoapi.SetMongoDB("registration_router", "mongodb://127.0.0.1:1"))
	require.NoError(t, mongoapi.Client.Disconnect(context.Background()))
	pki := newRegistrationPKI(t)
	otherCA := newRegistrationPKI(t)
	cfg := &factory.Config{Configuration: &factory.Configuration{
		MongoDBName: "registration_router", DefaultPlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		Sbi: &factory.Sbi{
			Scheme: "https", BindingIPv4: "127.0.0.1", RegisterIPv4: "127.0.0.1",
			Port: 8000, RegistrationAuthMode: "mtls",
			RootCert: &factory.Cert{Pem: pki.pem},
		},
	}}
	factory.NrfConfig = cfg
	a := &registrationApp{cfg: cfg, p: &processor.Processor{}}
	s, err := NewServer(a, "")
	require.NoError(t, err)
	tlsConfig := s.httpServer.TLSConfig.Clone()
	tlsConfig.Certificates = []tls.Certificate{pki.issue(t, registrationOwnerID, "NRF", false, true)}
	ts := httptest.NewUnstartedServer(s.router)
	ts.EnableHTTP2, ts.TLS = true, tlsConfig
	ts.StartTLS()
	defer ts.Close()
	mt := mtest.New(t, mtest.NewOptions().ClientType(mtest.Mock))
	for _, tc := range []struct {
		name, id, nfType          string
		status                    int
		expired, foreign, missing bool
	}{
		{name: "owner", id: registrationOwnerID, nfType: "AMF", status: http.StatusCreated},
		{name: "other owner", id: "f7790e3e-b251-4dc5-9fa4-6efee9248a80", nfType: "AMF", status: http.StatusForbidden},
		{name: "other type", id: registrationOwnerID, nfType: "SMF", status: http.StatusForbidden},
		{name: "expired", id: registrationOwnerID, nfType: "AMF", expired: true},
		{name: "untrusted CA", id: registrationOwnerID, nfType: "AMF", foreign: true},
		{name: "missing certificate", missing: true},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			mongoapi.Client = mt.Client
			clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pki.pool}
			if !tc.missing {
				issuer := pki
				if tc.foreign {
					issuer = otherCA
				}
				clientTLS.Certificates = []tls.Certificate{issuer.issue(t, tc.id, tc.nfType, tc.expired, false)}
			}
			transport := &http2.Transport{TLSClientConfig: clientTLS}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			profile := models.Nrf_NFMgmt_NFProfile{
				NfInstanceId: registrationOwnerID,
				NfType:       models.Nrf_NFMgmt_NFType_AMF, NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
			}
			if tc.status == http.StatusCreated {
				// Actual generated NF client over HTTP/2 and a real TLS handshake,
				// exercising the production router with OAuth both on and off.
				for _, oauth := range []bool{false, true} {
					cfg.Configuration.Sbi.OAuth = oauth
					for _, existing := range []bool{false, true} {
						registrationMockSuccess(mt, existing)
						configuration := NFMgmt.NewConfiguration()
						configuration.SetBasePath(ts.URL)
						configuration.SetHTTPClient(client)
						req := &NFMgmt.RegisterNFInstanceRequest{}
						req.SetNfInstanceID(registrationOwnerID)
						req.SetRequestBody(profile)
						api := NFMgmt.NewAPIClient(configuration)
						res, err := api.NFInstanceIDDocumentApi.RegisterNFInstance(context.Background(), req)
						require.NoError(mt, err)
						require.NotNil(mt, res)
						if !existing {
							require.Contains(mt, res.Location, registrationOwnerID)
						}
						require.Equal(mt, registrationOwnerID, res.Nrf_NFMgmt_NFProfile.NfInstanceId)
						require.Positive(mt, res.Nrf_NFMgmt_NFProfile.HeartBeatTimer)
					}
				}
				return
			}
			body := `{"nfInstanceId":"` + registrationOwnerID + `","nfType":"AMF","nfStatus":"REGISTERED"}`
			req, err := http.NewRequestWithContext(
				context.Background(), http.MethodPut, ts.URL+factory.NrfNfmResUriPrefix+"/nf-instances/"+registrationOwnerID,
				strings.NewReader(body),
			)
			require.NoError(mt, err)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-SSL-Client-Verify", "SUCCESS")
			req.Header.Set("X-NF-Instance-ID", registrationOwnerID)
			resp, err := client.Do(req)
			if tc.status == 0 {
				require.Error(mt, err)
			} else {
				require.NoError(mt, err)
				require.Equal(mt, tc.status, resp.StatusCode)
				require.NoError(mt, resp.Body.Close())
			}
			require.Empty(mt, mt.GetAllStartedEvents())
		})
	}
	cfg.Configuration.Sbi.Scheme = "http"
	_, err = NewServer(a, "")
	require.ErrorContains(t, err, "requires HTTPS")
	// The official default configuration must remain able to start over HTTP.
	cfg.Configuration.Sbi.RegistrationAuthMode = "legacy"
	legacy, err := NewServer(a, "")
	require.NoError(t, err)
	require.NotNil(t, legacy)
	cfg.Configuration.Sbi.Scheme = "https"
	cfg.Configuration.Sbi.OAuth = true
	legacyHTTPS, err := NewServer(a, "")
	require.NoError(t, err)
	require.Equal(t, tls.RequireAndVerifyClientCert, legacyHTTPS.httpServer.TLSConfig.ClientAuth)
}
