package processor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestNFRegisterRealMTLSIdentity(t *testing.T) {
	const ownerID = "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"
	const otherID = "f7790e3e-b251-4dc5-9fa4-6efee9248a80"

	now := time.Now()

	// Create a temporary trusted CA.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	caDER, err := x509.CreateCertificate(
		rand.Reader, caTemplate, caTemplate,
		&caKey.PublicKey, caKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)

	// Issue NF client certificates under the trusted CA.
	makeClientCert := func(id, nfType string, serial int64) tls.Certificate {
		t.Helper()

		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := url.Parse("urn:uuid:" + id)
		if err != nil {
			t.Fatal(err)
		}

		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    now.Add(-time.Minute),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{
				x509.ExtKeyUsageClientAuth,
			},
			URIs:            []*url.URL{identity},
			DNSNames:        []string{"nf.example.com"},
			ExtraExtensions: []pkix.Extension{nfTypesTestExtension(t, nfType)},
		}

		der, err := x509.CreateCertificate(
			rand.Reader, template, ca,
			&key.PublicKey, caKey,
		)
		if err != nil {
			t.Fatal(err)
		}

		return tls.Certificate{
			Certificate: [][]byte{der, caDER},
			PrivateKey:  key,
		}
	}

	// Real TLS server, with mandatory client certificate.
	server := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			status := registrationAuthorizationStatus(
				r.TLS, ownerID, "AMF",
			)
			w.WriteHeader(status)
		}),
	)
	server.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  roots,
	}
	server.StartTLS()
	defer server.Close()

	// server.Client() trusts the temporary HTTPS server.
	// Keep a clean base transport for every test case.
	trustedTransport := server.Client().Transport.(*http.Transport).Clone()

	tests := []struct {
		name          string
		instanceID    string
		nfType        string
		wantStatus    int
		noCertificate bool
	}{
		{"Authenticated owner", ownerID, "AMF", http.StatusOK, false},
		{"Authenticated non-owner", otherID, "AMF", http.StatusForbidden, false},
		{"NF type mismatch", ownerID, "SMF", http.StatusForbidden, false},
		{"Missing client certificate", "", "", 0, true},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			transport := trustedTransport.Clone()
			transport.TLSClientConfig.Certificates = nil

			if !tc.noCertificate {
				cert := makeClientCert(tc.instanceID, tc.nfType, int64(i+2))
				transport.TLSClientConfig.Certificates = []tls.Certificate{cert}
			}
			defer transport.CloseIdleConnections()

			client := &http.Client{Transport: transport}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)

			if tc.noCertificate {
				if err == nil {
					if err := resp.Body.Close(); err != nil {
						t.Error(err)
					}
					t.Fatal("expected TLS handshake rejection")
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := resp.Body.Close(); err != nil {
					t.Error(err)
				}
			}()

			if resp.StatusCode != tc.wantStatus {
				t.Fatalf(
					"status = %d, want %d",
					resp.StatusCode, tc.wantStatus,
				)
			}
		})
	}
}
