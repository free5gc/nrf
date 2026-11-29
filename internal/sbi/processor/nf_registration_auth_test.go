package processor

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRegistrationOwnerAuthorization(t *testing.T) {
	const ownerID = "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb"
	const otherID = "f7790e3e-b251-4dc5-9fa4-6efee9248a80"

	ownerCert := &x509.Certificate{
		URIs: []*url.URL{
			{Scheme: "urn", Opaque: "uuid:" + ownerID},
		},
		DNSNames: []string{"AMF"},
	}

	verifiedOwner := &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{
			{ownerCert},
		},
	}

	unverifiedOwner := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{ownerCert},
	}

	tests := []struct {
		name     string
		tlsState *tls.ConnectionState
		targetID string
		nfType   string
		want     int
	}{
		{
			"Unauthenticated request",
			nil, ownerID, "AMF",
			http.StatusUnauthorized,
		},
		{
			"Unverified certificate",
			unverifiedOwner, ownerID, "AMF",
			http.StatusUnauthorized,
		},
		{
			"Authenticated owner",
			verifiedOwner, ownerID, "AMF",
			http.StatusOK,
		},
		{
			"Authenticated non-owner",
			verifiedOwner, otherID, "AMF",
			http.StatusForbidden,
		},
		{
			"NF type mismatch",
			verifiedOwner, ownerID, "SMF",
			http.StatusForbidden,
		},
		{
			"Malformed target ID",
			verifiedOwner, "invalid-uuid", "AMF",
			http.StatusBadRequest,
		},
		{"Uppercase owner ID", verifiedOwner, strings.ToUpper(ownerID), "AMF", http.StatusOK},
		{"Non-RFC UUID variant", verifiedOwner, "1c4e0707-4f7d-4c20-cb7a-27ea3777cbbb", "AMF", http.StatusBadRequest},
		{
			"Missing UUID SAN",
			&tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"AMF"}}}},
			},
			ownerID, "AMF", http.StatusUnauthorized,
		},
		{
			"Ambiguous UUID SAN",
			&tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{
					{
						{
							DNSNames: []string{"AMF"},
							URIs: []*url.URL{
								{Scheme: "urn", Opaque: "uuid:" + ownerID},
								{Scheme: "urn", Opaque: "uuid:" + otherID},
							},
						},
					},
				},
			},
			ownerID, "AMF", http.StatusUnauthorized,
		},
		{
			"Nil verified leaf",
			&tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{nil}},
			},
			ownerID, "AMF", http.StatusUnauthorized,
		},
		{
			"No type delegation",
			&tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{{URIs: ownerCert.URIs}}},
			},
			ownerID, "AMF", http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := registrationAuthorizationStatus(
				tt.tlsState,
				tt.targetID,
				tt.nfType,
			)

			if got != tt.want {
				t.Fatalf(
					"status = %d, want %d",
					got, tt.want,
				)
			}
		})
	}
}
