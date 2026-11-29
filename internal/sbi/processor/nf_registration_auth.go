package processor

import (
	"crypto/tls"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

// registrationAuthorizationStatus validates ownership
// in a deployment using authenticated mTLS.
//
// The TLS VerifiedChains must originate from a trusted
// TLS handshake, not untrusted request metadata.
func registrationAuthorizationStatus(
	tlsState *tls.ConnectionState,
	targetID string,
	targetNFType string,
) int {
	if tlsState == nil ||
		len(tlsState.VerifiedChains) == 0 ||
		len(tlsState.VerifiedChains[0]) == 0 {
		return http.StatusUnauthorized
	}

	cert := tlsState.VerifiedChains[0][0]
	if cert == nil {
		return http.StatusUnauthorized
	}

	var authenticatedID string

	for _, uri := range cert.URIs {
		if uri == nil ||
			!strings.EqualFold(uri.Scheme, "urn") {
			continue
		}

		namespace, value, ok := strings.Cut(uri.Opaque, ":")
		if !ok ||
			!strings.EqualFold(namespace, "uuid") {
			continue
		}

		if authenticatedID != "" || !isUUIDv4(value) {
			return http.StatusUnauthorized
		}
		authenticatedID = value
	}

	if authenticatedID == "" {
		return http.StatusUnauthorized
	}

	if _, err := verifiedClientCertificate(
		tlsState, authenticatedID,
	); err != nil {
		return http.StatusUnauthorized
	}

	targetUUID, err := uuid.Parse(targetID)
	if err != nil || targetUUID.Version() != 4 || targetUUID.Variant() != uuid.RFC4122 {
		return http.StatusBadRequest
	}

	ownerUUID, parseErr := uuid.Parse(authenticatedID)
	if parseErr != nil {
		return http.StatusUnauthorized
	}

	if ownerUUID != targetUUID {
		return http.StatusForbidden
	}

	// Local authorization policy: a trusted CA delegates this UUID and the
	// exact NF types in DNS SANs. Hostname wildcards do not delegate NF types.
	for _, nfType := range cert.DNSNames {
		if strings.EqualFold(nfType, targetNFType) {
			return http.StatusOK
		}
	}
	return http.StatusForbidden
}
