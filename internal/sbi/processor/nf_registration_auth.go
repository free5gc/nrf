package processor

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

var oidNFTypes = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 34}

// certificateNFTypes validates the entire RFC 9310 extension before returning
// any delegation. DNS SANs identify hosts and never confer NF type permissions.
func certificateNFTypes(cert *x509.Certificate) ([]string, error) {
	var value []byte
	found := false
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidNFTypes) {
			continue
		}
		if found || ext.Critical {
			return nil, errors.New("duplicate or critical nfTypes extension")
		}
		found = true
		value = ext.Value
	}
	if !found {
		return nil, errors.New("missing nfTypes extension")
	}

	var sequence asn1.RawValue
	rest, err := asn1.Unmarshal(value, &sequence)
	if err != nil || len(rest) != 0 || sequence.Class != asn1.ClassUniversal ||
		sequence.Tag != asn1.TagSequence || !sequence.IsCompound || len(sequence.Bytes) == 0 {
		return nil, errors.New("nfTypes must be a nonempty DER SEQUENCE")
	}

	var nfTypes []string
	for remaining := sequence.Bytes; len(remaining) != 0; {
		var item asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &item)
		if err != nil || item.Class != asn1.ClassUniversal || item.Tag != asn1.TagIA5String ||
			item.IsCompound || len(item.Bytes) < 1 || len(item.Bytes) > 32 {
			return nil, errors.New("NFType must be a DER IA5String of length 1 through 32")
		}
		for _, c := range item.Bytes {
			if c < 33 || c > 126 {
				return nil, errors.New("NFType contains a forbidden character")
			}
		}
		nfType := string(item.Bytes)
		if len(nfTypes) != 0 && nfType <= nfTypes[len(nfTypes)-1] {
			return nil, errors.New("nfTypes must be unique and in ascending ASCII order")
		}
		nfTypes = append(nfTypes, nfType)
	}
	return nfTypes, nil
}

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

	nfTypes, err := certificateNFTypes(cert)
	if err != nil {
		return http.StatusForbidden
	}
	for _, nfType := range nfTypes {
		if nfType == targetNFType {
			return http.StatusOK
		}
	}
	return http.StatusForbidden
}
