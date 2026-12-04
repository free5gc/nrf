package processor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCertificateNFTypes(t *testing.T) {
	valid := nfTypesTestExtension(t, "AMF", "SMF")
	raw := func(value ...byte) []pkix.Extension {
		return []pkix.Extension{{Id: oidNFTypes, Value: value}}
	}
	type testCase struct {
		name string
		exts []pkix.Extension
		want []string
	}
	tests := []testCase{
		{"single", []pkix.Extension{nfTypesTestExtension(t, "AMF")}, []string{"AMF"}},
		{"multiple", []pkix.Extension{valid}, []string{"AMF", "SMF"}},
		{
			"ASCII order and underscore",
			[]pkix.Extension{nfTypesTestExtension(t, "5G_EIR", "AMF", "AMF_A", "a")},
			[]string{"5G_EIR", "AMF", "AMF_A", "a"},
		},
		{
			"length boundaries",
			[]pkix.Extension{nfTypesTestExtension(t, "!", strings.Repeat("Z", 32), "~")},
			[]string{"!", strings.Repeat("Z", 32), "~"},
		},
		{"missing", nil, nil},
		{"wrong OID", []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: valid.Value}}, nil},
		{"duplicate OID", []pkix.Extension{valid, valid}, nil},
		{"critical", []pkix.Extension{{Id: oidNFTypes, Critical: true, Value: valid.Value}}, nil},
		{"empty value", raw(), nil},
		{"empty sequence", raw(0x30, 0), nil},
		{"empty type", []pkix.Extension{nfTypesTestExtension(t, "")}, nil},
		{"long type", []pkix.Extension{nfTypesTestExtension(t, strings.Repeat("A", 33))}, nil},
		{"duplicate type", []pkix.Extension{nfTypesTestExtension(t, "AMF", "AMF")}, nil},
		{"descending", []pkix.Extension{nfTypesTestExtension(t, "SMF", "AMF")}, nil},
		{"ASCII case order", []pkix.Extension{nfTypesTestExtension(t, "a", "Z")}, nil},
		{"invalid suffix after authorized type", []pkix.Extension{nfTypesTestExtension(t, "AMF", "SM F")}, nil},
		{"truncated sequence", raw(0x30, 5, 0x16, 3, 'A', 'M'), nil},
		{"truncated type", raw(0x30, 4, 0x16, 3, 'A', 'M'), nil},
		{"outer trailing data", raw(0x30, 5, 0x16, 3, 'A', 'M', 'F', 0), nil},
		{"inner trailing data", raw(0x30, 6, 0x16, 3, 'A', 'M', 'F', 0), nil},
		{"UTF8String", raw(0x30, 5, 0x0c, 3, 'A', 'M', 'F'), nil},
		{"PrintableString", raw(0x30, 5, 0x13, 3, 'A', 'M', 'F'), nil},
		{"SET", raw(0x31, 5, 0x16, 3, 'A', 'M', 'F'), nil},
		{"primitive sequence", raw(0x10, 5, 0x16, 3, 'A', 'M', 'F'), nil},
		{"constructed IA5String", raw(0x30, 5, 0x36, 3, 'A', 'M', 'F'), nil},
		{"context sequence", raw(0xb0, 5, 0x16, 3, 'A', 'M', 'F'), nil},
		{"context string", raw(0x30, 5, 0x96, 3, 'A', 'M', 'F'), nil},
		{"indefinite sequence", raw(0x30, 0x80, 0x16, 3, 'A', 'M', 'F', 0, 0), nil},
		{"nonminimal sequence length", raw(0x30, 0x81, 5, 0x16, 3, 'A', 'M', 'F'), nil},
		{"nonminimal string length", raw(0x30, 6, 0x16, 0x81, 3, 'A', 'M', 'F'), nil},
		{"nonminimal sequence tag", raw(0x3f, 0x10, 5, 0x16, 3, 'A', 'M', 'F'), nil},
		{"nonminimal string tag", raw(0x30, 6, 0x1f, 0x16, 3, 'A', 'M', 'F'), nil},
	}
	for c := 0; c <= 255; c++ {
		if c >= 33 && c <= 126 {
			continue
		}
		tests = append(tests, testCase{
			fmt.Sprintf("forbidden byte %02x", c), []pkix.Extension{nfTypesTestExtension(t, "AMF"+string([]byte{byte(c)}))}, nil,
		})
	}

	// Sign and decode actual X.509 certificates: unknown noncritical extension
	// contents are preserved by crypto/x509 for the application to validate.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{
				SerialNumber: big.NewInt(int64(i + 1)),
				NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				DNSNames: []string{"amf.example.com"}, ExtraExtensions: tc.exts,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			if tc.name == "duplicate OID" {
				// Go rejects duplicate extensions while decoding a certificate,
				// before it could ever reach a verified TLS connection.
				require.ErrorContains(t, err, "duplicate extension")
				_, err = certificateNFTypes(&x509.Certificate{Extensions: tc.exts})
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			got, err := certificateNFTypes(cert)
			if tc.want == nil {
				require.Error(t, err)
				require.Nil(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, got)
			}
		})
	}
}
