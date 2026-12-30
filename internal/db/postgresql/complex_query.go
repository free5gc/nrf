package postgresql

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/openapi/models"
)

// complexFilter preserves the existing complex-query behavior, including its
// JSON-encoded atom values and unsupported forms. Fixing legacy CNF/DNF parsing
// is a separate API behavior change and must apply to both backends together.
func complexFilter(f *sqlFilter, raw string) (string, error) {
	var query models.ComplexQuery
	decodeLegacy(raw, &query)
	if len(query.CnfUnits) == 0 {
		return "", fmt.Errorf("complex query requires a nonempty legacy CNF expression")
	}
	var units []string
	var backendErr error
	for _, unit := range query.CnfUnits {
		atoms := make(map[string]complexAtom)
		for _, atom := range unit.CnfUnit {
			value, err := json.Marshal(atom.Value)
			if err != nil {
				return "", &db.InvalidQueryError{Err: err}
			}
			atoms[atom.Attr] = complexAtom{value: string(value), negative: atom.Negative}
		}
		// The legacy builder validates TAI before sending any filter to the DB.
		if tai, ok := atoms["tai"]; ok && len(strings.Split(tai.value, ",")) < 2 {
			return "", &db.InvalidQueryError{Err: fmt.Errorf("invalid tai format: insufficient comma-separated values")}
		}
		predicate, err := complexUnit(f, atoms)
		if err != nil {
			backendErr = err
		}
		units = append(units, predicate)
	}
	if backendErr != nil {
		return "", backendErr
	}
	return and(units...), nil
}

type complexAtom struct {
	value    string
	negative bool
}

func complexUnit(f *sqlFilter, atoms map[string]complexAtom) (string, error) {
	const root = "document"
	var parts []string
	unsupported := func() (string, error) { return "", fmt.Errorf("unsupported legacy complex-query expression") }
	// The existing subprocess never assigns its local targetNfType. Its
	// type-specific atoms generate invalid database predicates rather than matches.
	for _, attr := range []string{
		"snssais", "dnn", "smf-serving-area", "tai", "amf-region-id", "amf-set-id", "guami", "supi",
		"ue-ipv4-address", "ip-domain", "ue-ipv6-prefix", "gpsi", "external-group-identity", "data-set",
		"routing-indicator", "group-id-list", "dnai-list", "upf-iwk-eps-ind", "chf-supported-plmn",
	} {
		if _, ok := atoms[attr]; ok {
			return unsupported()
		}
	}
	if atom, ok := atoms["service-names"]; ok {
		parts = append(parts, f.elem(root, "nfServices", func(e string) string {
			names := f.oneOf(e, "serviceName", strings.Split(atom.value, ","))
			if atom.negative {
				names = "NOT " + names
			}
			return and(names, f.equal(e, "nfServiceStatus", "REGISTERED"))
		}))
	}
	if atom, ok := atoms["requester-nfinstance-fqdn"]; ok {
		parts = append(parts, f.elem(root, "nfServices", func(e string) string {
			p := f.equal(e, "allowedNfDomains", atom.value)
			if !atom.negative {
				p = "NOT " + p
			}
			return p
		}))
	}
	if atom, ok := atoms["target-plmn-list"]; ok {
		var matches []string
		for _, plmn := range legacyPlmns(atom.value) {
			matches = append(matches, f.equal(root, "PlmnList", plmn))
		}
		if len(matches) == 0 {
			return unsupported()
		}
		p := or(matches...)
		if atom.negative {
			p = "NOT " + p
		}
		parts = append(parts, p)
	}
	if atom, ok := atoms["target-nf-instanceid"]; ok {
		p := f.equal(root, "nfInstanceId", atom.value)
		if atom.negative {
			p = "NOT " + p
		}
		parts = append(parts, p)
	}
	for _, field := range []struct{ attr, path string }{
		{"target-nf-fqdn", "fqdn"}, {"preferred-locality", "locality"},
	} {
		if atom, ok := atoms[field.attr]; ok {
			if atom.negative {
				return unsupported()
			}
			parts = append(parts, f.equal(root, field.path, atom.value))
		}
	}
	if atom, ok := atoms["nsi-list"]; ok {
		if atom.negative {
			return unsupported()
		}
		parts = append(parts, f.all(root, "nsiList", strings.Split(atom.value, ",")))
	}
	if atom, ok := atoms["pgw-ind"]; ok {
		if atom.negative || atom.value != "true" {
			return unsupported()
		}
		parts = append(parts, f.elem(root, "smfInfo", func(e string) string { return "NOT " + f.equal(e, "pgwFqdn", "") }))
	}
	for _, field := range []struct{ attr, parent, path string }{
		{"pgw", "smfInfo", "pgwFqdn"}, {"access-type", "smfInfo", "accessType"},
	} {
		if atom, ok := atoms[field.attr]; ok {
			if atom.negative {
				return unsupported()
			}
			// Indexing the encoded string in the existing builder produces a byte.
			parts = append(parts, f.elem(root, field.parent, func(e string) string {
				return f.equal(e, field.path, int(atom.value[0]))
			}))
		}
	}
	if atom, ok := atoms["supported-features"]; ok {
		if atom.negative {
			return unsupported()
		}
		parts = append(parts, f.elem(root, "nfServices", func(e string) string {
			return f.equal(e, "supportedFeatures", atom.value)
		}))
	}
	if len(parts) == 0 {
		return unsupported()
	}
	return or(parts...), nil
}
