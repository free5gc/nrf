package postgresql

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/validator"
)

func (n *nrfPostgres) DiscoverNfProfiles(ctx context.Context, q db.NfDiscoveryQuery) ([]db.Document, error) {
	f := &sqlFilter{}
	predicate, err := discoveryFilter(f, q)
	if err != nil {
		return nil, err
	}
	if f.err != nil {
		return nil, f.err
	}
	return n.documents(ctx, "SELECT document FROM nrf_profiles WHERE "+predicate, f.args...)
}

// discoveryFilter follows the existing NRF's presence, first-value, array and
// missing-field rules. Query values never become SQL or JSONPath source text.
func discoveryFilter(f *sqlFilter, q db.NfDiscoveryQuery) (string, error) {
	const root = "document"
	parts := []string{"document->>'nfStatus' = 'REGISTERED'"}
	add := func(p string) { parts = append(parts, p) }
	target := first(q.TargetNfType)
	if target != "" {
		add("document->>'nfType' = " + f.bind(target))
	}
	if requester := first(q.RequesterNfType); requester != "" {
		add(f.optional(root, "allowedNfTypes", requester))
	}
	if q.ServiceNames != nil {
		add(f.elem(root, "nfServices", func(e string) string {
			return and(f.oneOf(e, "serviceName", strings.Split(first(q.ServiceNames), ",")),
				f.equal(e, "nfServiceStatus", "REGISTERED"))
		}))
	}
	if q.RequesterNfInstanceFqdn != nil {
		add(f.elem(root, "nfServices", func(e string) string {
			return f.optional(e, "allowedNfDomains", first(q.RequesterNfInstanceFqdn))
		}))
	}
	if q.TargetPlmnList != nil {
		var plmns []string
		for _, fields := range legacyPlmns(first(q.TargetPlmnList)) {
			plmns = append(plmns, f.elem(root, "plmnList", func(e string) string { return f.fields(e, fields) }))
		}
		if len(plmns) == 0 {
			return "", fmt.Errorf("discovery target-plmn-list has no match clauses")
		}
		add(or(plmns...))
	}
	for _, field := range []struct {
		values []string
		path   string
	}{
		{q.TargetNfInstanceID, "nfInstanceId"},
		{q.TargetNfFqdn, "fqdn"},
		{q.Pgw, "smfInfo.pgwFqdn"},
		{q.PreferredLocality, "locality"},
	} {
		if field.values != nil {
			add(f.equal(root, field.path, first(field.values)))
		}
	}
	if q.Snssais != nil {
		var slices []string
		value := first(q.Snssais)
		if len(value) >= 2 {
			for _, fields := range legacySnssais(value[1 : len(value)-1]) {
				slices = append(slices, f.elem(root, "sNssais", func(e string) string { return f.fields(e, fields) }))
			}
		}
		add(or(append(slices, f.missing(root, "sNssais"))...))
	}
	if q.NsiList != nil {
		add(f.all(root, "nsiList", strings.Split(first(q.NsiList), ",")))
	}
	if q.Dnn != nil {
		switch target {
		case "SMF":
			add(f.dnn(root, "smfInfo.sNssaiSmfInfoList", "dnnSmfInfoList", first(q.Dnn)))
		case "UPF":
			add(f.dnn(root, "upfInfo.sNssaiUpfInfoList", "dnnUpfInfoList", first(q.Dnn)))
		case "BSF":
			add(f.optional(root, "bsfInfo.dnnList", first(q.Dnn)))
		case "PCF":
			add(f.optional(root, "pcfInfo.dnnList", first(q.Dnn)))
		}
	}
	if q.SmfServingArea != nil && target == "UPF" {
		add(f.optional(root, "upfInfo.smfServingArea", first(q.SmfServingArea)))
	}
	if q.Tai != nil && (target == "AMF" || target == "SMF") {
		var tai models.Tai
		decodeLegacy(first(q.Tai), &tai)
		fields := modelFields(tai)
		path := strings.ToLower(target) + "Info.taiList"
		add(f.elem(root, path, func(e string) string { return f.fields(e, fields) }))
	}
	if target == "AMF" {
		if q.AmfRegionID != nil {
			add(f.equal(root, "amfInfo.amfRegionId", first(q.AmfRegionID)))
		}
		if q.AmfSetID != nil {
			add(f.equal(root, "amfInfo.amfSetId", first(q.AmfSetID)))
		}
		if q.Guami != nil {
			var guami models.Guami
			decodeLegacy(first(q.Guami), &guami)
			fields := map[string]interface{}{"amfId": guami.AmfId}
			if guami.PlmnId != nil {
				fields["plmnId.mcc"], fields["plmnId.mnc"] = guami.PlmnId.Mcc, guami.PlmnId.Mnc
			}
			add(f.elem(root, "amfInfo.guamiList", func(e string) string { return f.fields(e, fields) }))
		}
	}
	if q.Supi != nil {
		value := first(q.Supi)
		if len(value) < 5 {
			return "", &db.InvalidQueryError{Err: fmt.Errorf("invalid supi format")}
		}
		value = value[5:]
		switch target {
		case "PCF", "AUSF":
			path := strings.ToLower(target) + "Info.supiRanges"
			add(or(f.inRange(root, path, value, value), f.missing(root, path)))
		case "CHF":
			add(or(f.inRange(root, "chfInfo.supiRangeList", value, value), f.missing(root, "chfInfo.supiRangeList")))
		case "UDM", "UDR":
			add(f.identityRange(root, strings.ToLower(target)+"Info", "supiRanges", value))
		}
	}
	if target == "BSF" {
		if q.UeIpv4Address != nil {
			value := strconv.Itoa(int(nrf_context.Ipv4ToInt(first(q.UeIpv4Address))))
			add(or(f.inRange(root, "bsfInfo.ipv4AddressRanges", value, value), f.missing(root, "bsfInfo.ipv4AddressRanges")))
		}
		if q.IpDomain != nil {
			add(f.optional(root, "bsfInfo.ipDomainList", first(q.IpDomain)))
		}
		if q.UeIpv6Prefix != nil {
			value := nrf_context.Ipv6ToInt(first(q.UeIpv6Prefix)).String()
			add(or(f.inRange(root, "bsfInfo.ipv6PrefixRanges", value, value), f.missing(root, "bsfInfo.ipv6PrefixRanges")))
		}
	}
	if q.PgwInd != nil && first(q.PgwInd) == "true" {
		add(f.exists(root, "smfInfo.pgwFqdn"))
	}
	if q.Gpsi != nil {
		value := first(q.Gpsi)
		if len(value) < 7 {
			return "", &db.InvalidQueryError{Err: fmt.Errorf("invalid gpsi format")}
		}
		value = value[7:]
		switch target {
		case "CHF":
			add(or(f.inRange(root, "chfInfo.gpsiRangeList", value, value), f.missing(root, "chfInfo.gpsiRangeList")))
		case "UDM", "UDR":
			add(f.identityRange(root, strings.ToLower(target)+"Info", "gpsiRanges", value))
		}
	}
	if q.ExternalGroupIdentity != nil {
		value := first(q.ExternalGroupIdentity)
		if err := validator.ValidateGroupIdFormat(value); err != nil {
			return "", &db.InvalidQueryError{Err: fmt.Errorf("invalid external-group-identity: %w", err)}
		}
		if target == "UDM" || target == "UDR" {
			prefix := strings.ToLower(target) + "Info"
			add(f.identityRange(root, prefix, "externalGroupIdentifiersRanges", nrf_context.EncodeGroupId(value)))
		}
	}
	if q.DataSet != nil && target == "UDR" {
		add(f.optional(root, "udrInfo.supportedDataSets", q.DataSet))
	}
	if q.RoutingIndicator != nil && (target == "AUSF" || target == "UDM") {
		add(f.optional(root, strings.ToLower(target)+"Info.routingIndicators", first(q.RoutingIndicator)))
	}
	if q.GroupIDList != nil && (target == "UDR" || target == "UDM" || target == "AUSF") {
		add(f.oneOf(root, strings.ToLower(target)+"Info.groupId", strings.Split(first(q.GroupIDList), ",")))
	}
	if q.DnaiList != nil && target == "UPF" {
		add(f.elem(root, "upfInfo.sNssaiUpfInfoList", func(slice string) string {
			return f.elem(slice, "dnnUpfInfoList", func(dnn string) string {
				return f.oneOf(dnn, "dnaiList", strings.Split(first(q.DnaiList), ","))
			})
		}))
	}
	if q.UpfIwkEpsInd != nil && target == "UPF" {
		add(f.equal(root, "upfInfo.iwkEpsInd", true))
	}
	if q.ChfSupportedPlmn != nil && target == "CHF" {
		var plmn models.PlmnId
		decodeLegacy(first(q.ChfSupportedPlmn), &plmn)
		value := plmn.Mcc + plmn.Mnc
		add(or(f.inRange(root, "chfInfo.plmnRangeList", value, value), f.missing(root, "chfInfo.plmnRangeList")))
	}
	if q.AccessType != nil {
		add(f.optional(root, "smfInfo.accessType", first(q.AccessType)))
	}
	if q.SupportedFeatures != nil {
		add(f.elem(root, "nfServices", func(e string) string {
			return f.equal(e, "supportedFeatures", first(q.SupportedFeatures))
		}))
	}
	if q.ComplexQuery != nil {
		p, err := complexFilter(f, first(q.ComplexQuery))
		if err != nil {
			return "", err
		}
		add(p)
	}
	return and(parts...), nil
}

func (f *sqlFilter) all(root, path string, values []string) string {
	if len(values) == 0 {
		return "FALSE"
	}
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, f.equal(root, path, value))
	}
	return and(parts...)
}

func (f *sqlFilter) dnn(root, slices, dnns, value string) string {
	return f.elem(root, slices, func(slice string) string {
		return f.elem(slice, dnns, func(dnn string) string { return f.equal(dnn, "dnn", value) })
	})
}

func (f *sqlFilter) identityRange(root, prefix, path, value string) string {
	return or(f.inRange(root, prefix+"."+path, value, value), and(
		f.missing(root, prefix+".supiRanges"), f.missing(root, prefix+".gpsiRanges"),
		f.missing(root, prefix+".externalGroupIdentifiersRanges")))
}

func decodeLegacy(raw string, value interface{}) {
	if err := json.Unmarshal([]byte(raw), value); err != nil {
		logger.DiscLog.Warnln("Unmarshal discovery value: ", err)
	}
}

func legacyPlmns(raw string) []map[string]interface{} {
	var result []map[string]interface{}
	parts := strings.Split(strings.Trim(raw, "[]"), ",")
	for i := 1; i < len(parts); i += 2 {
		var plmn models.PlmnId
		decodeLegacy(parts[i-1]+","+parts[i], &plmn)
		result = append(result, modelFields(plmn))
	}
	return result
}

func legacySnssais(raw string) []map[string]interface{} {
	var result []map[string]interface{}
	for _, part := range strings.Split(strings.Trim(raw, "{}"), "},{") {
		var slice models.Snssai
		if err := json.Unmarshal([]byte("{"+part+"}"), &slice); err != nil {
			return nil
		}
		fields := map[string]interface{}{"sst": slice.Sst}
		if slice.Sd != "" {
			fields["sd"] = slice.Sd
		}
		result = append(result, fields)
	}
	return result
}
