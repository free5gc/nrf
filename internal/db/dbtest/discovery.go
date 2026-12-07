package dbtest

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/nrf/internal/db"
)

// Every supported discovery parameter has both a matching and a rejected record.
// Running the same fixtures against each backend detects semantic differences.
func runDiscoverySuite(t *testing.T, store db.NrfDbOperation) {
	t.Helper()
	for _, tc := range []struct {
		name        string
		query       db.NfDiscoveryQuery
		match, miss string
	}{
		{
			"target type",
			db.NfDiscoveryQuery{TargetNfType: []string{"AMF"}},
			`{}`, `{"nfType":"SMF"}`,
		},
		{
			"requester type",
			db.NfDiscoveryQuery{RequesterNfType: []string{"SMF"}},
			`{"allowedNfTypes":["SMF"]}`, `{"allowedNfTypes":["PCF"]}`,
		},
		{
			"service names",
			db.NfDiscoveryQuery{ServiceNames: []string{"namf-comm,namf-evts"}},
			`{"nfServices":[{"serviceName":"namf-comm","nfServiceStatus":"REGISTERED"}]}`,
			`{"nfServices":[{"serviceName":"namf-comm","nfServiceStatus":"SUSPENDED"},` +
				`{"serviceName":"other","nfServiceStatus":"REGISTERED"}]}`,
		},
		{
			"requester FQDN",
			db.NfDiscoveryQuery{RequesterNfInstanceFqdn: []string{"smf.example"}},
			`{"nfServices":[{"allowedNfDomains":["smf.example"]}]}`, `{"nfServices":[{"allowedNfDomains":["other.example"]}]}`,
		},
		{
			"target PLMN",
			db.NfDiscoveryQuery{TargetPlmnList: []string{`[{"mcc":"208","mnc":"93"}]`}},
			`{"plmnList":[{"mcc":"208","mnc":"93"}]}`, `{"plmnList":[{"mcc":"208","mnc":"95"}]}`,
		},
		{"target ID", db.NfDiscoveryQuery{TargetNfInstanceID: []string{"discovery-match"}}, `{}`, `{}`},
		{
			"target FQDN",
			db.NfDiscoveryQuery{TargetNfFqdn: []string{"amf.example"}},
			`{"fqdn":"amf.example"}`, `{"fqdn":"other.example"}`,
		},
		{
			"slices",
			db.NfDiscoveryQuery{Snssais: []string{`[{"sst":1,"sd":"010203"}]`}},
			`{"sNssais":[{"sst":1,"sd":"010203"}]}`, `{"sNssais":[{"sst":2,"sd":"010203"}]}`,
		},
		{
			"NSI list",
			db.NfDiscoveryQuery{NsiList: []string{"one,two"}},
			`{"nsiList":["two","one","three"]}`, `{"nsiList":["one"]}`,
		},
		{
			"SMF DNN",
			db.NfDiscoveryQuery{TargetNfType: []string{"SMF"}, Dnn: []string{"internet"}},
			`{"smfInfo":{"sNssaiSmfInfoList":[{"dnnSmfInfoList":[{"dnn":"internet"}]}]}}`,
			`{"smfInfo":{"sNssaiSmfInfoList":[{"dnnSmfInfoList":[{"dnn":"other"}]}]}}`,
		},
		{
			"UPF DNN",
			db.NfDiscoveryQuery{TargetNfType: []string{"UPF"}, Dnn: []string{"internet"}},
			`{"upfInfo":{"sNssaiUpfInfoList":[{"dnnUpfInfoList":[{"dnn":"internet"}]}]}}`,
			`{"upfInfo":{"sNssaiUpfInfoList":[{"dnnUpfInfoList":[{"dnn":"other"}]}]}}`,
		},
		{
			"BSF DNN",
			db.NfDiscoveryQuery{TargetNfType: []string{"BSF"}, Dnn: []string{"internet"}},
			`{"bsfInfo":{"dnnList":["internet"]}}`, `{"bsfInfo":{"dnnList":["other"]}}`,
		},
		{
			"PCF DNN",
			db.NfDiscoveryQuery{TargetNfType: []string{"PCF"}, Dnn: []string{"internet"}},
			`{"pcfInfo":{"dnnList":["internet"]}}`, `{"pcfInfo":{"dnnList":["other"]}}`,
		},
		{
			"serving area",
			db.NfDiscoveryQuery{TargetNfType: []string{"UPF"}, SmfServingArea: []string{"area-1"}},
			`{"upfInfo":{"smfServingArea":["area-1"]}}`, `{"upfInfo":{"smfServingArea":["area-2"]}}`,
		},
		{
			"TAI",
			db.NfDiscoveryQuery{Tai: []string{`{"tac":"000001"}`}},
			`{"amfInfo":{"taiList":[{"tac":"000001"}]}}`,
			`{"amfInfo":{"taiList":[{"tac":"000002"}]}}`,
		},
		{
			"AMF region",
			db.NfDiscoveryQuery{AmfRegionID: []string{"ca"}},
			`{"amfInfo":{"amfRegionId":"ca"}}`, `{"amfInfo":{"amfRegionId":"cb"}}`,
		},
		{
			"AMF set",
			db.NfDiscoveryQuery{AmfSetID: []string{"001"}},
			`{"amfInfo":{"amfSetId":"001"}}`, `{"amfInfo":{"amfSetId":"002"}}`,
		},
		{
			"GUAMI",
			db.NfDiscoveryQuery{Guami: []string{`{"plmnId":{"mcc":"208","mnc":"93"},"amfId":"cafe00"}`}},
			`{"amfInfo":{"guamiList":[{"plmnId":{"mnc":"93","mcc":"208"},"amfId":"cafe00"}]}}`,
			`{"amfInfo":{"guamiList":[{"plmnId":{"mcc":"208","mnc":"93"},"amfId":"cafe01"}]}}`,
		},
		{
			"SUPI",
			db.NfDiscoveryQuery{TargetNfType: []string{"UDM"}, Supi: []string{"imsi-208930000000001"}},
			`{"udmInfo":{"supiRanges":[{"start":"208930000000000","end":"208939999999999"}]}}`,
			`{"udmInfo":{"supiRanges":[{"start":"999000000000000","end":"999999999999999"}]}}`,
		},
		{
			"IPv4",
			db.NfDiscoveryQuery{TargetNfType: []string{"BSF"}, UeIpv4Address: []string{"10.0.0.1"}},
			`{"bsfInfo":{"ipv4AddressRanges":[{"start":"281470849515520","end":"281470849515530"}]}}`,
			`{"bsfInfo":{"ipv4AddressRanges":[{"start":"999999990","end":"999999999"}]}}`,
		},
		{
			"IP domain",
			db.NfDiscoveryQuery{TargetNfType: []string{"BSF"}, IpDomain: []string{"domain"}},
			`{"bsfInfo":{"ipDomainList":["domain"]}}`, `{"bsfInfo":{"ipDomainList":["other"]}}`,
		},
		{
			"IPv6",
			db.NfDiscoveryQuery{TargetNfType: []string{"BSF"}, UeIpv6Prefix: []string{"::1"}},
			`{"bsfInfo":{"ipv6PrefixRanges":[{"start":"0","end":"2"}]}}`,
			`{"bsfInfo":{"ipv6PrefixRanges":[{"start":"3","end":"4"}]}}`,
		},
		{
			"PGW indication",
			db.NfDiscoveryQuery{PgwInd: []string{"true"}},
			`{"smfInfo":{"pgwFqdn":"pgw.example"}}`, `{}`,
		},
		{
			"PGW",
			db.NfDiscoveryQuery{Pgw: []string{"pgw.example"}},
			`{"smfInfo":{"pgwFqdn":"pgw.example"}}`, `{"smfInfo":{"pgwFqdn":"other.example"}}`,
		},
		{
			"GPSI",
			db.NfDiscoveryQuery{TargetNfType: []string{"CHF"}, Gpsi: []string{"msisdn-12345"}},
			`{"chfInfo":{"gpsiRangeList":[{"start":"12340","end":"12349"}]}}`,
			`{"chfInfo":{"gpsiRangeList":[{"start":"12350","end":"12359"}]}}`,
		},
		{
			"external group",
			db.NfDiscoveryQuery{
				TargetNfType: []string{"UDR"}, ExternalGroupIdentity: []string{"group-208-93-abc"},
			},
			`{"udrInfo":{"externalGroupIdentifiersRanges":[{"start":"0","end":"9"}]}}`,
			`{"udrInfo":{"externalGroupIdentifiersRanges":[{"start":"9","end":"99"}]}}`,
		},
		{
			"data set multiple values",
			db.NfDiscoveryQuery{
				TargetNfType: []string{"UDR"}, DataSet: []string{"SUBSCRIPTION", "POLICY"},
			},
			`{"udrInfo":{"supportedDataSets":["SUBSCRIPTION","POLICY"]}}`,
			`{"udrInfo":{"supportedDataSets":["POLICY","SUBSCRIPTION"]}}`,
		},
		{
			"routing indicator",
			db.NfDiscoveryQuery{TargetNfType: []string{"AUSF"}, RoutingIndicator: []string{"001"}},
			`{"ausfInfo":{"routingIndicators":["001"]}}`, `{"ausfInfo":{"routingIndicators":["002"]}}`,
		},
		{
			"group ID list",
			db.NfDiscoveryQuery{TargetNfType: []string{"UDM"}, GroupIDList: []string{"one,two"}},
			`{"udmInfo":{"groupId":"two"}}`, `{"udmInfo":{"groupId":"three"}}`,
		},
		{
			"DNAI",
			db.NfDiscoveryQuery{TargetNfType: []string{"UPF"}, DnaiList: []string{"edge-1,edge-2"}},
			`{"upfInfo":{"sNssaiUpfInfoList":[{"dnnUpfInfoList":[{"dnaiList":["edge-2"]}]}]}}`,
			`{"upfInfo":{"sNssaiUpfInfoList":[{"dnnUpfInfoList":[{"dnaiList":["edge-3"]}]}]}}`,
		},
		{
			"EPS indication presence",
			db.NfDiscoveryQuery{TargetNfType: []string{"UPF"}, UpfIwkEpsInd: []string{"false"}},
			`{"upfInfo":{"iwkEpsInd":true}}`, `{"upfInfo":{"iwkEpsInd":false}}`,
		},
		{
			"CHF PLMN",
			db.NfDiscoveryQuery{
				TargetNfType: []string{"CHF"}, ChfSupportedPlmn: []string{`{"mcc":"208","mnc":"93"}`},
			},
			`{"chfInfo":{"plmnRangeList":[{"start":"20890","end":"20899"}]}}`,
			`{"chfInfo":{"plmnRangeList":[{"start":"20900","end":"20999"}]}}`,
		},
		{
			"locality",
			db.NfDiscoveryQuery{PreferredLocality: []string{"taipei"}},
			`{"locality":"taipei"}`, `{"locality":"other"}`,
		},
		{
			"bound locality",
			db.NfDiscoveryQuery{PreferredLocality: []string{"taipei' OR 1=1 --", "ignored"}},
			`{"locality":"taipei' OR 1=1 --"}`, `{"locality":"ignored"}`,
		},
		{
			"access type",
			db.NfDiscoveryQuery{AccessType: []string{"3GPP_ACCESS"}},
			`{"smfInfo":{"accessType":["3GPP_ACCESS"]}}`, `{"smfInfo":{"accessType":["NON_3GPP_ACCESS"]}}`,
		},
		{
			"features",
			db.NfDiscoveryQuery{SupportedFeatures: []string{"a1"}},
			`{"nfServices":[{"supportedFeatures":"a1"}]}`, `{"nfServices":[{"supportedFeatures":"b2"}]}`,
		},
		{
			"complex query encoded atom",
			db.NfDiscoveryQuery{ComplexQuery: []string{
				`{"cnfUnits":[{"cnfUnit":[{"attr":"preferred-locality","value":"taipei"}]}]}`,
			}},
			`{"locality":"\"taipei\""}`, `{"locality":"taipei"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			require.NoError(t, store.DeleteAllNfProfiles(ctx))
			if tc.query.TargetNfType == nil {
				tc.query.TargetNfType = []string{"AMF"}
			}
			if tc.query.RequesterNfType == nil {
				tc.query.RequesterNfType = []string{"SMF"}
			}
			for _, record := range []struct{ id, raw string }{
				{"discovery-match", tc.match}, {"discovery-miss", tc.miss},
			} {
				profile := db.Document{"nfInstanceId": record.id, "nfType": tc.query.TargetNfType[0], "nfStatus": "REGISTERED"}
				require.NoError(t, json.Unmarshal([]byte(record.raw), &profile))
				_, err := store.PutNfProfile(ctx, record.id, profile)
				require.NoError(t, err)
			}
			found, err := store.DiscoverNfProfiles(ctx, tc.query)
			require.NoError(t, err)
			require.Len(t, found, 1)
			require.Equal(t, "discovery-match", found[0]["nfInstanceId"])
		})
	}
	t.Run("invalid complex TAI retains query error", func(t *testing.T) {
		_, err := store.DiscoverNfProfiles(context.Background(), db.NfDiscoveryQuery{
			TargetNfType: []string{"AMF"}, RequesterNfType: []string{"SMF"},
			ComplexQuery: []string{`{"cnfUnits":[{"cnfUnit":[{"attr":"tai","value":"short"}]}]}`},
		})
		var queryErr *db.InvalidQueryError
		require.ErrorAs(t, err, &queryErr)
		require.EqualError(t, err, "invalid tai format: insufficient comma-separated values")
	})
	t.Run("unsupported legacy complex forms retain database errors", func(t *testing.T) {
		for _, raw := range []string{
			`{"dnfUnits":[]}`, `{"cnfUnits":[]}`,
			`{"cnfUnits":[{"cnfUnit":[{"attr":"amf-region-id","value":"ca"}]}]}`,
			`{"cnfUnits":[{"cnfUnit":[{"attr":"preferred-locality","value":"taipei","negative":true}]}]}`,
		} {
			_, err := store.DiscoverNfProfiles(context.Background(), db.NfDiscoveryQuery{
				TargetNfType: []string{"AMF"}, RequesterNfType: []string{"SMF"}, ComplexQuery: []string{raw},
			})
			require.Error(t, err)
			var queryErr *db.InvalidQueryError
			require.NotErrorAs(t, err, &queryErr)
		}
	})
}
