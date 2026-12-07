package mongodb

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
)

func TestDiscoveryLegacyPresenceAndMultiValueSemantics(t *testing.T) {
	base := url.Values{"target-nf-type": {"UPF"}, "requester-nf-type": {"SMF"}}
	without, err := buildFilter(base)
	require.NoError(t, err)
	base["upf-iwk-eps-ind"] = []string{"false"}
	with, err := buildFilter(base)
	require.NoError(t, err)
	// The existing implementation checks presence, even when the value is "false".
	require.Len(t, with["$and"], len(without["$and"].([]bson.M))+1)
	require.Contains(t, with["$and"], bson.M{"upfInfo.iwkEpsInd": true})

	values := url.Values{
		"target-nf-type": {"UDR"}, "requester-nf-type": {"SMF"}, "data-set": {"SUBSCRIPTION", "POLICY"},
	}
	filter, err := buildFilter(values)
	require.NoError(t, err)
	raw, err := bson.MarshalExtJSON(filter, false, false)
	require.NoError(t, err)
	require.Contains(t, string(raw), "udrInfo.supportedDataSets")
	require.Contains(t, string(raw), `"SUBSCRIPTION","POLICY"`)
}

func TestDiscoveryInvalidComplexTaiReturnsLegacyError(t *testing.T) {
	_, err := buildFilter(url.Values{
		"target-nf-type": {"AMF"}, "requester-nf-type": {"SMF"},
		"complexQuery": {`{"cnfUnits":[{"cnfUnit":[{"attr":"tai","value":"short"}]}]}`},
	})
	require.EqualError(t, err, "invalid tai format: insufficient comma-separated values")
}
