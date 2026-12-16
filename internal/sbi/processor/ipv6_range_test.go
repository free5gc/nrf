package processor

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func TestBSFIPv6RangeFilter(t *testing.T) {
	// ::a is decimal 10. Include single-digit starts (e.g. 9) and longer
	// ends (e.g. 100) even when their lexical order would exclude them.
	filter, err := buildFilter(url.Values{
		"target-nf-type": {"BSF"}, "requester-nf-type": {"PCF"}, "ue-ipv6-prefix": {"::a"},
	})
	require.NoError(t, err)
	bounds := bson.M{"$and": []bson.M{
		{"$or": []bson.M{
			{"start": bson.M{"$regex": "^[0-9]{2}$", "$lte": "10"}},
			{"start": bson.M{"$regex": "^[0-9]{1,1}$"}},
		}},
		{"$or": []bson.M{
			{"end": bson.M{"$regex": "^[0-9]{2}$", "$gte": "10"}},
			{"end": bson.M{"$regex": "^[0-9]{3,39}$"}},
		}},
	}}
	require.Contains(t, filter["$and"], bson.M{"$or": []bson.M{
		{"bsfInfo.ipv6PrefixRanges": bson.M{"$elemMatch": bounds}},
		{"bsfInfo.ipv6PrefixRanges": bson.M{"$exists": false}},
	}})
}

// Use a collectionless aggregation so the optional MongoDB 5.1+ test never writes profiles.
func TestBSFIPv6RangeDiscovery(t *testing.T) {
	uri := os.Getenv("NRF_TEST_MONGODB_URI")
	if uri == "" {
		t.Skip("set NRF_TEST_MONGODB_URI to run against MongoDB 5.1+")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	require.NoError(t, err)
	defer func() { require.NoError(t, client.Disconnect(context.Background())) }()

	// Existing registrations store IPv6 endpoints as unpadded decimal strings.
	interval := func(start, end string) bson.M {
		return bson.M{"start": start, "end": end}
	}
	profile := func(name string, ranges ...bson.M) bson.M {
		doc := bson.M{"nfType": "BSF", "nfStatus": "REGISTERED", "nfInstanceId": name}
		if ranges != nil {
			doc["bsfInfo"] = bson.M{"ipv6PrefixRanges": ranges}
		}
		return doc
	}
	docs := bson.A{
		profile("any"),
		profile("small", interval("9", "11")),
		profile("split", interval("0", "8"), interval("12", "15")),
		profile("high", interval("99999999999999999999999999999999999999", "340282366920938463463374607431768211455")),
	}
	for _, tt := range []struct {
		ip   string
		want []string
	}{
		{"::", []string{"any", "split"}},
		{"::9", []string{"any", "small"}},
		{"::a", []string{"any", "small"}},
		{"::b", []string{"any", "small"}},
		{"::c", []string{"any", "split"}},
		{"2001:db8::", []string{"any"}},
		{"8000::", []string{"any", "high"}},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"any", "high"}},
	} {
		t.Run(tt.ip, func(t *testing.T) {
			filter, err := buildFilter(url.Values{
				"target-nf-type": {"BSF"}, "requester-nf-type": {"PCF"}, "ue-ipv6-prefix": {tt.ip},
			})
			require.NoError(t, err)
			cur, err := client.Database("test").Aggregate(ctx, mongo.Pipeline{
				{{Key: "$documents", Value: docs}},
				{{Key: "$match", Value: filter}},
			})
			require.NoError(t, err)
			var found []bson.M
			require.NoError(t, cur.All(ctx, &found))
			var got []string
			for _, doc := range found {
				got = append(got, doc["nfInstanceId"].(string))
			}
			require.ElementsMatch(t, tt.want, got)
		})
	}
}
