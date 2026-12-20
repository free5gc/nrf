package context

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"

	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

// TS 29.510 clause 6.1.6.2.35 defines mutually exclusive subscription
// conditions; group subscriptions must never match the type-only query.
func TestNotificationGroupFilters(t *testing.T) {
	udr := models.Nrf_NFMgmt_NFProfile{NfType: models.Nrf_NFMgmt_NFType_UDR}
	udr.UdrInfo = &models.Nrf_NFMgmt_UdrInfo{GroupId: "group-A"}
	udr.UdrInfoList = map[string]models.Nrf_NFMgmt_UdrInfo{
		"one":   {GroupId: "group-B"},
		"two":   {GroupId: "group-A"},
		"empty": {},
	}

	udm := models.Nrf_NFMgmt_NFProfile{NfType: models.Nrf_NFMgmt_NFType_UDM}
	udm.UdmInfo = &models.Nrf_NFMgmt_UdmInfo{GroupId: "group-A"}
	udm.UdmInfoList = map[string]models.Nrf_NFMgmt_UdmInfo{
		"one":   {GroupId: "group-B"},
		"two":   {GroupId: "group-A"},
		"empty": {},
	}

	ausf := models.Nrf_NFMgmt_NFProfile{NfType: models.Nrf_NFMgmt_NFType_AUSF}
	ausf.AusfInfo = &models.Nrf_NFMgmt_AusfInfo{GroupId: "group-A"}
	ausf.AusfInfoList = map[string]models.Nrf_NFMgmt_AusfInfo{
		"one":   {GroupId: "group-B"},
		"two":   {GroupId: "group-A"},
		"empty": {},
	}

	pcf := models.Nrf_NFMgmt_NFProfile{NfType: models.Nrf_NFMgmt_NFType_PCF}
	pcf.PcfInfo = &models.Nrf_NFMgmt_PcfInfo{GroupId: "group-A"}
	pcf.PcfInfoList = map[string]models.Nrf_NFMgmt_PcfInfo{
		"one":   {GroupId: "group-B"},
		"two":   {GroupId: "group-A"},
		"empty": {},
	}

	chf := models.Nrf_NFMgmt_NFProfile{NfType: models.Nrf_NFMgmt_NFType_CHF}
	chf.ChfInfo = &models.Nrf_NFMgmt_ChfInfo{GroupId: "group-A"}
	chf.ChfInfoList = map[string]models.Nrf_NFMgmt_ChfInfo{
		"one":   {GroupId: "group-B"},
		"two":   {GroupId: "group-A"},
		"empty": {},
	}

	hss := models.Nrf_NFMgmt_NFProfile{NfType: models.Nrf_NFMgmt_NFType_HSS}
	hss.HssInfoList = map[string]models.Nrf_NFMgmt_HssInfo{
		"one":   {GroupId: "group-B"},
		"two":   {GroupId: "group-A"},
		"empty": {},
	}

	profiles := []*models.Nrf_NFMgmt_NFProfile{&udr, &udm, &ausf, &pcf, &chf, &hss}

	for _, profile := range profiles {
		t.Run(string(profile.NfType), func(t *testing.T) {
			filters := getNotificationFilters(profile)
			require.Len(t, filters, 3)
			require.Equal(t, bson.M{
				"subscrCond.nfType":        profile.NfType,
				"subscrCond.nfGroupId":     bson.M{"$exists": false},
				"subscrCond.nfGroupIdList": bson.M{"$exists": false},
			}, filters[0])
			require.Equal(t, bson.M{
				"subscrCond.nfInstanceId": profile.NfInstanceId,
			}, filters[1])
			require.Equal(t, bson.M{
				"subscrCond.nfType": profile.NfType,
				"$or": bson.A{
					bson.M{"subscrCond.nfGroupId": bson.M{"$in": []string{"group-A", "group-B"}}},
					bson.M{"subscrCond.nfGroupIdList": bson.M{"$in": []string{"group-A", "group-B"}}},
				},
			}, filters[2])
		})
	}
}

func TestNotificationGroupFiltersWithoutGroup(t *testing.T) {
	profiles := []models.Nrf_NFMgmt_NFProfile{
		{NfType: models.Nrf_NFMgmt_NFType_UDR},
		{NfType: models.Nrf_NFMgmt_NFType_UDR, UdrInfo: &models.Nrf_NFMgmt_UdrInfo{}},
		{
			NfType:  models.Nrf_NFMgmt_NFType_SMF,
			UdrInfo: &models.Nrf_NFMgmt_UdrInfo{GroupId: "group-A"},
		},
	}
	for i := range profiles {
		require.Len(t, getNotificationFilters(&profiles[i]), 2)
	}
}

// A valid group subscription must still match after NFRegister normalizes
// the incoming profile and serializes the result for persistence.
func TestRegistrationPreservesNotificationGroups(t *testing.T) {
	savedConfig := factory.NrfConfig
	t.Cleanup(func() {
		factory.NrfConfig = savedConfig
	})
	factory.NrfConfig = &factory.Config{
		Configuration: &factory.Configuration{
			Sbi: &factory.Sbi{},
		},
	}

	for _, tc := range []struct {
		name    string
		profile string
		want    []string
	}{
		{
			"PCF single group",
			`{"nfType":"PCF","pcfInfo":{"groupId":"group-A","dnnList":["internet"]}}`,
			[]string{"group-A"},
		},
		{
			"CHF single group",
			`{"nfType":"CHF","chfInfo":{"groupId":"group-A"}}`,
			[]string{"group-A"},
		},
		{
			"UDR supplementary list",
			`{"nfType":"UDR","udrInfo":{"groupId":"group-A"},"udrInfoList":{"b":{"groupId":"group-B"}}}`,
			[]string{"group-A", "group-B"},
		},
		{
			"UDM list only",
			`{"nfType":"UDM","udmInfoList":{"a":{"groupId":"group-A"}}}`,
			[]string{"group-A"},
		},
		{
			"AUSF list only",
			`{"nfType":"AUSF","ausfInfoList":{"a":{"groupId":"group-A"}}}`,
			[]string{"group-A"},
		},
		{
			"PCF supplementary list",
			`{"nfType":"PCF","pcfInfo":{"groupId":"group-A"},"pcfInfoList":{"b":{"groupId":"group-B"}}}`,
			[]string{"group-A", "group-B"},
		},
		{
			"PCF list only",
			`{"nfType":"PCF","pcfInfoList":{"a":{"groupId":"group-A"}}}`,
			[]string{"group-A"},
		},
		{
			"CHF list only",
			`{"nfType":"CHF","chfInfoList":{"a":{"groupId":"group-A"}}}`,
			[]string{"group-A"},
		},
		{
			"HSS list only",
			`{"nfType":"HSS","hssInfoList":{"a":{"groupId":"group-A"}}}`,
			[]string{"group-A"},
		},
		{
			"PCF without any group",
			`{"nfType":"PCF","pcfInfo":{"dnnList":["internet"]}}`,
			nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input, normalized, reloaded models.Nrf_NFMgmt_NFProfile
			require.NoError(t, json.Unmarshal([]byte(tc.profile), &input))
			input.NfInstanceId = uuid.NewString()
			input.NfStatus = models.Nrf_NFMgmt_NFStatus_REGISTERED
			require.NoError(t, NnrfNFManagementDataModel(&normalized, &input))

			raw, err := json.Marshal(normalized)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &reloaded))
			require.Equal(t, tc.want, notificationGroupIDs(&reloaded))

			filters := getNotificationFilters(&reloaded)
			if len(tc.want) == 0 {
				require.Len(t, filters, 2)
			} else {
				require.Len(t, filters, 3)
				require.Equal(t, bson.M{
					"subscrCond.nfType": reloaded.NfType,
					"$or": bson.A{
						bson.M{"subscrCond.nfGroupId": bson.M{"$in": tc.want}},
						bson.M{"subscrCond.nfGroupIdList": bson.M{"$in": tc.want}},
					},
				}, filters[2])
			}
		})
	}
}

// Opt-in integration test against a real MongoDB. Its database name is unique
// to the test, so no existing NRF subscription or database is modified.
func TestGetNotificationUriMongo(t *testing.T) {
	uri := os.Getenv("NRF_TEST_MONGODB_URI")
	if uri == "" {
		t.Skip("set NRF_TEST_MONGODB_URI to run the MongoDB integration test")
	}

	savedClient := mongoapi.Client
	t.Cleanup(func() {
		mongoapi.Client = savedClient
	})
	mongoapi.Client = nil
	dbName := "nrf_notification_test_" + uuid.NewString()
	require.NoError(t, mongoapi.SetMongoDB(dbName, uri))
	client := mongoapi.Client
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, client.Database(dbName).Drop(ctx))
		assert.NoError(t, client.Disconnect(ctx))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, client.Ping(ctx, nil))
	collection := client.Database(dbName).Collection("Subscriptions")
	const callback = "http://amf.example/"
	subscription := func(id, path string, condition bson.M) bson.M {
		return bson.M{
			"subscriptionId":          id,
			"nfStatusNotificationUri": callback + path,
			"reqNfType":               "AMF",
			"subscrCond":              condition,
		}
	}
	_, err := collection.InsertMany(ctx, []interface{}{
		subscription("type", "type", bson.M{"nfType": "UDR"}),
		subscription("a", "group-a", bson.M{"nfType": "UDR", "nfGroupId": "group-A"}),
		subscription("b", "group-b", bson.M{"nfType": "UDR", "nfGroupId": "group-B"}),
		subscription("list-a", "group-a", bson.M{
			"conditionType": "NF_GROUP_LIST_COND",
			"nfType":        "UDR",
			"nfGroupIdList": bson.A{"group-A", "group-C"},
		}),
		subscription("list-b", "list-b", bson.M{
			"conditionType": "NF_GROUP_LIST_COND",
			"nfType":        "UDR",
			"nfGroupIdList": bson.A{"group-B"},
		}),
		subscription("other-type", "other-type", bson.M{"nfType": "UDM", "nfGroupId": "group-A"}),
	})
	require.NoError(t, err)

	profile := &models.Nrf_NFMgmt_NFProfile{
		NfInstanceId: uuid.NewString(),
		NfType:       models.Nrf_NFMgmt_NFType_UDR,
		UdrInfo:      &models.Nrf_NFMgmt_UdrInfo{GroupId: "group-A"},
	}
	for _, tc := range []struct {
		groupID string
		want    []string
	}{
		{"group-A", []string{callback + "type", callback + "group-a", callback + "group-a"}},
		{"group-B", []string{callback + "type", callback + "group-b", callback + "list-b"}},
		{"group-D", []string{callback + "type"}},
		{"", []string{callback + "type"}},
	} {
		t.Run(tc.groupID, func(t *testing.T) {
			profile.UdrInfo.GroupId = tc.groupID
			targets := GetNotificationUri(profile)
			got := make([]string, 0, len(targets))
			for _, target := range targets {
				got = append(got, target.Uri)
			}
			require.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestClassifyProfileChangeTargets(t *testing.T) {
	target := func(id string) NotificationTarget {
		return NotificationTarget{
			Uri: "http://amf.example/notify",
			SubscriptionContext: models.Nrf_NFMgmt_SubscriptionContext{
				SubscriptionId: id,
			},
		}
	}
	before := []NotificationTarget{target("removed"), target("unchanged")}
	after := []NotificationTarget{target("added"), target("unchanged")}
	targets := classifyProfileChangeTargets(before, after)
	got := make(map[string]models.Nrf_NFMgmt_ConditionEventType)
	for _, target := range targets {
		id := target.SubscriptionContext.SubscriptionId
		require.NotContains(t, got, id)
		got[id] = target.ConditionEvent
	}
	require.Equal(t, map[string]models.Nrf_NFMgmt_ConditionEventType{
		"removed":   models.Nrf_NFMgmt_ConditionEventType_REMOVED,
		"added":     models.Nrf_NFMgmt_ConditionEventType_ADDED,
		"unchanged": "",
	}, got)
}
