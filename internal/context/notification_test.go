package context

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"

	"github.com/free5gc/openapi/models"
)

func TestNotificationWithoutSubscrCond(t *testing.T) {
	profile := &models.Nrf_NFMgmt_NFProfile{
		NfType:       models.Nrf_NFMgmt_NFType_PCF,
		NfInstanceId: "1c4e0707-4f7d-4c20-9b7a-27ea3777cbbb",
	}
	require.ElementsMatch(t, []bson.M{
		{"subscrCond": nil},
		{"subscrCond.nfType": profile.NfType},
		{"subscrCond.nfInstanceId": profile.NfInstanceId},
	}, getNotificationFilters(profile))
}
