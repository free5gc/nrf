package processor

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"

	nrf_context "github.com/free5gc/nrf/internal/context"
)

func TestNFUpdateHeartBeatFailureMongo(t *testing.T) {
	ctx := setupNFProfileMongo(t, "NRF_ISSUE1412_MONGO_URI")
	coll := nrf_context.NfProfileCollection()
	const old = "2000-01-01T00:00:00Z"
	// Reject only changes to the timestamp. A status-only patch can still succeed.
	validator := bson.M{nrf_context.LastHeartBeatField: old}
	require.NoError(t, coll.Database().CreateCollection(ctx, coll.Name(),
		options.CreateCollection().SetValidator(validator)))
	_, err := coll.InsertOne(ctx, bson.M{
		"nfInstanceId": listTestID, "nfType": "AMF", "nfStatus": "SUSPENDED",
		nrf_context.LastHeartBeatField: old, nrf_context.SuspendedAtField: old,
	})
	require.NoError(t, err)

	p := &Processor{}
	patch := []byte(`[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`)
	response, pd := p.UpdateNFInstanceProcedure(listTestID, patch)
	require.Nil(t, response)
	require.NotNil(t, pd)
	require.EqualValues(t, http.StatusInternalServerError, pd.Status)
	require.Equal(t, "SYSTEM_FAILURE", pd.Cause)

	filter := bson.M{"nfInstanceId": listTestID}
	var stored bson.M
	require.NoError(t, coll.FindOne(ctx, filter).Decode(&stored))
	require.Equal(t, "SUSPENDED", stored["nfStatus"])
	require.Equal(t, old, stored[nrf_context.LastHeartBeatField])
	require.Equal(t, old, stored[nrf_context.SuspendedAtField])

	// The same request must restore the instance once heartbeat writes work again.
	require.NoError(t, coll.Database().RunCommand(ctx, bson.D{
		{Key: "collMod", Value: coll.Name()}, {Key: "validator", Value: bson.M{}},
	}).Err())
	response, pd = p.UpdateNFInstanceProcedure(listTestID, patch)
	require.Nil(t, pd)
	require.Equal(t, "REGISTERED", response["nfStatus"])
	var restored bson.M
	require.NoError(t, coll.FindOne(ctx, filter).Decode(&restored))
	require.Equal(t, "REGISTERED", restored["nfStatus"])
	require.NotEmpty(t, restored[nrf_context.LastHeartBeatField])
	require.NotEqual(t, old, restored[nrf_context.LastHeartBeatField])
	require.NotContains(t, restored, nrf_context.SuspendedAtField)
}
