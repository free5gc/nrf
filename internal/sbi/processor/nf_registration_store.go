package processor

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/openapi/models"
)

var errRegistrationTypeConflict = errors.New("registered NF type cannot be changed")

// registrationReplacement replaces the public profile completely while retaining
// the database ID and an existing suspension timestamp. All caller data is literal
// so strings beginning with '$' cannot become aggregation expressions.
func registrationReplacement(stored bson.M) mongo.Pipeline {
	parts := bson.A{
		bson.M{"$literal": stored},
		bson.M{"_id": "$_id"},
	}
	if stored["nfStatus"] == string(models.Nrf_NFMgmt_NFStatus_SUSPENDED) {
		parts = append(parts, bson.M{nrf_context.SuspendedAtField: bson.M{"$ifNull": bson.A{
			"$" + nrf_context.SuspendedAtField, stored[nrf_context.LastHeartBeatField],
		}}})
	}
	return mongo.Pipeline{bson.D{{Key: "$replaceWith", Value: bson.M{"$mergeObjects": parts}}}}
}

// storeRegistration requires the unique nfInstanceId index established before
// the SBI listener starts. The immutable type is part of the atomic predicate.
// The preimage determines 201 versus 200 without a separate existence query.
func storeRegistration(ctx context.Context, stored bson.M) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	coll := nrf_context.NfProfileCollection()
	filter := bson.M{"nfInstanceId": stored["nfInstanceId"], "nfType": stored["nfType"]}
	pipeline := registrationReplacement(stored)
	var previous bson.M
	err := coll.FindOneAndUpdate(ctx, filter, pipeline, options.FindOneAndUpdate().SetUpsert(true)).Decode(&previous)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil // upsert inserted a document; there is no preimage
	}
	if mongo.IsDuplicateKeyError(err) {
		// A simultaneous create may have won, or an existing UUID has another
		// type. Retry the SAME predicate without upsert; never weaken it to ID only.
		err = coll.FindOneAndUpdate(ctx, filter, pipeline).Decode(&previous)
		if errors.Is(err, mongo.ErrNoDocuments) {
			return false, errRegistrationTypeConflict
		}
	}
	return err == nil, err
}
