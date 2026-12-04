package context

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// EnsureRegistrationIndex must succeed before any registration is served.
// It does not remove data or existing indexes. Operators must resolve legacy
// duplicates/noncanonical UUIDs offline before this version starts serving.
func EnsureRegistrationIndex(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	coll := NfProfileCollection()
	cur, err := coll.Aggregate(ctx, mongo.Pipeline{
		bson.D{{Key: "$group", Value: bson.M{
			"_id": bson.M{"$toLower": "$nfInstanceId"}, "count": bson.M{"$sum": 1},
		}}},
		bson.D{{Key: "$match", Value: bson.M{"count": bson.M{"$gt": 1}}}},
		bson.D{{Key: "$limit", Value: 1}},
	})
	if err != nil {
		return fmt.Errorf("check duplicate NF IDs: %w", err)
	}
	defer func() {
		if closeErr := cur.Close(ctx); closeErr != nil {
			fmt.Printf("close NRF registration preflight cursor: %v\n", closeErr)
		}
	}()
	if cur.Next(ctx) {
		return errors.New("duplicate NF IDs exist; stop all NRF writers and follow " +
			"remove duplicates before enabling secure registration; no data was deleted")
	}
	if err = cur.Err(); err != nil {
		return fmt.Errorf("check duplicate NF IDs: %w", err)
	}
	const canonical = `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
	err = coll.FindOne(ctx, bson.M{"nfInstanceId": bson.M{"$not": bson.M{"$regex": canonical}}}).Err()
	if err == nil {
		return errors.New("noncanonical NF IDs exist; offline migration is required; no data was modified")
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return fmt.Errorf("check canonical NF IDs: %w", err)
	}
	_, err = coll.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "nfInstanceId", Value: 1}},
		Options: options.Index().SetName("nfInstanceId_unique").SetUnique(true),
	})
	if err != nil {
		return fmt.Errorf("mandatory unique NF ID index unavailable; follow offline migration instructions: %w", err)
	}
	return nil
}
