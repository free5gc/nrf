package mongodb

import (
	"context"
	"encoding/json"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/util/mongoapi"
)

func getOne(collection string, filter bson.M) (db.Document, error) {
	doc, err := mongoapi.RestfulAPIGetOne(collection, filter)
	if err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, db.ErrNotFound
	}
	return doc, nil
}

func (n *nrfMongo) PutNfProfile(ctx context.Context, id string, profile db.Document) (bool, error) {
	return mongoapi.RestfulAPIPutOne(collNfProfile, bson.M{"nfInstanceId": id}, profile)
}

func (n *nrfMongo) GetNfProfile(ctx context.Context, id string) (db.Document, error) {
	return getOne(collNfProfile, bson.M{"nfInstanceId": id})
}

func (n *nrfMongo) GetNfProfileByType(ctx context.Context, nfType string) (db.Document, error) {
	return getOne(collNfProfile, bson.M{"nfType": nfType})
}

func patchOne(collection string, filter bson.M, patch json.RawMessage) (db.Document, error) {
	if err := mongoapi.RestfulAPIJSONPatch(collection, filter, patch); err != nil {
		return nil, &db.PatchError{Err: err}
	}
	return getOne(collection, filter)
}

func (n *nrfMongo) PatchNfProfile(ctx context.Context, id string, patch json.RawMessage) (db.Document, error) {
	return patchOne(collNfProfile, bson.M{"nfInstanceId": id}, patch)
}

func (n *nrfMongo) GetNfProfilesByID(ctx context.Context, id string) ([]db.Document, error) {
	return mongoapi.RestfulAPIGetMany(collNfProfile, bson.M{"nfInstanceId": id})
}

func (n *nrfMongo) DeleteNfProfile(ctx context.Context, id string) error {
	result, err := n.profiles().DeleteMany(ctx, bson.M{"nfInstanceId": id})
	if err != nil {
		return err
	}
	if result.DeletedCount == 0 {
		return db.ErrNotFound
	}
	return nil
}

func (n *nrfMongo) ListNfInstanceIDs(ctx context.Context, nfType string) ([]string, error) {
	filter := bson.M{}
	if nfType != "" {
		filter["nfType"] = nfType
	}
	cursor, err := n.profiles().Find(ctx, filter,
		options.Find().SetProjection(bson.M{"_id": 0, "nfInstanceId": 1}).
			SetSort(bson.D{{Key: "nfInstanceId", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := cursor.Close(ctx); closeErr != nil {
			logger.NfmLog.Warnf("Close NF list cursor: %v", closeErr)
		}
	}()
	var ids []string
	for cursor.Next(ctx) {
		var row struct {
			ID string `bson:"nfInstanceId"`
		}
		if err = cursor.Decode(&row); err != nil {
			return nil, err
		}
		ids = append(ids, row.ID)
	}
	return ids, cursor.Err()
}

func (n *nrfMongo) DeleteAllNfProfiles(ctx context.Context) error {
	return mongoapi.Drop(collNfProfile)
}

func (n *nrfMongo) CreateSubscription(ctx context.Context, sub db.Document) error {
	existed, err := mongoapi.RestfulAPIPutOneNotUpdate(collSubscription,
		bson.M{"subscriptionId": sub["subscriptionId"]}, sub)
	if err != nil {
		return err
	}
	if existed {
		return db.ErrAlreadyExists
	}
	return nil
}

func (n *nrfMongo) PatchSubscription(ctx context.Context, id string, patch json.RawMessage) (db.Document, error) {
	return patchOne(collSubscription, bson.M{"subscriptionId": id}, patch)
}

func (n *nrfMongo) DeleteSubscription(ctx context.Context, id string) error {
	return mongoapi.RestfulAPIDeleteMany(collSubscription, bson.M{"subscriptionId": id})
}
