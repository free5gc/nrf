package mongodb

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db"
)

var suspendableStatuses = []string{"REGISTERED", "UNDISCOVERABLE"}

func (n *nrfMongo) profiles() *mongo.Collection {
	return n.client.Database(n.databaseName).Collection(collNfProfile)
}

func (n *nrfMongo) BackfillNfHeartbeats(ctx context.Context, at time.Time) error {
	_, err := n.profiles().UpdateMany(ctx, bson.M{
		"nfStatus": bson.M{"$in": suspendableStatuses}, nrf_context.LastHeartBeatField: bson.M{"$exists": false},
	}, bson.M{"$set": bson.M{nrf_context.LastHeartBeatField: at.Format(time.RFC3339)}})
	return err
}

func (n *nrfMongo) ListNfHeartbeatTimers(ctx context.Context) ([]interface{}, error) {
	return n.profiles().Distinct(ctx, "heartBeatTimer", bson.M{"nfStatus": bson.M{"$in": suspendableStatuses}})
}

func claimDocument(result *mongo.SingleResult) (db.Document, error) {
	var raw db.Document
	if err := result.Decode(&raw); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, db.ErrNotFound
		}
		return nil, err
	}
	delete(raw, "_id")
	return raw, nil
}

func (n *nrfMongo) ClaimStaleNfProfile(ctx context.Context, q db.NfSuspensionQuery) (db.Document, error) {
	timers := bson.A{bson.M{"heartBeatTimer": q.Timer}}
	if q.IncludeUnusableTimer {
		timers = append(timers, bson.M{"heartBeatTimer": bson.M{"$not": bson.M{"$gt": 0}}})
	}
	return claimDocument(n.profiles().FindOneAndUpdate(ctx, bson.M{
		"nfStatus": q.From, "$or": timers,
		nrf_context.LastHeartBeatField: bson.M{"$lt": q.Before.Format(time.RFC3339)},
	}, bson.M{"$set": bson.M{
		"nfStatus": "SUSPENDED", nrf_context.SuspendedAtField: q.At.Format(time.RFC3339),
		nrf_context.SuspendedFromField: q.From,
	}}, options.FindOneAndUpdate().SetReturnDocument(options.After)))
}

func (n *nrfMongo) IsNfProfileSuspended(ctx context.Context, id string) (bool, error) {
	err := n.profiles().FindOne(ctx, bson.M{"nfInstanceId": id, "nfStatus": "SUSPENDED"}).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	return err == nil, err
}

func (n *nrfMongo) BackfillNfSuspensions(ctx context.Context, at time.Time) error {
	_, err := n.profiles().UpdateMany(ctx, bson.M{
		"nfStatus": "SUSPENDED", nrf_context.SuspendedAtField: bson.M{"$exists": false},
	}, bson.M{"$set": bson.M{nrf_context.SuspendedAtField: at.Format(time.RFC3339)}})
	return err
}

func (n *nrfMongo) ClaimStaleSuspendedNfProfile(ctx context.Context, before time.Time) (db.Document, error) {
	cutoff := before.Format(time.RFC3339)
	return claimDocument(n.profiles().FindOneAndDelete(ctx, bson.M{
		"nfStatus": "SUSPENDED", nrf_context.SuspendedAtField: bson.M{"$lt": cutoff},
		"$or": []bson.M{
			{nrf_context.LastHeartBeatField: bson.M{"$lt": cutoff}},
			{nrf_context.LastHeartBeatField: bson.M{"$exists": false}},
		},
	}))
}

func (n *nrfMongo) NfProfileExists(ctx context.Context, id string) (bool, error) {
	err := n.profiles().FindOne(ctx, bson.M{"nfInstanceId": id}).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	return err == nil, err
}

func (n *nrfMongo) RecordNfHeartbeat(ctx context.Context, id string, timer int, at time.Time) error {
	_, err := n.profiles().UpdateOne(ctx, bson.M{"nfInstanceId": id}, bson.M{"$set": bson.M{
		nrf_context.LastHeartBeatField: at.Format(time.RFC3339), "heartBeatTimer": int32(timer),
	}})
	return err
}

func (n *nrfMongo) ClearNfSuspension(ctx context.Context, id string) (bool, error) {
	result, err := n.profiles().UpdateOne(ctx,
		bson.M{"nfInstanceId": id, "nfStatus": bson.M{"$ne": "SUSPENDED"}},
		bson.M{"$unset": bson.M{nrf_context.SuspendedAtField: "", nrf_context.SuspendedFromField: ""}})
	return err == nil && result.ModifiedCount > 0, err
}

func (n *nrfMongo) AdoptNfSuspension(ctx context.Context, id string) error {
	_, err := n.profiles().UpdateOne(ctx, bson.M{"nfInstanceId": id, "nfStatus": "SUSPENDED"},
		bson.M{"$unset": bson.M{nrf_context.SuspendedFromField: ""}})
	return err
}

func (n *nrfMongo) LiftNfSuspension(ctx context.Context, id, from string) (bool, error) {
	result, err := n.profiles().UpdateOne(ctx, bson.M{
		"nfInstanceId": id, "nfStatus": "SUSPENDED", nrf_context.SuspendedFromField: from,
	}, bson.M{
		"$set":   bson.M{"nfStatus": from},
		"$unset": bson.M{nrf_context.SuspendedAtField: "", nrf_context.SuspendedFromField: ""},
	})
	return err == nil && result.MatchedCount > 0, err
}
