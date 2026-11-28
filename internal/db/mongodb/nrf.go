package mongodb

import (
	"context"
	"encoding/json"
	"time"

	"github.com/mitchellh/mapstructure"
	"go.mongodb.org/mongo-driver/bson"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/openapi/models"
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

func (n *nrfMongo) DeleteNfProfile(ctx context.Context, id string) ([]db.Document, error) {
	filter := bson.M{"nfInstanceId": id}
	profiles, err := mongoapi.RestfulAPIGetMany(collNfProfile, filter)
	if err != nil {
		return nil, err
	}
	// This wait and DeleteMany are deliberately preserved from NFDeregisterProcedure.
	time.Sleep(500 * time.Millisecond)
	if err = mongoapi.RestfulAPIDeleteMany(collNfProfile, filter); err != nil {
		return nil, err
	}
	if len(profiles) == 0 {
		return nil, db.ErrNotFound
	}
	return profiles, nil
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

func (n *nrfMongo) GetUriList(ctx context.Context, nfType string) (db.Document, error) {
	return getOne(collUriList, bson.M{"nfType": nfType})
}

func (n *nrfMongo) ListUriLists(ctx context.Context, nfType string) ([]db.Document, error) {
	filter := bson.M{}
	if nfType != "" {
		filter["nfType"] = nfType
	}
	return mongoapi.RestfulAPIGetMany(collUriList, filter)
}

func (n *nrfMongo) AddUriToList(ctx context.Context, nfType, uri string) error {
	filter := bson.M{"nfType": nfType}
	doc, err := mongoapi.RestfulAPIGetOne(collUriList, filter)
	if err != nil {
		// The original Location helper logged this and continued with an empty list.
		logger.NfmLog.Errorf("SetLocationHeader err: %+v", err)
	}
	var original nrf_context.UriList
	if err = mapstructure.Decode(doc, &original); err != nil {
		logger.NfmLog.Errorf("SetLocationHeader err: %+v", err)
	}
	var updated nrf_context.UriList
	nnrfUriList(&original, &updated, []string{uri})
	updated.NfType = models.Nrf_NFMgmt_NFType(nfType)
	raw, err := json.Marshal(updated)
	if err != nil {
		logger.NfmLog.Errorf("SetLocationHeader err: %+v", err)
	}
	data := bson.M{}
	if err = json.Unmarshal(raw, &data); err != nil {
		logger.NfmLog.Errorf("SetLocationHeader err: %+v", err)
	}
	existed, err := mongoapi.RestfulAPIPutOne(collUriList, filter, data)
	if err != nil {
		return err
	}
	if existed {
		logger.NfmLog.Info("urilist update")
	} else {
		logger.NfmLog.Info("urilist create")
	}
	return nil
}

func (n *nrfMongo) RemoveUriFromList(ctx context.Context, nfType, uri string) error {
	return mongoapi.RestfulAPIPullOne(collUriList, bson.M{"nfType": nfType},
		bson.M{"_link.item": bson.M{"href": uri}, "multi": true})
}

func nnrfUriList(originalUL *nrf_context.UriList, ul *nrf_context.UriList, location []string) {
	var i int
	var links *nrf_context.Links
	var flag bool
	var item []nrf_context.Item
	flag = true
	links = new(nrf_context.Links)
	size := len(location) + len(originalUL.Link.Item)

	// check duplicate
	for i = 0; i < len(originalUL.Link.Item); i++ {
		if originalUL.Link.Item[i].Href == location[0] {
			flag = false
		}
	}

	if flag {
		item = make([]nrf_context.Item, size)
		for i = 0; i < len(originalUL.Link.Item); i++ {
			item[i].Href = originalUL.Link.Item[i].Href
		}
		for i = len(originalUL.Link.Item); i < len(location)+len(originalUL.Link.Item); i++ {
			item[i].Href = location[i-len(originalUL.Link.Item)]
		}
	} else {
		item = make([]nrf_context.Item, size-1)
		for i = 0; i < len(originalUL.Link.Item); i++ {
			item[i].Href = originalUL.Link.Item[i].Href
		}
	}

	links.Item = item
	ul.Link = *links
}
