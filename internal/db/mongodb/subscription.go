package mongodb

import (
	"context"
	"encoding/json"
	"fmt"

	"go.mongodb.org/mongo-driver/bson"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/util/mongoapi"
)

func (n *nrfMongo) ListSubscriptionsByFilter(ctx context.Context, f db.SubscriptionMatch) ([]db.Document, error) {
	filter, err := subscriptionFilter(f)
	if err != nil {
		return nil, err
	}
	return mongoapi.RestfulAPIGetMany(collSubscription, filter)
}

func subscriptionFilter(f db.SubscriptionMatch) (bson.M, error) {
	switch f.Kind {
	case db.MatchNfType:
		return bson.M{"subscrCond.nfType": f.NfType}, nil
	case db.MatchNfInstanceID:
		return bson.M{"subscrCond.nfInstanceId": f.NfInstanceID}, nil
	case db.MatchService:
		var names bson.A
		for _, name := range f.ServiceNames {
			names = append(names, string(name))
		}
		return bson.M{"subscrCond.serviceName": bson.M{"$in": names}}, nil
	case db.MatchAmf:
		return bson.M{"subscrCond.amfSetId": f.AmfSetID, "subscrCond.amfRegionId": f.AmfRegionID}, nil
	case db.MatchGuami:
		var filter bson.M
		if f.GuamiList != nil {
			var guamis bson.A
			for _, guami := range f.GuamiList {
				guamis = append(guamis, bson.M{"subscrCond.guamiList": bson.M{"$elemMatch": matchDocument(guami)}})
			}
			filter = bson.M{"$or": guamis}
		}
		return filter, nil
	case db.MatchNetworkSlice:
		var slices bson.A
		for _, snssai := range f.Snssais {
			slices = append(slices, bson.M{"subscrCond.snssaiList": bson.M{"$elemMatch": matchDocument(snssai)}})
		}
		var nsis bson.A
		for _, nsi := range f.NsiList {
			nsis = append(nsis, nsi)
		}
		if nsis != nil {
			return bson.M{"$and": bson.A{
				bson.M{"subscrCond.nsiList": bson.M{"$in": nsis}},
				bson.M{"$or": slices},
			}}, nil
		}
		return bson.M{"$and": bson.A{bson.M{"$or": slices}}}, nil
	case db.MatchNfGroup:
		return bson.M{"subscrCond.nfType": f.NfType, "subscrCond.nfGroupId": f.NfGroupID}, nil
	default:
		return nil, fmt.Errorf("unsupported subscription match %q", f.Kind)
	}
}

// Keep the legacy JSON-tag conversion and log-and-continue error behavior.
func matchDocument(value interface{}) bson.M {
	raw, err := json.Marshal(value)
	if err != nil {
		logger.NfmLog.Error(err)
	}
	doc := bson.M{}
	if err = json.Unmarshal(raw, &doc); err != nil {
		logger.NfmLog.Error(err)
	}
	return doc
}
