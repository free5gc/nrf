package postgresql

import (
	"context"
	"fmt"

	"github.com/free5gc/nrf/internal/db"
)

func (n *nrfPostgres) ListSubscriptionsByFilter(
	ctx context.Context, match db.SubscriptionMatch,
) ([]db.Document, error) {
	f := &sqlFilter{}
	root := "document"
	var predicate string
	switch match.Kind {
	case db.MatchNfType:
		predicate = f.equal(root, "subscrCond.nfType", match.NfType)
	case db.MatchNfInstanceID:
		predicate = f.equal(root, "subscrCond.nfInstanceId", match.NfInstanceID)
	case db.MatchService:
		names := make([]string, 0, len(match.ServiceNames))
		for _, name := range match.ServiceNames {
			names = append(names, string(name))
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("service match requires service names")
		}
		predicate = f.oneOf(root, "subscrCond.serviceName", names)
	case db.MatchAmf:
		predicate = and(f.equal(root, "subscrCond.amfSetId", match.AmfSetID),
			f.equal(root, "subscrCond.amfRegionId", match.AmfRegionID))
	case db.MatchGuami:
		var guamis []map[string]interface{}
		for _, g := range match.GuamiList {
			if g.PlmnId != nil && g.AmfId != "" {
				guamis = append(guamis, modelFields(g))
			}
		}
		// Exact JSONB identity includes absence of plmnId.nid and ignores key order.
		list := jsonList(f, guamis)
		predicate = f.elem(root, "subscrCond.guamiList", func(e string) string { return e + " = ANY(" + list + ")" })
	case db.MatchNetworkSlice:
		if len(match.Snssais) == 0 {
			return nil, fmt.Errorf("network slice match requires slices")
		}
		var slices []map[string]interface{}
		for _, slice := range match.Snssais {
			slices = append(slices, modelFields(slice))
		}
		predicate = f.anyObject(root, "subscrCond.snssaiList", slices)
		if len(match.NsiList) > 0 {
			predicate = and(predicate, f.oneOf(root, "subscrCond.nsiList", match.NsiList))
		}
	case db.MatchNfGroup:
		predicate = and(f.equal(root, "subscrCond.nfType", match.NfType),
			f.equal(root, "subscrCond.nfGroupId", match.NfGroupID))
	default:
		return nil, fmt.Errorf("unsupported subscription match %q", match.Kind)
	}
	if f.err != nil {
		return nil, f.err
	}
	return n.documents(ctx, "SELECT document FROM nrf_subscriptions WHERE "+predicate, f.args...)
}
