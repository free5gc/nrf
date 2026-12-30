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
		if match.GuamiList == nil {
			predicate = "TRUE"
			break
		}
		if len(match.GuamiList) == 0 {
			return nil, fmt.Errorf("guami match requires nonempty guami list")
		}
		var parts []string
		for _, guami := range match.GuamiList {
			fields := modelFields(guami)
			parts = append(parts, f.elem(root, "subscrCond.guamiList", func(e string) string { return f.fields(e, fields) }))
		}
		predicate = or(parts...)
	case db.MatchNetworkSlice:
		if len(match.Snssais) == 0 {
			return nil, fmt.Errorf("network slice match requires slices")
		}
		var slices []string
		for _, slice := range match.Snssais {
			fields := modelFields(slice)
			slices = append(slices, f.elem(root, "subscrCond.snssaiList", func(e string) string { return f.fields(e, fields) }))
		}
		predicate = or(slices...)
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
