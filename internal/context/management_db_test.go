package context

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/db/mocks"
	"github.com/free5gc/openapi/models"
)

func TestNotificationMatchesPreserveOrderDuplicatesAndContinueAfterError(t *testing.T) {
	store := mocks.NewMockNrfDbOperation(gomock.NewController(t))
	ctx := context.Background()
	profile := &models.Nrf_NFMgmt_NFProfile{
		NfInstanceId: "id", NfType: models.Nrf_NFMgmt_NFType_AMF,
		NfServices: []models.Nrf_NFMgmt_NFService{}, AmfInfo: &models.Nrf_NFMgmt_AmfInfo{},
		SNssais: []models.ExtSnssai{},
	}
	sub := db.Document{"nfStatusNotificationUri": "http://same/notify", "reqNfType": "AMF"}
	gomock.InOrder(
		store.EXPECT().ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{Kind: db.MatchNfType, NfType: profile.NfType}).
			Return([]db.Document{sub}, nil),
		store.EXPECT().ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{Kind: db.MatchNfInstanceID, NfInstanceID: "id"}).
			Return(nil, errors.New("legacy query failure")),
		store.EXPECT().ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{Kind: db.MatchService}).
			Return([]db.Document{sub}, nil),
		store.EXPECT().ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{Kind: db.MatchAmf}).Return(nil, nil),
		// A nil GUAMI list must not silently remove this query.
		store.EXPECT().ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{Kind: db.MatchGuami}).Return(nil, nil),
		store.EXPECT().ListSubscriptionsByFilter(ctx, db.SubscriptionMatch{
			Kind: db.MatchNetworkSlice, Snssais: []models.ExtSnssai{},
		}).Return(nil, nil),
	)
	targets := GetNotificationUri(ctx, store, profile)
	require.Len(t, targets, 2)
	require.Equal(t, targets[0], targets[1])
}
