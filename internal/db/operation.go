package db

import (
	"context"
	"encoding/json"
	"time"

	"github.com/free5gc/openapi/models"
)

//go:generate go run go.uber.org/mock/mockgen@v0.6.0 -source=operation.go -destination=mocks/mock_db.go -package=mocks

type NrfDbOperation interface {
	PutNfProfile(ctx context.Context, nfInstanceID string, profile Document) (existed bool, err error)
	GetNfProfile(ctx context.Context, nfInstanceID string) (Document, error)
	GetNfProfileByType(ctx context.Context, nfType string) (Document, error)
	PatchNfProfile(ctx context.Context, nfInstanceID string, patch json.RawMessage) (Document, error)
	DeleteNfProfile(ctx context.Context, nfInstanceID string) ([]Document, error)
	DiscoverNfProfiles(ctx context.Context, q NfDiscoveryQuery) ([]Document, error)
	DeleteAllNfProfiles(ctx context.Context) error
	BackfillNfHeartbeats(ctx context.Context, at time.Time) error
	ListNfHeartbeatTimers(ctx context.Context) ([]interface{}, error)
	ClaimStaleNfProfile(ctx context.Context, q NfSuspensionQuery) (Document, error)
	IsNfProfileSuspended(ctx context.Context, nfInstanceID string) (bool, error)
	BackfillNfSuspensions(ctx context.Context, at time.Time) error
	ClaimStaleSuspendedNfProfile(ctx context.Context, before time.Time) (Document, error)
	NfProfileExists(ctx context.Context, nfInstanceID string) (bool, error)
	RecordNfHeartbeat(ctx context.Context, nfInstanceID string, timer int, at time.Time) error
	ClearNfSuspension(ctx context.Context, nfInstanceID string) (bool, error)
	AdoptNfSuspension(ctx context.Context, nfInstanceID string) error
	LiftNfSuspension(ctx context.Context, nfInstanceID, from string) (bool, error)

	CreateSubscription(ctx context.Context, sub Document) error
	PatchSubscription(ctx context.Context, subscriptionID string, patch json.RawMessage) (Document, error)
	DeleteSubscription(ctx context.Context, subscriptionID string) error
	ListSubscriptionsByFilter(ctx context.Context, f SubscriptionMatch) ([]Document, error)

	GetUriList(ctx context.Context, nfType string) (Document, error)
	ListUriLists(ctx context.Context, nfType string) ([]Document, error)
	AddUriToList(ctx context.Context, nfType, uri string) error
	RemoveUriFromList(ctx context.Context, nfType, uri string) error

	Close(ctx context.Context) error
}

// NfSuspensionQuery preserves the baseline's per-timer atomic suspension claim.
type NfSuspensionQuery struct {
	From                 string
	Timer                float64
	IncludeUnusableTimer bool
	Before               time.Time
	At                   time.Time
}

type NfDiscoveryQuery struct {
	TargetNfType            []string
	RequesterNfType         []string
	ServiceNames            []string
	RequesterNfInstanceFqdn []string
	TargetPlmnList          []string
	TargetNfInstanceID      []string
	TargetNfFqdn            []string
	Snssais                 []string
	NsiList                 []string
	Dnn                     []string
	SmfServingArea          []string
	Tai                     []string
	AmfRegionID             []string
	AmfSetID                []string
	Guami                   []string
	Supi                    []string
	UeIpv4Address           []string
	IpDomain                []string
	UeIpv6Prefix            []string
	PgwInd                  []string
	Pgw                     []string
	Gpsi                    []string
	ExternalGroupIdentity   []string
	DataSet                 []string
	RoutingIndicator        []string
	GroupIDList             []string
	DnaiList                []string
	UpfIwkEpsInd            []string
	ChfSupportedPlmn        []string
	PreferredLocality       []string
	AccessType              []string
	SupportedFeatures       []string
	ComplexQuery            []string
}

type SubscriptionMatchKind string

type SubscriptionMatch struct {
	Kind         SubscriptionMatchKind
	NfType       models.Nrf_NFMgmt_NFType
	NfInstanceID string
	ServiceNames []models.Nrf_NFMgmt_ServiceName
	AmfSetID     string
	AmfRegionID  string
	GuamiList    []models.Guami
	Snssais      []models.ExtSnssai
	NsiList      []string
	NfGroupID    string
}

const (
	MatchNfType       SubscriptionMatchKind = "nf-type"
	MatchNfInstanceID SubscriptionMatchKind = "nf-instance-id"
	MatchService      SubscriptionMatchKind = "service"
	MatchAmf          SubscriptionMatchKind = "amf"
	MatchGuami        SubscriptionMatchKind = "guami"
	MatchNetworkSlice SubscriptionMatchKind = "network-slice"
	MatchNfGroup      SubscriptionMatchKind = "nf-group"
)

// InvalidQueryError preserves a legacy discovery filter error and its text.
type InvalidQueryError struct{ Err error }

func (e *InvalidQueryError) Error() string { return e.Err.Error() }
func (e *InvalidQueryError) Unwrap() error { return e.Err }

// PatchError distinguishes the legacy patch step from the subsequent readback.
type PatchError struct{ Err error }

func (e *PatchError) Error() string { return e.Err.Error() }
func (e *PatchError) Unwrap() error { return e.Err }
