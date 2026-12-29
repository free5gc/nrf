package context

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"go.mongodb.org/mongo-driver/bson"

	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/mongoapi"
)

const (
	nfInstanceListPath        = factory.NrfNfmResUriPrefix + "/nf-instances"
	NRF_NFINST_RES_URI_PREFIX = nfInstanceListPath + "/"
)

func NnrfNFManagementDataModel(nf *models.Nrf_NFMgmt_NFProfile, nfprofile *models.Nrf_NFMgmt_NFProfile) error {
	if nfprofile.NfInstanceId != "" {
		nf.NfInstanceId = nfprofile.NfInstanceId
	} else {
		return fmt.Errorf("NfInstanceId field is required")
	}

	if nfprofile.NfType != "" {
		nf.NfType = nfprofile.NfType
	} else {
		return fmt.Errorf("NfType field is required")
	}

	if nfprofile.NfStatus != "" {
		nf.NfStatus = nfprofile.NfStatus
	} else {
		return fmt.Errorf("NfStatus field is required")
	}

	nnrfNFManagementCondition(nf, nfprofile)
	if err := nnrfNFManagementOption(nf, nfprofile); err != nil {
		return err
	}

	return nil
}

func SetsubscriptionId() (string, error) {
	subscriptionIdSize := 16

	buffer := make([]byte, subscriptionIdSize)
	_, err := rand.Read(buffer)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}

func nnrfNFManagementCondition(nf *models.Nrf_NFMgmt_NFProfile, nfprofile *models.Nrf_NFMgmt_NFProfile) {
	// The NRF assigns heartBeatTimer (TS 29.510 clauses 5.2.2.2.2 and 5.2.2.3.2) and ignores the proposal.
	nf.HeartBeatTimer = int32(factory.NrfConfig.GetHeartbeatTimer())
	// PlmnList
	if nfprofile.PlmnList != nil {
		plmnList := make([]models.PlmnId, len(nfprofile.PlmnList))
		copy(plmnList, nfprofile.PlmnList)
		nf.PlmnList = plmnList
	} else {
		nf.PlmnList = []models.PlmnId{
			factory.NrfConfig.Configuration.DefaultPlmnId,
		}
	}
	// fqdn
	if nfprofile.Fqdn != "" {
		nf.Fqdn = nfprofile.Fqdn
	}
	// interPlmnFqdn
	if nfprofile.InterPlmnFqdn != "" {
		nf.InterPlmnFqdn = nfprofile.InterPlmnFqdn
	}
	// ipv4Addresses
	if nfprofile.Ipv4Addresses != nil {
		// fmt.Println("NsiList")
		ipv4 := make([]string, len(nfprofile.Ipv4Addresses))
		copy(ipv4, nfprofile.Ipv4Addresses)
		nf.Ipv4Addresses = ipv4
	}
	// ipv6Addresses
	if nfprofile.Ipv6Addresses != nil {
		// fmt.Println("NsiList")
		ipv6 := make([]string, len(nfprofile.Ipv6Addresses))
		copy(ipv6, nfprofile.Ipv6Addresses)
		nf.Ipv6Addresses = ipv6
	}
	// DefaultNotificationSubscription
	if nfprofile.DefaultNotificationSubscriptions != nil {
		nf.DefaultNotificationSubscriptions = append(nf.DefaultNotificationSubscriptions,
			nfprofile.DefaultNotificationSubscriptions...)
	}
}

func nnrfNFManagementOption(nf *models.Nrf_NFMgmt_NFProfile, nfprofile *models.Nrf_NFMgmt_NFProfile) error {
	// sNssais
	if nfprofile.SNssais != nil {
		// fmt.Println("SNssais")
		snssais := make([]models.ExtSnssai, len(nfprofile.SNssais))
		copy(snssais, nfprofile.SNssais)
		nf.SNssais = snssais
	}

	// nsiList
	if nfprofile.NsiList != nil {
		// fmt.Println("NsiList")
		nsiList := make([]string, len(nfprofile.NsiList))
		copy(nsiList, nfprofile.NsiList)
		nf.NsiList = nsiList
	}
	// allowedPlmns
	if nfprofile.AllowedPlmns != nil {
		allowedPlmns := make([]models.PlmnId, len(nfprofile.AllowedPlmns))
		copy(allowedPlmns, nfprofile.AllowedPlmns)
		nf.AllowedPlmns = allowedPlmns
	}
	// allowedNfTypes
	if nfprofile.AllowedNfTypes != nil {
		allowedNfType := make([]models.Nrf_NFMgmt_NFType, len(nfprofile.AllowedNfTypes))
		copy(allowedNfType, nfprofile.AllowedNfTypes)
		nf.AllowedNfTypes = allowedNfType
	}
	// allowedNfDomains
	if nfprofile.AllowedNfDomains != nil {
		allowedNfDomains := make([]string, len(nfprofile.AllowedNfDomains))
		copy(allowedNfDomains, nfprofile.AllowedNfDomains)
		nf.AllowedNfDomains = allowedNfDomains
	}

	// allowedNssais
	if nfprofile.AllowedNssais != nil {
		// fmt.Println("SNssais")
		allowedNssais := make([]models.ExtSnssai, len(nfprofile.AllowedNssais))
		copy(allowedNssais, nfprofile.AllowedNssais)
		nf.AllowedNssais = allowedNssais
	}
	// Priority
	if nfprofile.Priority > 0 && nfprofile.Priority <= 65535 {
		nf.Priority = nfprofile.Priority
	}
	// Capacity
	if nfprofile.Capacity > 0 && nfprofile.Capacity <= 65535 {
		nf.Capacity = nfprofile.Capacity
	}
	// Load
	if nfprofile.Load > 0 && nfprofile.Load <= 100 {
		nf.Load = nfprofile.Load
	}
	// Locality
	if nfprofile.Locality != "" {
		nf.Locality = nfprofile.Locality
	}
	// udrInfo
	if nfprofile.UdrInfo != nil {
		var udrInfo models.Nrf_NFMgmt_UdrInfo

		if nfprofile.UdrInfo.GroupId != "" {
			udrInfo.GroupId = nfprofile.UdrInfo.GroupId
		}

		if nfprofile.UdrInfo.SupiRanges != nil {
			udrInfo.SupiRanges = nfprofile.UdrInfo.SupiRanges
		}

		if nfprofile.UdrInfo.GpsiRanges != nil {
			udrInfo.GpsiRanges = nfprofile.UdrInfo.GpsiRanges
		}

		if nfprofile.UdrInfo.ExternalGroupIdentifiersRanges != nil {
			udrInfo.ExternalGroupIdentifiersRanges = nfprofile.UdrInfo.ExternalGroupIdentifiersRanges
		}

		if nfprofile.UdrInfo.SupportedDataSets != nil {
			udrInfo.SupportedDataSets = nfprofile.UdrInfo.SupportedDataSets
		}

		nf.UdrInfo = &udrInfo
	}
	// udmInfo
	if nfprofile.UdmInfo != nil {
		var udmInfo models.Nrf_NFMgmt_UdmInfo

		if nfprofile.UdmInfo.GroupId != "" {
			udmInfo.GroupId = nfprofile.UdmInfo.GroupId
		}

		if nfprofile.UdmInfo.SupiRanges != nil {
			udmInfo.SupiRanges = nfprofile.UdmInfo.SupiRanges
		}

		if nfprofile.UdmInfo.GpsiRanges != nil {
			udmInfo.GpsiRanges = nfprofile.UdmInfo.GpsiRanges
		}

		if nfprofile.UdmInfo.ExternalGroupIdentifiersRanges != nil {
			udmInfo.ExternalGroupIdentifiersRanges = nfprofile.UdmInfo.ExternalGroupIdentifiersRanges
		}

		if nfprofile.UdmInfo.RoutingIndicators != nil {
			udmInfo.RoutingIndicators = nfprofile.UdmInfo.RoutingIndicators
		}

		nf.UdmInfo = &udmInfo
	}
	// ausfInfo
	if nfprofile.AusfInfo != nil {
		var ausfInfo models.Nrf_NFMgmt_AusfInfo

		if nfprofile.AusfInfo.GroupId != "" {
			ausfInfo.GroupId = nfprofile.AusfInfo.GroupId
		}

		if nfprofile.AusfInfo.SupiRanges != nil {
			ausfInfo.SupiRanges = nfprofile.AusfInfo.SupiRanges
		}

		if nfprofile.AusfInfo.RoutingIndicators != nil {
			ausfInfo.RoutingIndicators = nfprofile.AusfInfo.RoutingIndicators
		}

		nf.AusfInfo = &ausfInfo
	}
	// amfInfo
	if nfprofile.AmfInfo != nil {
		var amfInfo models.Nrf_NFMgmt_AmfInfo

		if nfprofile.AmfInfo.AmfSetId != "" {
			amfInfo.AmfSetId = nfprofile.AmfInfo.AmfSetId
		}

		if nfprofile.AmfInfo.AmfRegionId != "" {
			amfInfo.AmfRegionId = nfprofile.AmfInfo.AmfRegionId
		}

		if nfprofile.AmfInfo.GuamiList != nil {
			amfInfo.GuamiList = nfprofile.AmfInfo.GuamiList
		}

		if nfprofile.AmfInfo.TaiList != nil {
			amfInfo.TaiList = nfprofile.AmfInfo.TaiList
		}

		if nfprofile.AmfInfo.TaiRangeList != nil {
			amfInfo.TaiRangeList = nfprofile.AmfInfo.TaiRangeList
		}

		if nfprofile.AmfInfo.BackupInfoAmfFailure != nil {
			amfInfo.BackupInfoAmfFailure = nfprofile.AmfInfo.BackupInfoAmfFailure
		}

		if nfprofile.AmfInfo.BackupInfoAmfRemoval != nil {
			amfInfo.BackupInfoAmfRemoval = nfprofile.AmfInfo.BackupInfoAmfRemoval
		}

		if nfprofile.AmfInfo.N2InterfaceAmfInfo != nil {
			amfInfo.N2InterfaceAmfInfo = nfprofile.AmfInfo.N2InterfaceAmfInfo
		}
		nf.AmfInfo = &amfInfo
	}
	// smfInfo
	if nfprofile.SmfInfo != nil {
		var smfInfo models.Nrf_NFMgmt_SmfInfo

		if nfprofile.SmfInfo.SNssaiSmfInfoList != nil {
			smfInfo.SNssaiSmfInfoList = nfprofile.SmfInfo.SNssaiSmfInfoList
		}
		if nfprofile.SmfInfo.TaiList != nil {
			smfInfo.TaiList = nfprofile.SmfInfo.TaiList
		}
		if nfprofile.SmfInfo.TaiRangeList != nil {
			smfInfo.TaiRangeList = nfprofile.SmfInfo.TaiRangeList
		}
		if nfprofile.SmfInfo.PgwFqdn != "" {
			smfInfo.PgwFqdn = nfprofile.SmfInfo.PgwFqdn
		}
		if nfprofile.SmfInfo.AccessType != nil {
			smfInfo.AccessType = nfprofile.SmfInfo.AccessType
		}
		nf.SmfInfo = &smfInfo
	}
	// upfInfo
	if nfprofile.UpfInfo != nil {
		var upfInfo models.Nrf_NFMgmt_UpfInfo

		if nfprofile.UpfInfo.SNssaiUpfInfoList != nil {
			upfInfo.SNssaiUpfInfoList = nfprofile.UpfInfo.SNssaiUpfInfoList
		}
		if nfprofile.UpfInfo.SmfServingArea != nil {
			upfInfo.SmfServingArea = nfprofile.UpfInfo.SmfServingArea
		}
		if nfprofile.UpfInfo.InterfaceUpfInfoList != nil {
			upfInfo.InterfaceUpfInfoList = nfprofile.UpfInfo.InterfaceUpfInfoList
		}

		upfInfo.IwkEpsInd = nfprofile.UpfInfo.IwkEpsInd

		nf.UpfInfo = &upfInfo
	}
	// pcfInfo
	if nfprofile.PcfInfo != nil {
		var pcfInfo models.Nrf_NFMgmt_PcfInfo

		if nfprofile.PcfInfo.DnnList != nil {
			pcfInfo.DnnList = nfprofile.PcfInfo.DnnList
		}
		if nfprofile.PcfInfo.SupiRanges != nil {
			pcfInfo.SupiRanges = nfprofile.PcfInfo.SupiRanges
		}
		if nfprofile.PcfInfo.RxDiamHost != "" {
			pcfInfo.RxDiamHost = nfprofile.PcfInfo.RxDiamHost
		}
		if nfprofile.PcfInfo.RxDiamRealm != "" {
			pcfInfo.RxDiamRealm = nfprofile.PcfInfo.RxDiamRealm
		}
		nf.PcfInfo = &pcfInfo
	}
	// bsfInfo
	if nfprofile.BsfInfo != nil {
		var bsfInfo models.Nrf_NFMgmt_BsfInfo

		if nfprofile.BsfInfo.DnnList != nil {
			bsfInfo.DnnList = nfprofile.BsfInfo.DnnList
		}
		if nfprofile.BsfInfo.IpDomainList != nil {
			bsfInfo.IpDomainList = nfprofile.BsfInfo.IpDomainList
		}
		if nfprofile.BsfInfo.Ipv4AddressRanges != nil {
			Ipv4Range := make([]models.Nrf_NFMgmt_Ipv4AddressRange, len(nfprofile.BsfInfo.Ipv4AddressRanges))
			for i := 0; i < len(nfprofile.BsfInfo.Ipv4AddressRanges); i++ {
				Ipv4Range[i].Start = strconv.Itoa(int(Ipv4ToInt((nfprofile.BsfInfo.Ipv4AddressRanges)[i].Start)))
				Ipv4Range[i].End = strconv.Itoa(int(Ipv4ToInt((nfprofile.BsfInfo.Ipv4AddressRanges)[i].End)))
			}
			bsfInfo.Ipv4AddressRanges = Ipv4Range
		}
		if nfprofile.BsfInfo.Ipv6PrefixRanges != nil {
			Ipv6Range := make([]models.Nrf_NFMgmt_Ipv6PrefixRange, len(nfprofile.BsfInfo.Ipv6PrefixRanges))
			for i := 0; i < len(nfprofile.BsfInfo.Ipv6PrefixRanges); i++ {
				startIP := net.ParseIP(nfprofile.BsfInfo.Ipv6PrefixRanges[i].Start)
				if startIP == nil {
					return fmt.Errorf("invalid IPv6 prefix range start: %q",
						nfprofile.BsfInfo.Ipv6PrefixRanges[i].Start)
				}
				endIP := net.ParseIP(nfprofile.BsfInfo.Ipv6PrefixRanges[i].End)
				if endIP == nil {
					return fmt.Errorf("invalid IPv6 prefix range end: %q",
						nfprofile.BsfInfo.Ipv6PrefixRanges[i].End)
				}
				Ipv6Range[i].Start = Ipv6ToInt(nfprofile.BsfInfo.Ipv6PrefixRanges[i].Start).String()
				Ipv6Range[i].End = Ipv6ToInt(nfprofile.BsfInfo.Ipv6PrefixRanges[i].End).String()
			}
			bsfInfo.Ipv6PrefixRanges = Ipv6Range
		}
		nf.BsfInfo = &bsfInfo
	}
	// chfInfo
	if nfprofile.ChfInfo != nil {
		var chfInfo models.Nrf_NFMgmt_ChfInfo

		if nfprofile.ChfInfo.SupiRangeList != nil {
			chfInfo.SupiRangeList = nfprofile.ChfInfo.SupiRangeList
		}
		if nfprofile.ChfInfo.GpsiRangeList != nil {
			chfInfo.GpsiRangeList = nfprofile.ChfInfo.GpsiRangeList
		}
		if nfprofile.ChfInfo.PlmnRangeList != nil {
			chfInfo.PlmnRangeList = nfprofile.ChfInfo.PlmnRangeList
		}
		nf.ChfInfo = &chfInfo
	}
	// nrfInfo
	if nfprofile.NrfInfo != nil {
		nf.NrfInfo = nfprofile.NrfInfo
	}
	// recoveryTime
	if nfprofile.RecoveryTime != nil {
		// Update when restart (Setting by NF itself)
		nf.RecoveryTime = nfprofile.RecoveryTime
	}

	// nfServicePersistence
	if nfprofile.NfServicePersistence {
		nf.NfServicePersistence = true
	} else {
		nf.NfServicePersistence = false
	}

	// nfServices
	if nfprofile.NfServices != nil {
		nfServices := make([]models.Nrf_NFMgmt_NFService, len(nfprofile.NfServices))
		copy(nfServices, nfprofile.NfServices)
		nf.NfServices = nfServices
	}
	// CustomerInfo
	// CustomInfo is now typed as `any`; keep the map shape this code relies on.
	customInfo, ok := nfprofile.CustomInfo.(map[string]interface{})
	if !ok || customInfo == nil {
		customInfo = make(map[string]interface{})
	}
	customInfo["oauth2"] = factory.NrfConfig.GetOAuth()
	nf.CustomInfo = customInfo
	return nil
}

// GetNfInstanceListURI identifies the returned list representation, including its query parameters.
func GetNfInstanceListURI(nfType string, limit int) string {
	uri := factory.NrfConfig.GetSbiUri() + nfInstanceListPath
	query := url.Values{}
	if nfType != "" {
		query.Set("nf-type", nfType)
	}
	if limit > 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	if encoded := query.Encode(); encoded != "" {
		uri += "?" + encoded
	}
	return uri
}

func GetNfInstanceURI(nfInstID string) string {
	return factory.NrfConfig.GetSbiUri() + NRF_NFINST_RES_URI_PREFIX + nfInstID
}

type NotificationTarget struct {
	Uri                string
	TargetNf           models.Nrf_NFMgmt_NFType
	TargetNfInstanceID string
	ReqNotifEvents     []models.Nrf_NFMgmt_NotificationEventType
}

func setUriListByFilter(filter bson.M, uriList *[]NotificationTarget) {
	filterNfTypeResultsRaw, err := mongoapi.RestfulAPIGetMany("Subscriptions", filter)
	if err != nil {
		logger.NfmLog.Errorf("setUriListByFilter err: %+v", err)
	}

	var filterNfTypeResults []models.Nrf_NFMgmt_SubscriptionData
	if err = openapi.Convert(filterNfTypeResultsRaw, &filterNfTypeResults); err != nil {
		logger.NfmLog.Errorf("setUriListByFilter err: %+v", err)
	}

	for _, subscr := range filterNfTypeResults {
		*uriList = append(*uriList, NotificationTarget{
			Uri:                subscr.NfStatusNotificationUri,
			TargetNf:           subscr.ReqNfType,
			TargetNfInstanceID: subscr.ReqNfInstanceId,
			ReqNotifEvents:     subscr.ReqNotifEvents,
		})
	}
}

func getNotificationFilters(nfProfile *models.Nrf_NFMgmt_NFProfile) []bson.M {
	// TS 29.510 Table 6.1.6.2.16-1: omitting subscrCond selects all NFs.
	// MongoDB equality to null matches both missing and null fields.
	filters := []bson.M{{"subscrCond": nil}}

	// nfTypeCond
	nfTypeCond := bson.M{
		"subscrCond.nfType": nfProfile.NfType,
	}
	filters = append(filters, nfTypeCond)

	// NfInstanceIdCond
	nfInstanceIDCond := bson.M{
		"subscrCond.nfInstanceId": nfProfile.NfInstanceId,
	}
	filters = append(filters, nfInstanceIDCond)

	// ServiceNameCond
	if nfProfile.NfServices != nil {
		var ServiceNameCond bson.M
		var serviceNames bson.A
		for _, nfService := range nfProfile.NfServices {
			serviceNames = append(serviceNames, string(nfService.ServiceName))
		}
		ServiceNameCond = bson.M{
			"subscrCond.serviceName": bson.M{
				"$in": serviceNames,
			},
		}
		filters = append(filters, ServiceNameCond)
	}

	// AmfCond
	if nfProfile.AmfInfo != nil {
		amfCond := bson.M{
			"subscrCond.amfSetId":    nfProfile.AmfInfo.AmfSetId,
			"subscrCond.amfRegionId": nfProfile.AmfInfo.AmfRegionId,
		}
		filters = append(filters, amfCond)
	}

	// GuamiListCond
	if nfProfile.AmfInfo != nil {
		var guamiListFilter bson.M
		if nfProfile.AmfInfo.GuamiList != nil {
			var guamiListBsonArray bson.A
			for _, guami := range nfProfile.AmfInfo.GuamiList {
				tmp, err := json.Marshal(guami)
				if err != nil {
					logger.NfmLog.Error(err)
				}
				guamiMarshal := bson.M{}
				err = json.Unmarshal(tmp, &guamiMarshal)
				if err != nil {
					logger.NfmLog.Error(err)
				}

				guamiListBsonArray = append(guamiListBsonArray,
					bson.M{"subscrCond.guamiList": bson.M{"$elemMatch": guamiMarshal}})
			}
			guamiListFilter = bson.M{
				"$or": guamiListBsonArray,
			}
		}
		filters = append(filters, guamiListFilter)
	}

	// NetworkSliceCond
	if nfProfile.SNssais != nil {
		var networkSliceFilter bson.M
		var snssaisBsonArray bson.A
		for _, snssai := range nfProfile.SNssais {
			tmp, err := json.Marshal(snssai)
			if err != nil {
				logger.NfmLog.Error(err)
			}
			snssaiMarshal := bson.M{}
			err = json.Unmarshal(tmp, &snssaiMarshal)
			if err != nil {
				logger.NfmLog.Error(err)
			}

			snssaisBsonArray = append(snssaisBsonArray,
				bson.M{"subscrCond.snssaiList": bson.M{"$elemMatch": snssaiMarshal}})
		}

		var nsiListBsonArray bson.A
		if nfProfile.NsiList != nil {
			for _, nsi := range nfProfile.NsiList {
				nsiListBsonArray = append(nsiListBsonArray, nsi)
			}
		}

		if nsiListBsonArray != nil {
			networkSliceFilter = bson.M{
				"$and": bson.A{
					bson.M{
						"subscrCond.nsiList": bson.M{
							"$in": nsiListBsonArray,
						},
					},
					bson.M{
						"$or": snssaisBsonArray,
					},
				},
			}
		} else {
			networkSliceFilter = bson.M{
				"$and": bson.A{
					bson.M{
						"$or": snssaisBsonArray,
					},
				},
			}
		}
		filters = append(filters, networkSliceFilter)
	}

	// NfGroupCond
	if nfProfile.UdrInfo != nil {
		nfGroupCond := bson.M{
			"subscrCond.nfType":    nfProfile.NfType,
			"subscrCond.nfGroupId": nfProfile.UdrInfo.GroupId,
		}
		filters = append(filters, nfGroupCond)
	} else if nfProfile.UdmInfo != nil {
		nfGroupCond := bson.M{
			"subscrCond.nfType":    nfProfile.NfType,
			"subscrCond.nfGroupId": nfProfile.UdmInfo.GroupId,
		}
		filters = append(filters, nfGroupCond)
	} else if nfProfile.AusfInfo != nil {
		nfGroupCond := bson.M{
			"subscrCond.nfType":    nfProfile.NfType,
			"subscrCond.nfGroupId": nfProfile.AusfInfo.GroupId,
		}
		filters = append(filters, nfGroupCond)
	}

	return filters
}

func GetNotificationUri(nfProfile *models.Nrf_NFMgmt_NFProfile) []NotificationTarget {
	var uriList []NotificationTarget
	for _, filter := range getNotificationFilters(nfProfile) {
		setUriListByFilter(filter, &uriList)
	}
	return uriList
}
