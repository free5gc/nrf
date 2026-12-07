package processor

import (
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/internal/db"
	"github.com/free5gc/nrf/internal/logger"
	"github.com/free5gc/nrf/internal/util"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	timedecode "github.com/free5gc/util/mapstruct"
	"github.com/free5gc/util/validator"
)

func (p *Processor) HandleNFDiscoveryRequest(c *gin.Context, queryParameters url.Values) {
	// Get all query parameters
	logger.DiscLog.Infoln("Handle NFDiscoveryRequest")

	p.NFDiscoveryProcedure(c, queryParameters)
}

func validateQueryParameters(queryParameters url.Values) bool {
	// Validate discovery NF types using the same enum checks as NF registration.
	tgt := queryParameters.Get("target-nf-type")
	req := queryParameters.Get("requester-nf-type")

	if !validNfType(models.Nrf_NFMgmt_NFType(tgt)) ||
		!validNfType(models.Nrf_NFMgmt_NFType(req)) {
		return false
	}

	if queryParameters["supi"] != nil {
		if !strings.Contains(queryParameters["supi"][0], "imsi-") {
			return false
		}
	}

	if queryParameters["gpsi"] != nil {
		gpsi := queryParameters["gpsi"][0]
		if !validator.IsValidGpsi(gpsi) {
			return false
		}
	}

	if queryParameters["snssais"] != nil {
		snssais := queryParameters["snssais"][0]
		var snssaisList []models.Snssai
		if err := json.Unmarshal([]byte(snssais), &snssaisList); err != nil {
			return false
		}
	}

	return true
}

func (p *Processor) NFDiscoveryProcedure(c *gin.Context, queryParameters url.Values) {
	if !validateQueryParameters(queryParameters) {
		problemDetails := &models.ProblemDetails{
			Title:  "Invalid Parameter",
			Status: http.StatusBadRequest,
			Cause:  "Loss mandatory parameter",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}

	if queryParameters["complexQuery"] != nil {
		// IF SUPPORT COMPLEX QUERY
		// translate raw data to complexQuery structure
		complexQuery := queryParameters["complexQuery"][0]
		complexQueryStruct := &models.ComplexQuery{}
		err := json.Unmarshal([]byte(complexQuery), complexQueryStruct)
		if err != nil {
			logger.DiscLog.Warnln("UnMasrhal complexQuery Error: ", err)
		}
		// Check either CNF or DNF
		if complexQueryStruct.CnfUnits != nil && complexQueryStruct.DnfUnits != nil {
			problemDetails := &models.ProblemDetails{
				Title:  "Invalid Parameter",
				Status: http.StatusBadRequest,
				Cause:  "EITHER CNF OR DNF",
				InvalidParams: []models.InvalidParam{
					{Param: "complexQuery"},
				},
			}
			util.GinProblemJson(c, problemDetails)
			return
		}
	}

	nfProfilesRaw, err := p.Db().DiscoverNfProfiles(c.Request.Context(), db.NfDiscoveryQuery{
		TargetNfType:            queryParameters["target-nf-type"],
		RequesterNfType:         queryParameters["requester-nf-type"],
		ServiceNames:            queryParameters["service-names"],
		RequesterNfInstanceFqdn: queryParameters["requester-nf-instance-fqdn"],
		TargetPlmnList:          queryParameters["target-plmn-list"],
		TargetNfInstanceID:      queryParameters["target-nf-instance-id"],
		TargetNfFqdn:            queryParameters["target-nf-fqdn"],
		Snssais:                 queryParameters["snssais"],
		NsiList:                 queryParameters["nsi-list"],
		Dnn:                     queryParameters["dnn"],
		SmfServingArea:          queryParameters["smf-serving-area"],
		Tai:                     queryParameters["tai"],
		AmfRegionID:             queryParameters["amf-region-id"],
		AmfSetID:                queryParameters["amf-set-id"],
		Guami:                   queryParameters["guami"],
		Supi:                    queryParameters["supi"],
		UeIpv4Address:           queryParameters["ue-ipv4-address"],
		IpDomain:                queryParameters["ip-domain"],
		UeIpv6Prefix:            queryParameters["ue-ipv6-prefix"],
		PgwInd:                  queryParameters["pgw-ind"],
		Pgw:                     queryParameters["pgw"],
		Gpsi:                    queryParameters["gpsi"],
		ExternalGroupIdentity:   queryParameters["external-group-identity"],
		DataSet:                 queryParameters["data-set"],
		RoutingIndicator:        queryParameters["routing-indicator"],
		GroupIDList:             queryParameters["group-id-list"],
		DnaiList:                queryParameters["dnai-list"],
		UpfIwkEpsInd:            queryParameters["upf-iwk-eps-ind"],
		ChfSupportedPlmn:        queryParameters["chf-supported-plmn"],
		PreferredLocality:       queryParameters["preferred-locality"],
		AccessType:              queryParameters["access-type"],
		SupportedFeatures:       queryParameters["supported-features"],
		ComplexQuery:            queryParameters["complexQuery"],
	})
	var invalidQuery *db.InvalidQueryError
	if errors.As(err, &invalidQuery) {
		problemDetails := &models.ProblemDetails{
			Title: "Invalid Parameter", Status: http.StatusBadRequest,
			Cause: "INVALID_QUERY_PARAM", Detail: err.Error(),
		}
		util.GinProblemJson(c, problemDetails)
		return
	}
	if err != nil {
		logger.DiscLog.Errorf("NFDiscoveryProcedure err: %+v", err)
		problemDetails := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}

	// nfProfile data for response
	var nfProfilesStruct []models.Nrf_NFDisc_NFProfile
	if err = timedecode.Decode(nfProfilesRaw, &nfProfilesStruct); err != nil {
		logger.DiscLog.Errorf("NF Profile Raw decode error: %+v", err)
		problemDetails := &models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		util.GinProblemJson(c, problemDetails)
		return
	}

	// handle ipv4 & ipv6
	if queryParameters["target-nf-type"][0] == "BSF" {
		for i := range nfProfilesStruct {
			nfProfile := &nfProfilesStruct[i]
			if nfProfile.BsfInfo != nil && nfProfile.BsfInfo.Ipv4AddressRanges != nil {
				for addressRange := range nfProfile.BsfInfo.Ipv4AddressRanges {
					ipv4IntStart, errAtoi := strconv.Atoi(nfProfile.BsfInfo.Ipv4AddressRanges[addressRange].Start)
					if errAtoi != nil {
						logger.DiscLog.Warnln("ipv4IntStart Atoi Error: ", errAtoi)
					}
					(nfProfile.BsfInfo.Ipv4AddressRanges)[addressRange].Start = nrf_context.Ipv4IntToIpv4String(int64(ipv4IntStart))
					ipv4IntEnd, errAtoi := strconv.Atoi(nfProfile.BsfInfo.Ipv4AddressRanges[addressRange].End)
					if errAtoi != nil {
						logger.DiscLog.Warnln("ipv4IntEnd Atoi Error: ", errAtoi)
					}
					nfProfile.BsfInfo.Ipv4AddressRanges[addressRange].End = nrf_context.Ipv4IntToIpv4String(int64(ipv4IntEnd))
				}
			}

			if nfProfile.BsfInfo != nil && nfProfile.BsfInfo.Ipv6PrefixRanges != nil {
				for prefixRange := range nfProfile.BsfInfo.Ipv6PrefixRanges {
					ipv6IntStart := new(big.Int)
					ipv6IntStart.SetString(nfProfile.BsfInfo.Ipv6PrefixRanges[prefixRange].Start, 10)
					nfProfile.BsfInfo.Ipv6PrefixRanges[prefixRange].Start = nrf_context.Ipv6IntToIpv6String(ipv6IntStart)

					ipv6IntEnd := new(big.Int)
					ipv6IntEnd.SetString(nfProfile.BsfInfo.Ipv6PrefixRanges[prefixRange].End, 10)
					nfProfile.BsfInfo.Ipv6PrefixRanges[prefixRange].End = nrf_context.Ipv6IntToIpv6String(ipv6IntEnd)
				}
			}
		}
	}
	// Cache lifetime tracks the suspension deadline: a longer one would let consumers keep routing
	// to instances the NRF already suspended.
	validityPeriod := factory.NrfConfig.GetHeartbeatSuspendDeadline()
	// Build SearchResult model
	searchResult := &models.Nrf_NFDisc_SearchResult{
		ValidityPeriod: int32(validityPeriod),
		NfInstances:    nfProfilesStruct,
	}
	c.JSON(http.StatusOK, searchResult)
}
