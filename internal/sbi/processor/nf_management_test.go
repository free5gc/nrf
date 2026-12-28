package processor

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/event"
	"go.mongodb.org/mongo-driver/mongo/integration/mtest"
	"go.mongodb.org/mongo-driver/mongo/options"

	nrf_context "github.com/free5gc/nrf/internal/context"
	"github.com/free5gc/nrf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/oauth"
	"github.com/free5gc/util/mongoapi"
)

// TS 29.510 V17.13.0 clauses 5.2.2.2.2 and 5.2.2.3.1 require 500 with ProblemDetails on internal
// registration/replacement errors. Exercise real certificate signing, mocking only MongoDB.
func TestNFRegisterCertificate(t *testing.T) {
	mt := setupSingleSourceMock(t)
	savedContext := *nrf_context.GetSelf()
	t.Cleanup(func() { *nrf_context.GetSelf() = savedContext })
	factory.NrfConfig.Configuration.DefaultPlmnId = models.PlmnId{Mcc: "208", Mnc: "93"}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	root, err := oauth.GenerateRootCertificate("", key)
	require.NoError(t, err)
	root.IsCA, root.BasicConstraintsValid = true, true
	root.KeyUsage = x509.KeyUsageCertSign

	for _, tc := range []struct {
		name                                                                  string
		existed, certPresent, signFailure, readFailure, disabled, invalidCert bool
		wantStatus                                                            int
	}{
		{name: "create signing failure", signFailure: true, wantStatus: 500},
		{name: "update signing failure", existed: true, signFailure: true, wantStatus: 500},
		{name: "create success", wantStatus: 201},
		{name: "update restores missing certificate", existed: true, wantStatus: 200},
		{name: "update reuses certificate", existed: true, certPresent: true, signFailure: true, wantStatus: 200},
		{name: "create replaces leftover certificate", certPresent: true, wantStatus: 201},
		{name: "create without OAuth", disabled: true, signFailure: true, wantStatus: 201},
		{name: "update without OAuth", disabled: true, existed: true, signFailure: true, wantStatus: 200},
		{name: "profile lookup failure", readFailure: true, wantStatus: 500},
		{name: "invalid certificate file", existed: true, invalidCert: true, wantStatus: 500},
	} {
		mt.Run(tc.name, func(mt *mtest.T) {
			dir := mt.TempDir()
			profile := models.Nrf_NFMgmt_NFProfile{
				NfInstanceId: listTestID, NfType: models.Nrf_NFMgmt_NFType_AMF,
				NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED, Ipv4Addresses: []string{"127.0.0.18"},
			}
			certPath := oauth.GetNFCertPath(dir, string(profile.NfType), profile.NfInstanceId)
			_, err := oauth.GenerateCertificate("AMF", "", oauth.GetNFCertPath(dir, "AMF", ""),
				&key.PublicKey, root, key)
			require.NoError(mt, err)
			var previousCert []byte
			if tc.certPresent {
				_, err = oauth.GenerateCertificate("AMF", profile.NfInstanceId, certPath, &key.PublicKey, root, key)
				require.NoError(mt, err)
				previousCert, err = os.ReadFile(certPath)
				require.NoError(mt, err)
			}
			if tc.invalidCert {
				require.NoError(mt, os.Mkdir(certPath, 0o700))
			}
			var certAtFirstWrite []byte
			mt.ResetClient(options.Client().SetMonitor(&event.CommandMonitor{
				Started: func(_ context.Context, e *event.CommandStartedEvent) {
					if !tc.disabled && certAtFirstWrite == nil && (e.CommandName == "insert" || e.CommandName == "update") {
						certAtFirstWrite, err = os.ReadFile(certPath)
						assert.NoError(mt, err, "certificate must exist before any registration write")
					}
				},
			}))
			mongoapi.Client = mt.Client
			factory.NrfConfig.Configuration.Sbi.OAuth = !tc.disabled
			factory.NrfConfig.Configuration.Sbi.NfCertBasePath = dir
			*nrf_context.GetSelf() = nrf_context.NRFContext{RootCert: root, RootPrivKey: key}
			if tc.signFailure {
				nrf_context.GetSelf().RootPrivKey = wrongKey
			}

			findProfile := profileBatch()
			if tc.existed {
				findProfile = profileBatch(testProfile(listTestID, "AMF", "SUSPENDED"))
			}
			success := mtest.CreateSuccessResponse(bson.E{Key: "n", Value: 1}, bson.E{Key: "nModified", Value: 1})
			if !tc.disabled {
				if tc.readFailure {
					mt.AddMockResponses(mtest.CreateCommandErrorResponse(mtest.CommandError{Code: 123, Message: "read failed"}))
				} else {
					mt.AddMockResponses(findProfile)
				}
			}
			mt.AddMockResponses(findProfile, success)
			if tc.existed {
				mt.AddMockResponses(success) // Clear suspension bookkeeping after the profile write.
			}
			mt.AddMockResponses(noSubscriberBatch(), noSubscriberBatch())

			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodPut,
				"/nnrf-nfm/v1/nf-instances/"+profile.NfInstanceId, nil)
			(&Processor{}).HandleNFRegisterRequest(c, &profile)
			require.Equal(mt, tc.wantStatus, recorder.Code, recorder.Body.String())
			if tc.wantStatus == http.StatusInternalServerError {
				var problem models.ProblemDetails
				require.NoError(mt, json.Unmarshal(recorder.Body.Bytes(), &problem))
				assert.EqualValues(mt, http.StatusInternalServerError, problem.Status)
				assert.Equal(mt, "SYSTEM_FAILURE", problem.Cause)
				assert.Contains(mt, problem.Detail, "OAuth certificate")
				assert.NotContains(mt, problem.Detail, dir)
				assert.Equal(mt, "application/problem+json", recorder.Header().Get("Content-Type"))
				assert.Empty(mt, recorder.Header().Get("Location"))
				// No profile writes or subscriber lookups on failure.
				assertCollections(mt, "find:NfProfile")
				if tc.invalidCert {
					require.DirExists(mt, certPath)
				} else {
					require.NoFileExists(mt, certPath)
				}
				return
			}

			if !tc.existed {
				assert.Equal(mt, listTestURI+"/"+listTestID, recorder.Header().Get("Location"))
			}

			var response models.Nrf_NFMgmt_NFProfile
			require.NoError(mt, json.Unmarshal(recorder.Body.Bytes(), &response))
			assert.Equal(mt, profile.NfInstanceId, response.NfInstanceId)
			assert.Equal(mt, profile.NfStatus, response.NfStatus)
			assert.Positive(mt, response.HeartBeatTimer)
			assert.NotContains(mt, recorder.Body.String(), nrf_context.LastHeartBeatField)
			assert.Empty(mt, mt.GetAllFailedEvents())
			if tc.disabled {
				_, err = os.Stat(certPath)
				assert.ErrorIs(mt, err, os.ErrNotExist)
				return
			}
			cert, err := oauth.ParseCertFromPEM(certPath)
			require.NoError(mt, err)
			require.NoError(mt, cert.CheckSignatureFrom(root))
			require.Len(mt, cert.URIs, 1)
			assert.Equal(mt, "urn:uuid:"+profile.NfInstanceId, cert.URIs[0].String())
			certAfter, err := os.ReadFile(certPath)
			require.NoError(mt, err)
			require.NotEmpty(mt, certAtFirstWrite)
			assert.Equal(mt, certAfter, certAtFirstWrite)
			if tc.certPresent {
				if tc.existed {
					assert.Equal(mt, previousCert, certAfter)
				} else {
					assert.NotEqual(mt, previousCert, certAfter)
				}
			}
		})
	}
}

func TestValidateNfProfilePatch(t *testing.T) {
	tests := []struct {
		name    string
		patch   string
		wantErr string
	}{
		{
			name:  "ordinary heart-beat",
			patch: `[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`,
		},
		{
			name:  "load update",
			patch: `[{"op":"replace","path":"/load","value":42}]`,
		},
		{
			name:    "nfInstanceId is the resource identity",
			patch:   `[{"op":"replace","path":"/nfInstanceId","value":"other"}]`,
			wantErr: "nfInstanceId is immutable",
		},
		{
			name:    "nfInstanceId reached through a subpath",
			patch:   `[{"op":"remove","path":"/nfInstanceId/0"}]`,
			wantErr: "nfInstanceId is immutable",
		},
		{
			// The NRF owns the interval, and NFs reset their ticker from the response,
			// so patching it to 0 would self-suspend.
			name:    "heartBeatTimer belongs to the NRF",
			patch:   `[{"op":"replace","path":"/heartBeatTimer","value":0}]`,
			wantErr: "heartBeatTimer is set by the NRF",
		},
		{
			name:    "copy source is checked too",
			patch:   `[{"op":"copy","from":"/nfInstanceId","path":"/fqdn"}]`,
			wantErr: "nfInstanceId is immutable",
		},
		{
			name:    "mis-cased nfInstanceId is still rejected",
			patch:   `[{"op":"replace","path":"/NfInstanceId","value":"other"}]`,
			wantErr: "nfInstanceId is immutable",
		},
		{
			name:    "mis-cased heartBeatTimer is still rejected",
			patch:   `[{"op":"replace","path":"/HeartBeatTimer","value":0}]`,
			wantErr: "heartBeatTimer is set by the NRF",
		},
		{
			name:    "lastHeartBeat is sweep bookkeeping",
			patch:   `[{"op":"replace","path":"/lastHeartBeat","value":"9999-12-31T23:59:59Z"}]`,
			wantErr: "lastHeartBeat is set by the NRF",
		},
		{
			name:    "suspendedAt is sweep bookkeeping",
			patch:   `[{"op":"remove","path":"/suspendedAt"}]`,
			wantErr: "suspendedAt is set by the NRF",
		},
		{
			name:    "move source is checked for bookkeeping too",
			patch:   `[{"op":"move","from":"/suspendedAt","path":"/fqdn"}]`,
			wantErr: "suspendedAt is set by the NRF",
		},
		{
			name:    "suspendedFrom is sweep bookkeeping",
			patch:   `[{"op":"add","path":"/suspendedFrom","value":"REGISTERED"}]`,
			wantErr: "suspendedFrom is set by the NRF",
		},
		{
			name:    "mis-cased lastHeartBeat is still rejected",
			patch:   `[{"op":"add","path":"/LASTHEARTBEAT","value":"9999-12-31T23:59:59Z"}]`,
			wantErr: "lastHeartBeat is set by the NRF",
		},
		{
			name:    "malformed payload",
			patch:   `not json`,
			wantErr: "invalid JSON Patch payload",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateNfProfilePatch([]byte(tt.patch))
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// TestUpdateNFInstanceRejection pins the status codes of 3GPP TS 29.500 Table 5.2.7.2-1: writing an
// NRF-owned field is 403 MODIFICATION_NOT_ALLOWED, a malformed patch stays 400.
func TestUpdateNFInstanceRejection(t *testing.T) {
	tests := []struct {
		name      string
		patch     string
		forbidden bool
	}{
		{"heartBeatTimer", `[{"op":"replace","path":"/heartBeatTimer","value":0}]`, true},
		{"sweep bookkeeping", `[{"op":"remove","path":"/suspendedAt"}]`, true},
		{"nfInstanceId", `[{"op":"replace","path":"/nfInstanceId","value":"other"}]`, true},
		{"malformed payload", `not json`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The patch is checked before any database access.
			_, problemDetails := (&Processor{}).UpdateNFInstanceProcedure("nf-1", []byte(tt.patch))
			require.NotNil(t, problemDetails)
			if tt.forbidden {
				assert.EqualValues(t, http.StatusForbidden, problemDetails.Status)
				assert.Equal(t, "MODIFICATION_NOT_ALLOWED", problemDetails.Cause)
				return
			}
			assert.EqualValues(t, http.StatusBadRequest, problemDetails.Status)
		})
	}
}

// TestCheckPatchInvariants pins the whole-document escape: a root-pointer op (path "", RFC 6901
// section 5) never matches the path guards, so the result is checked against the stored profile.
func TestCheckPatchInvariants(t *testing.T) {
	const stored = `{"nfInstanceId":"nf-1","nfType":"AUSF","nfStatus":"REGISTERED","heartBeatTimer":10,` +
		`"lastHeartBeat":"2026-01-01T00:00:00Z"}`

	tests := []struct {
		name     string
		original string
		patch    string
		wantErr  string
	}{
		{
			name:  "ordinary heart-beat",
			patch: `[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`,
		},
		{
			name: "root replace preserving the NRF-owned fields",
			patch: `[{"op":"replace","path":"","value":` +
				`{"nfInstanceId":"nf-1","nfType":"AMF","nfStatus":"UNDISCOVERABLE","heartBeatTimer":10}}]`,
		},
		{
			name: "root replace renaming nfInstanceId",
			patch: `[{"op":"replace","path":"","value":` +
				`{"nfInstanceId":"other","nfType":"AUSF","nfStatus":"REGISTERED","heartBeatTimer":10}}]`,
			wantErr: "nfInstanceId is immutable",
		},
		{
			name: "root replace changing heartBeatTimer",
			patch: `[{"op":"replace","path":"","value":` +
				`{"nfInstanceId":"nf-1","nfType":"AUSF","nfStatus":"REGISTERED","heartBeatTimer":3600}}]`,
			wantErr: "heartBeatTimer is set by the NRF",
		},
		{
			name: "root replace dropping heartBeatTimer",
			patch: `[{"op":"replace","path":"","value":` +
				`{"nfInstanceId":"nf-1","nfType":"AUSF","nfStatus":"REGISTERED"}}]`,
			wantErr: "heartBeatTimer is set by the NRF",
		},
		{
			name:     "profile stored without heartBeatTimer still takes heart-beats",
			original: `{"nfInstanceId":"nf-1","nfType":"AUSF","nfStatus":"REGISTERED"}`,
			patch:    `[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`,
		},
		{
			name: "root replace echoing lastHeartBeat unchanged",
			patch: `[{"op":"replace","path":"","value":{"nfInstanceId":"nf-1","nfType":"AUSF",` +
				`"nfStatus":"REGISTERED","heartBeatTimer":10,"lastHeartBeat":"2026-01-01T00:00:00Z"}}]`,
		},
		{
			name: "root replace forging lastHeartBeat",
			patch: `[{"op":"replace","path":"","value":{"nfInstanceId":"nf-1","nfType":"AUSF",` +
				`"nfStatus":"REGISTERED","heartBeatTimer":10,"lastHeartBeat":"9999-12-31T23:59:59Z"}}]`,
			wantErr: "lastHeartBeat is set by the NRF",
		},
		{
			name: "root replace adding suspendedAt",
			patch: `[{"op":"replace","path":"","value":{"nfInstanceId":"nf-1","nfType":"AUSF",` +
				`"nfStatus":"SUSPENDED","heartBeatTimer":10,"suspendedAt":"9999-12-31T23:59:59Z"}}]`,
			wantErr: "suspendedAt is set by the NRF",
		},
		{
			// A forged suspendedFrom would let a later load-only heart-beat lift the NF's own suspension.
			name: "root replace adding suspendedFrom",
			patch: `[{"op":"replace","path":"","value":{"nfInstanceId":"nf-1","nfType":"AUSF",` +
				`"nfStatus":"SUSPENDED","heartBeatTimer":10,"suspendedFrom":"REGISTERED"}}]`,
			wantErr: "suspendedFrom is set by the NRF",
		},
		{
			// encoding/json folds key case, so readers of the stored map would see 3600 and "other".
			name: "root replace smuggling case-variant duplicates",
			patch: `[{"op":"replace","path":"","value":{"heartbeatTimer":3600,"nfinstanceId":"other",` +
				`"nfInstanceId":"nf-1","heartBeatTimer":10,"nfType":"AUSF","nfStatus":"REGISTERED"}}]`,
			wantErr: "cannot be modified",
		},
		{
			name: "case-variant bookkeeping key",
			patch: `[{"op":"replace","path":"","value":{"nfInstanceId":"nf-1","heartBeatTimer":10,` +
				`"LastHeartBeat":"9999-12-31T23:59:59Z"}}]`,
			wantErr: "lastHeartBeat is set by the NRF",
		},
		{
			name:     "variant stored earlier and left untouched",
			original: `{"nfInstanceId":"nf-1","nfStatus":"REGISTERED","heartBeatTimer":10,"heartbeattimer":3600}`,
			patch:    `[{"op":"replace","path":"/nfStatus","value":"REGISTERED"}]`,
		},
		{
			name:     "variant stored earlier and rewritten",
			original: `{"nfInstanceId":"nf-1","nfStatus":"REGISTERED","heartBeatTimer":10,"heartbeattimer":3600}`,
			patch:    `[{"op":"replace","path":"/heartbeattimer","value":7200}]`,
			wantErr:  "heartBeatTimer is set by the NRF",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := tt.original
			if original == "" {
				original = stored
			}
			patch, err := jsonpatch.DecodePatch([]byte(tt.patch))
			require.NoError(t, err)
			patchedJSON, applyErr := patch.Apply([]byte(original))
			require.NoError(t, applyErr)

			err = checkPatchInvariants([]byte(original), patchedJSON)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.EqualValues(t, http.StatusForbidden, patchRejection(err).Status)
		})
	}
}

// TestNfStatusPatched pins the exact pointer match: "/NfStatus" is a different key from "/nfStatus"
// (RFC 6901 section 4), so a patch naming it still counts as a plain heart-beat.
func TestNfStatusPatched(t *testing.T) {
	tests := []struct {
		name  string
		patch string
		want  bool
	}{
		{
			name:  "explicit nfStatus is the NF's own choice",
			patch: `[{"op":"replace","path":"/nfStatus","value":"UNDISCOVERABLE"}]`,
			want:  true,
		},
		{
			name:  "whole-document pointer rewrites nfStatus with everything else",
			patch: `[{"op":"replace","path":"","value":{}}]`,
			want:  true,
		},
		{
			name:  "load-only heart-beat",
			patch: `[{"op":"replace","path":"/load","value":42}]`,
			want:  false,
		},
		{
			name:  "mis-cased pointer names a different attribute",
			patch: `[{"op":"add","path":"/NfStatus","value":"REGISTERED"}]`,
			want:  false,
		},
		{
			name:  "test op asserts, never writes",
			patch: `[{"op":"test","path":"/nfStatus","value":"SUSPENDED"}]`,
			want:  false,
		},
		{
			name:  "test-guarded load update is still a pure heart-beat",
			patch: `[{"op":"test","path":"/nfStatus","value":"SUSPENDED"},{"op":"replace","path":"/load","value":42}]`,
			want:  false,
		},
		{
			name:  "malformed patch",
			patch: `not json`,
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nfStatusPatched([]byte(tt.patch)))
		})
	}
}

func TestProfileChanged(t *testing.T) {
	stored := func() map[string]interface{} {
		return map[string]interface{}{
			"nfInstanceId":   "nf-1",
			"nfStatus":       "REGISTERED",
			"heartBeatTimer": int32(10),
			"nfServices":     []interface{}{map[string]interface{}{"serviceName": "nausf-auth"}},
			"lastHeartBeat":  "2026-01-01T00:00:00Z",
		}
	}

	tests := []struct {
		name   string
		update func(map[string]interface{})
		want   bool
	}{
		{"plain heart-beat only moves bookkeeping", func(p map[string]interface{}) {
			p["lastHeartBeat"] = "2026-01-01T00:00:10Z"
			p["suspendedAt"] = "2026-01-01T00:00:10Z"
		}, false},
		// RestfulAPIJSONPatch round-trips the document through JSON, re-storing int32 as a double.
		{"number re-stored as a double", func(p map[string]interface{}) { p["heartBeatTimer"] = float64(10) }, false},
		{"nfStatus changed", func(p map[string]interface{}) { p["nfStatus"] = "SUSPENDED" }, true},
		{"heartBeatTimer re-stamped", func(p map[string]interface{}) { p["heartBeatTimer"] = int32(30) }, true},
		{"load reported", func(p map[string]interface{}) { p["load"] = float64(42) }, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, after := stored(), stored()
			tt.update(after)
			assert.Equal(t, tt.want, profileChanged(before, after))
			assert.Contains(t, before, "lastHeartBeat", "inputs must not be modified")
		})
	}
}

// TestForEachConcurrently pins the sweep's notification fan-out: bounded, complete before it
// returns, and a panic for one instance does not stop the others.
func TestForEachConcurrently(t *testing.T) {
	profiles := make([]models.Nrf_NFMgmt_NFProfile, 3*sweepNotifyLimit)
	for i := range profiles {
		profiles[i].NfInstanceId = strconv.Itoa(i)
	}

	var inFlight, maxInFlight, done atomic.Int32
	forEachConcurrently(profiles, func(profile *models.Nrf_NFMgmt_NFProfile) {
		defer done.Add(1)
		current := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			peak := maxInFlight.Load()
			if current <= peak || maxInFlight.CompareAndSwap(peak, current) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		if profile.NfInstanceId == "0" {
			panic("boom")
		}
	})

	assert.EqualValues(t, len(profiles), done.Load())
	assert.LessOrEqual(t, maxInFlight.Load(), int32(sweepNotifyLimit))
	assert.Greater(t, maxInFlight.Load(), int32(1))
}

func TestSuspensionActionAfter(t *testing.T) {
	nrfSuspended := map[string]interface{}{"nfStatus": "SUSPENDED", "suspendedAt": "x", "suspendedFrom": "REGISTERED"}
	nfSuspended := map[string]interface{}{"nfStatus": "SUSPENDED", "suspendedAt": "x"}

	tests := []struct {
		name          string
		profile       map[string]interface{}
		statusWritten bool
		want          suspensionAction
	}{
		{"load-only heart-beat lifts the NRF's suspension", nrfSuspended, false, suspensionLift},
		{"load-only heart-beat keeps the NF's own suspension", nfSuspended, false, suspensionKeep},
		{"NF re-asserting SUSPENDED takes the suspension over", nrfSuspended, true, suspensionAdopt},
		{"NF writing SUSPENDED over its own suspension", nfSuspended, true, suspensionKeep},
		{
			"standard heart-beat revived the instance",
			map[string]interface{}{"nfStatus": "REGISTERED", "suspendedAt": "x", "suspendedFrom": "REGISTERED"},
			true, suspensionClear,
		},
		{
			"revived as undiscoverable",
			map[string]interface{}{"nfStatus": "UNDISCOVERABLE", "suspendedAt": "x"},
			true, suspensionClear,
		},
		{"never suspended", map[string]interface{}{"nfStatus": "REGISTERED"}, false, suspensionKeep},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, suspensionActionAfter(tt.profile, tt.statusWritten))
		})
	}
}

// TestHeartBeatTimers pins how the stored timers become sweep groups: the configured one comes first, as
// it also covers profiles stored without a usable timer, and numeric types compare by value.
func TestHeartBeatTimers(t *testing.T) {
	assert.Equal(t, []float64{10}, heartBeatTimers(nil, 10))
	assert.Equal(t, []float64{10, 30},
		heartBeatTimers([]interface{}{int32(10), float64(10), int64(30), int32(0), float64(-1), "x", nil}, 10))
}

// TestSuspendGraceElapsed pins the boundary: with a 20 second suspension
// deadline the suspend sweep stays quiet until 20 seconds of uptime.
func TestSuspendGraceElapsed(t *testing.T) {
	assert.False(t, suspendGraceElapsed(19*time.Second, 20*time.Second))
	assert.True(t, suspendGraceElapsed(20*time.Second, 20*time.Second))
}
