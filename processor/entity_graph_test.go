package processor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func makeTestJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return hdr + "." + payload + ".sigplaceholder"
}

func loadImpactCedar(t *testing.T, rel string) []byte {
	t.Helper()
	p := filepath.Join("..", "policies", "impact", rel)
	data, err := os.ReadFile(p)
	require.NoError(t, err)
	return data
}

func newEntityGraphTestPolicy(t *testing.T, holdAction EntityHoldAction, cedarFiles ...string) *PolicySubset {
	t.Helper()
	reqForm := false
	pol := &PolicySubset{Name: "entity-graph-test"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "entity-graph-test-salt-at-least-thirty-two-bytes-0001"
	pol.Routing.StaticPrefixes = []string{"/static/"}
	pol.Routing.TrackedActions = []TrackedActionSpec{
		{
			Method: http.MethodPost,
			Path:   "/api/account/email",
			Action: "email_change",
			Extract: &EntityExtractSpec{
				Account: &EntityExtractor{From: "header", Name: "x-user-id"},
			},
		},
		{
			Method: http.MethodPost,
			Path:   "/api/account/mfa",
			Action: "mfa_swap",
			Extract: &EntityExtractSpec{
				Account: &EntityExtractor{From: "header", Name: "x-user-id"},
			},
		},
		{
			Method: http.MethodPost,
			Path:   "/api/tokens",
			Action: "token_create",
			Extract: &EntityExtractSpec{
				Account:    &EntityExtractor{From: "jwt_claim", Name: "sub"},
				Credential: &EntityExtractor{From: "json", Path: "token_id", Exclusivity: EntityExclusivityExclusive},
			},
		},
	}
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{
			Method:            http.MethodPost,
			Path:              "/api/payout",
			Action:            "payout_update",
			RequireFormRender: &reqForm,
			Extract: &EntityExtractSpec{
				Account:       &EntityExtractor{From: "header", Name: "x-user-id"},
				Destination:   &EntityExtractor{From: "json", Path: "payout.iban", Exclusivity: EntityExclusivityExclusive},
				Credential:    &EntityExtractor{From: "header", Name: "authorization", Exclusivity: EntityExclusivityExclusive},
				TransactionID: &EntityExtractor{From: "header", Name: "idempotency-key"},
			},
		},
		{
			Method:            http.MethodPost,
			Path:              "/api/packages/{pkg}/publish",
			Action:            "package_publish",
			RequireFormRender: &reqForm,
			Extract: &EntityExtractSpec{
				Account:      &EntityExtractor{From: "jwt_claim", Name: "sub"},
				Credential:   &EntityExtractor{From: "header", Name: "authorization", Exclusivity: EntityExclusivityExclusive},
				Resource:     &EntityExtractor{From: "path_segment", Index: 3, Exclusivity: EntityExclusivityShared},
				SLSAVerified: &BoolExtractor{From: "header", Name: "x-slsa-verified"},
				CITrusted:    &BoolExtractor{From: "header", Name: "x-ci-trusted"},
			},
		},
	}
	pol.Decoys = []DecoySpec{
		{
			ID:                 "payout_shadow",
			Type:               "stateful_shadow_crud",
			Paths:              []string{"/api/payout"},
			ConfirmationPrefix: "SHD-",
			PersistFields:      []string{"routing", "account"},
		},
	}
	pol.EntityGraph = EntityGraphConfig{
		Enabled:        true,
		WindowSeconds:  600,
		MaxEntities:    1000,
		HoldAction:     holdAction,
		HoldStatus:     http.StatusConflict,
		HeaderPrefix:   "x-guard-entity",
		TrustedIngress: true,
	}
	for _, f := range cedarFiles {
		require.NoError(t, pol.EntityGraph.AddInlineCedarPolicy(f, loadImpactCedar(t, f)))
	}
	require.NoError(t, pol.Validate())
	return pol
}

func runHTTPFlow(
	t *testing.T,
	srv *Server,
	method, rawPath string,
	hdrs map[string]string,
	body []byte,
	upstreamStatus int,
) (*RequestContext, HTTPDecision, HTTPDecision) {
	t.Helper()
	endOfStream := len(body) == 0
	rc, hdrDec := srv.EvaluateHTTPHeaders(method, rawPath, hdrs, endOfStream)
	if hdrDec.Action == HTTPActionImmediate {
		return rc, hdrDec, HTTPDecision{}
	}
	var bodyDec HTTPDecision
	if hdrDec.BufferBody {
		bodyDec = srv.EvaluateHTTPBody(rc, body, false)
		if bodyDec.Action == HTTPActionImmediate {
			return rc, hdrDec, bodyDec
		}
	}
	_ = srv.EvaluateHTTPResponseHeaders(rc, upstreamStatus)
	return rc, hdrDec, bodyDec
}

func setSteppingClock(srv *Server, start time.Time) {
	var tick atomic.Int64
	srv.entityGraph.now = func() time.Time {
		n := tick.Add(1)
		return start.Add(time.Duration(n) * 10 * time.Millisecond)
	}
}

func TestEntityGraphOrderedCausalLineageAnd2xxConfirmation(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "account_history.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv.Close() }()
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))

	// Scenario 1: Rejected 403 email_change and 202 queued mfa_swap MUST NOT poison lineage.
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/email",
		map[string]string{"cookie": "sid=s1", "x-user-id": "alice@example.com"}, nil, http.StatusForbidden)
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/mfa",
		map[string]string{"cookie": "sid=s1", "x-user-id": "alice@example.com"}, nil, http.StatusAccepted)
	rc, _, bodyDec := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=s1", "x-user-id": "alice@example.com", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"DE89370400440532013000"}}`), http.StatusOK)
	assert.False(t, rc.EntityHold)
	assert.Equal(t, HTTPActionContinue, bodyDec.Action)

	// Scenario 2: Reversed order (mfa_swap THEN email_change) MUST NOT trigger account_history.cedar.
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/mfa",
		map[string]string{"cookie": "sid=s2", "x-user-id": "bob@example.com"}, nil, http.StatusOK)
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/email",
		map[string]string{"cookie": "sid=s2", "x-user-id": "bob@example.com"}, nil, http.StatusOK)
	rc, _, bodyDec = runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=s2", "x-user-id": "bob@example.com", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"DE89370400440532013001"}}`), http.StatusOK)
	assert.False(t, rc.EntityHold)
	assert.Equal(t, HTTPActionContinue, bodyDec.Action)

	// Scenario 3: Confirmed 200 email_change -> 200 mfa_swap -> payout_update MUST trigger hold (409).
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/email",
		map[string]string{"cookie": "sid=s3", "x-user-id": "carol@example.com"}, nil, http.StatusOK)
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/mfa",
		map[string]string{"cookie": "sid=s3", "x-user-id": "carol@example.com"}, nil, http.StatusOK)
	rc, _, bodyDec = runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=s3", "x-user-id": "carol@example.com", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"DE89370400440532013002"}}`), http.StatusOK)
	require.True(t, rc.EntityHold)
	assert.Contains(t, rc.EntityHoldReason, "Email and MFA changed in sequence")
	require.Equal(t, HTTPActionImmediate, bodyDec.Action)
	require.NotNil(t, bodyDec.Immediate)
	assert.Equal(t, http.StatusConflict, bodyDec.Immediate.StatusCode)
	assert.NotContains(t, bodyDec.Immediate.Headers, "x-defense-entity-reason")
	assert.Equal(t, int64(1), srv.stats.EntityGraphHolds.Load())
}

func TestEntityGraphSharedDestinationFanInAndWindowExpiry(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv.Close() }()

	now := time.Unix(1_700_000_000, 0)
	srv.entityGraph.now = func() time.Time { return now }

	muleBody := []byte(`{"payout":{"iban":"MULE-IBAN-9999"}}`)

	// Account 1 & 2 succeed (accounts=1, accounts=2 < 3).
	for i, user := range []string{"u1", "u2"} {
		now = now.Add(10 * time.Second)
		rc, _, bodyDec := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
			map[string]string{"cookie": "sid=s" + user, "x-user-id": user, "content-type": "application/json"},
			muleBody, http.StatusOK)
		assert.False(t, rc.EntityHold, "account %d should not trigger hold", i+1)
		assert.Equal(t, HTTPActionContinue, bodyDec.Action)
	}

	// Account 3 converges on the same mule IBAN within 600s -> prospective accounts=3 -> HELD!
	now = now.Add(10 * time.Second)
	rc3, _, bodyDec3 := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=su3", "x-user-id": "u3", "content-type": "application/json"},
		muleBody, http.StatusOK)
	assert.True(t, rc3.EntityHold)
	assert.Equal(t, HTTPActionImmediate, bodyDec3.Action)

	// Advance clock past the 600s rolling window -> stale accounts pruned -> Account 4 allowed.
	now = now.Add(650 * time.Second)
	rc4, _, bodyDec4 := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=su4", "x-user-id": "u4", "content-type": "application/json"},
		muleBody, http.StatusOK)
	assert.False(t, rc4.EntityHold)
	assert.Equal(t, HTTPActionContinue, bodyDec4.Action)
}

func TestEntityGraphSupplyChainTemplateRouteAndJWTExtraction(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "registry_publish_hardened.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv.Close() }()
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))

	jwtAlice := "Bearer " + makeTestJWT(map[string]any{"sub": "maintainer-alice"})
	jwtBob := "Bearer " + makeTestJWT(map[string]any{"sub": "maintainer-bob"})

	// Non-protected tracked_action POST /api/tokens needs JSON body buffering to extract token_id.
	rcTok, hdrTok, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/tokens",
		map[string]string{
			"cookie":        "sid=tok1",
			"authorization": jwtAlice,
			"content-type":  "application/json",
		},
		[]byte(`{"token_id":"pat_fresh_secret_123"}`),
		http.StatusCreated,
	)
	assert.True(t, hdrTok.BufferBody, "non-protected tracked_action with JSON extractor must buffer body")
	require.NotNil(t, rcTok.EntityEvent)
	assert.NotEmpty(t, rcTok.EntityEvent.Account)
	assert.NotEmpty(t, rcTok.EntityEvent.Credential)
	// Raw secrets/PII must NEVER appear in EntityEvent.
	assert.NotEqual(t, "maintainer-alice", rcTok.EntityEvent.Account)
	assert.NotEqual(t, "pat_fresh_secret_123", rcTok.EntityEvent.Credential)

	// Attested publish by Alice using that fresh token (SLSA=true, CI=true) -> ALLOWED.
	rcPub1, _, bodyPub1 := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/left-pad/publish",
		map[string]string{
			"cookie":          "sid=pub1",
			"authorization":   jwtAlice,
			"x-slsa-verified": "true",
			"x-ci-trusted":    "true",
			"content-type":    "application/json",
		},
		[]byte(`{"version":"1.0.1"}`),
		http.StatusOK,
	)
	assert.False(t, rcPub1.EntityHold)
	assert.Equal(t, HTTPActionContinue, bodyPub1.Action)
	// Note: authorization header in publish had jwtAlice; verify credential matching with same raw token.
	// Now test fresh token_create where credential matches Authorization Bearer token directly!
	runHTTPFlow(t, srv, http.MethodPost, "/api/tokens",
		map[string]string{
			"cookie":        "sid=tok2",
			"authorization": jwtAlice,
			"content-type":  "application/json",
		},
		[]byte(`{"token_id":"`+strings.TrimPrefix(jwtAlice, "Bearer ")+`"}`),
		http.StatusOK,
	)

	// Unattested publish (SLSA=false) on that newly created token -> HELD!
	rcUnattested, _, bodyUnattested := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/left-pad/publish",
		map[string]string{
			"cookie":          "sid=pub2",
			"authorization":   jwtAlice,
			"x-slsa-verified": "false",
			"x-ci-trusted":    "true",
			"content-type":    "application/json",
		},
		[]byte(`{"version":"1.0.2"}`),
		http.StatusOK,
	)
	assert.True(t, rcUnattested.EntityHold)
	assert.Contains(t, rcUnattested.EntityHoldReason, "Unattested publish")
	assert.Equal(t, HTTPActionImmediate, bodyUnattested.Action)

	// Attested publish by Alice succeeds and commits, then a SECOND publisher (Bob) using the same
	// fresh token is HELD even with SLSA+CI attested (credential.accounts >= 2)!
	rcAttested, _, bodyAttested := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/left-pad/publish",
		map[string]string{
			"cookie":          "sid=pub3",
			"authorization":   jwtAlice,
			"x-slsa-verified": "true",
			"x-ci-trusted":    "true",
			"content-type":    "application/json",
		},
		[]byte(`{"version":"1.0.3"}`),
		http.StatusOK,
	)
	assert.False(t, rcAttested.EntityHold)
	assert.Equal(t, HTTPActionContinue, bodyAttested.Action)

	// Re-bind Bob using custom header for account to simulate two publishers sharing one PAT.
	reqForm := false
	pol2 := &PolicySubset{Name: "shared-pat-test"}
	pol2.Session.CookieName = "sid"
	pol2.Session.HashSalt = "entity-graph-test-salt-at-least-thirty-two-bytes-0002"
	pol2.Routing.TrackedActions = []TrackedActionSpec{
		{
			Method: http.MethodPost,
			Path:   "/api/tokens",
			Action: "token_create",
			Extract: &EntityExtractSpec{
				Account:    &EntityExtractor{From: "header", Name: "x-user-id"},
				Credential: &EntityExtractor{From: "json", Path: "token_id", Exclusivity: EntityExclusivityExclusive},
			},
		},
	}
	pol2.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{
			Method:            http.MethodPost,
			Path:              "/api/packages/{pkg}/publish",
			Action:            "package_publish",
			RequireFormRender: &reqForm,
			Extract: &EntityExtractSpec{
				Account:      &EntityExtractor{From: "header", Name: "x-user-id"},
				Credential:   &EntityExtractor{From: "header", Name: "authorization", Exclusivity: EntityExclusivityExclusive},
				Resource:     &EntityExtractor{From: "path_segment", Index: 3, Exclusivity: EntityExclusivityShared},
				SLSAVerified: &BoolExtractor{From: "header", Name: "x-slsa-verified"},
				CITrusted:    &BoolExtractor{From: "header", Name: "x-ci-trusted"},
			},
		},
	}
	pol2.EntityGraph = EntityGraphConfig{Enabled: true, WindowSeconds: 86400, HoldAction: EntityHoldBlock, TrustedIngress: true}
	require.NoError(t, pol2.EntityGraph.AddInlineCedarPolicy("registry_publish_hardened.cedar", loadImpactCedar(t, "registry_publish_hardened.cedar")))
	srv2 := NewServer(pol2, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv2.Close() }()
	setSteppingClock(srv2, time.Unix(1_700_000_000, 0))

	runHTTPFlow(t, srv2, http.MethodPost, "/api/tokens",
		map[string]string{"cookie": "sid=a1", "x-user-id": "alice", "content-type": "application/json"},
		[]byte(`{"token_id":"shared-pat-xyz"}`), http.StatusCreated)
	rcA, _, decA := runHTTPFlow(t, srv2, http.MethodPost, "/api/packages/pkg-a/publish",
		map[string]string{"cookie": "sid=a1", "x-user-id": "alice", "authorization": "Bearer shared-pat-xyz", "x-slsa-verified": "true", "x-ci-trusted": "true", "content-type": "application/json"},
		[]byte(`{"version":"1.0.0"}`), http.StatusOK)
	assert.False(t, rcA.EntityHold)
	assert.Equal(t, HTTPActionContinue, decA.Action)

	rcB, _, decB := runHTTPFlow(t, srv2, http.MethodPost, "/api/packages/pkg-b/publish",
		map[string]string{"cookie": "sid=b1", "x-user-id": "bob", "authorization": "bearer shared-pat-xyz", "x-slsa-verified": "true", "x-ci-trusted": "true", "content-type": "application/json"},
		[]byte(`{"version":"1.0.0"}`), http.StatusOK)
	assert.True(t, rcB.EntityHold)
	assert.Contains(t, rcB.EntityHoldReason, "Two publishers used the same newly created credential")
	assert.Equal(t, HTTPActionImmediate, decB.Action)
	_ = jwtBob
}

func TestEntityGraphModeObserveNeverBlocksAndEmitsZeroPIIAuditLogs(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "account_history.cedar")
	srv := NewServer(pol, logger, Options{Mode: ModeObserve})
	defer func() { _ = srv.Close() }()
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))

	rawUser := "sensitive.victim@bank.invalid"
	rawIBAN := "GB29NWBK60161331926819"
	rawToken := "super-secret-bearer-token-999"

	runHTTPFlow(t, srv, http.MethodPost, "/api/account/email",
		map[string]string{"cookie": "sid=obs1", "x-user-id": rawUser}, nil, http.StatusOK)
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/mfa",
		map[string]string{"cookie": "sid=obs1", "x-user-id": rawUser}, nil, http.StatusOK)
	rc, _, bodyDec := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{
			"cookie":          "sid=obs1",
			"x-user-id":       rawUser,
			"authorization":   "Bearer " + rawToken,
			"idempotency-key": "tx-raw-12345",
			"content-type":    "application/json",
		},
		[]byte(`{"payout":{"iban":"`+rawIBAN+`"}}`),
		http.StatusOK,
	)
	assert.True(t, rc.EntityHold, "Cedar hold signal must still be detected in ModeObserve")
	assert.Equal(t, HTTPActionContinue, bodyDec.Action, "ModeObserve must NEVER block")

	logs := logBuf.String()
	assert.NotContains(t, logs, rawUser, "raw user PII must never appear in logs")
	assert.NotContains(t, logs, rawIBAN, "raw destination IBAN must never appear in logs")
	assert.NotContains(t, logs, rawToken, "raw credential token must never appear in logs")
	assert.NotContains(t, logs, "tx-raw-12345", "raw transaction_id must be pseudonymized in logs")

	// Verify structured JSON audit lines parse cleanly and omit unconfigured provenance fields.
	var audits []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
		var row map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &row))
		if row["event"] == "entity_graph_audit" {
			audits = append(audits, row)
		}
	}
	require.Len(t, audits, 3)
	payoutAudit := audits[2]
	assert.Equal(t, "POST", payoutAudit["http.method"])
	assert.Equal(t, "/api/payout", payoutAudit["http.path"])
	assert.InDelta(t, 200, payoutAudit["http.status"], 0.001)
	assert.Equal(t, "payout_update", payoutAudit["defense.tracked_action"])
	assert.Equal(t, true, payoutAudit["defense.is_protected"])
	assert.NotNil(t, payoutAudit["observed_at"])
	assert.Equal(t, true, payoutAudit["entity.destination_exclusive"])
	assert.NotEmpty(t, payoutAudit["entity.account"])
	assert.NotEmpty(t, payoutAudit["entity.destination"])
	assert.NotEmpty(t, payoutAudit["entity.credential"])
	assert.NotEmpty(t, payoutAudit["entity.transaction_id"])
	assert.Equal(t, true, payoutAudit["defense.entity_hold"])
	_, hasSLSA := payoutAudit["entity.slsa_verified"]
	assert.False(t, hasSLSA, "unconfigured provenance extractor must not emit false entity.slsa_verified")

	// Verify template route redaction: raw {pkg} path segment must NEVER appear in audit logs.
	runHTTPFlow(t, srv, http.MethodPost, "/api/packages/secret-private-pkg-999/publish",
		map[string]string{
			"cookie":          "sid=obs2",
			"authorization":   "Bearer " + makeTestJWT(map[string]any{"sub": "raw-sub-secret"}),
			"x-slsa-verified": "true",
			"x-ci-trusted":    "true",
			"content-type":    "application/json",
		},
		[]byte(`{"version":"1.0.0"}`), http.StatusOK)
	assert.NotContains(t, logBuf.String(), "secret-private-pkg-999", "dynamic path segment must be redacted to route template in logs")
	assert.Contains(t, logBuf.String(), "/api/packages/{pkg}/publish")
}

func TestEntityGraphHeaderActionStripsSpoofedHeadersAndInjectsOnHold(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldHeader, "account_history.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv.Close() }()
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))

	// Spoofed header on static route is stripped.
	_, staticDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js",
		map[string]string{"x-guard-entity-hold": "true"}, true)
	assert.ElementsMatch(t, []string{"x-guard-entity-hold", "x-guard-entity-reason", "x-guard-entity-tx"}, staticDec.RemoveHeaders)

	// Trigger email -> mfa -> payout via Envoy gRPC stream adapter to verify RemoveHeaders + OVERWRITE SetHeaders.
	stream := newEntityMockStream([]*extprocv3.ProcessingRequest{
		makeEntityHeadersReq(http.MethodPost, "/api/account/email", map[string]string{"cookie": "sid=g1", "x-user-id": "dana"}, true),
		makeRespHeadersReq(http.StatusOK),
	})
	require.NoError(t, srv.Process(stream))

	stream2 := newEntityMockStream([]*extprocv3.ProcessingRequest{
		makeEntityHeadersReq(http.MethodPost, "/api/account/mfa", map[string]string{"cookie": "sid=g1", "x-user-id": "dana"}, true),
		makeRespHeadersReq(http.StatusOK),
	})
	require.NoError(t, srv.Process(stream2))

	stream3 := newEntityMockStream([]*extprocv3.ProcessingRequest{
		makeEntityHeadersReq(http.MethodPost, "/api/payout", map[string]string{
			"cookie":              "sid=g1",
			"x-user-id":           "dana",
			"x-guard-entity-hold": "false",
			"content-type":        "application/json",
		}, false),
		{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        []byte(`{"payout":{"iban":"DE111"}}`),
					EndOfStream: true,
				},
			},
		},
		makeRespHeadersReq(http.StatusOK),
	})
	require.NoError(t, srv.Process(stream3))
	require.Len(t, stream3.sent, 3)

	// RequestHeaders response must strip spoofed headers.
	hdrMut := stream3.sent[0].GetRequestHeaders().GetResponse().GetHeaderMutation()
	require.NotNil(t, hdrMut)
	assert.ElementsMatch(t, []string{"x-guard-entity-hold", "x-guard-entity-reason", "x-guard-entity-tx"}, hdrMut.GetRemoveHeaders())

	// RequestBody response must inject overwritten hold headers.
	bodyMut := stream3.sent[1].GetRequestBody().GetResponse().GetHeaderMutation()
	require.NotNil(t, bodyMut)
	got := make(map[string]string)
	for _, opt := range bodyMut.GetSetHeaders() {
		assert.Equal(t, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD, opt.GetAppendAction())
		got[opt.GetHeader().GetKey()] = string(opt.GetHeader().GetRawValue())
	}
	assert.Equal(t, "true", got["x-guard-entity-hold"])
	assert.Contains(t, got["x-guard-entity-reason"], "Email and MFA changed in sequence")
	assert.NotEmpty(t, got["x-guard-entity-tx"])
}

func TestEntityGraphShadowActionInShadowMode(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldShadow, "account_history.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))

	runHTTPFlow(t, srv, http.MethodPost, "/api/account/email",
		map[string]string{"cookie": "sid=sh1", "x-user-id": "eve"}, nil, http.StatusOK)
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/mfa",
		map[string]string{"cookie": "sid=sh1", "x-user-id": "eve"}, nil, http.StatusOK)
	rc, _, bodyDec := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=sh1", "x-user-id": "eve", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"DE999"}}`), http.StatusOK)
	assert.True(t, rc.EntityHold)
	require.Equal(t, HTTPActionImmediate, bodyDec.Action)
	assert.Equal(t, http.StatusOK, bodyDec.Immediate.StatusCode)
	assert.Contains(t, string(bodyDec.Immediate.Body), "SHD-")
}

func TestLoadEntityGraphExamplePolicyAndValidationSecurity(t *testing.T) {
	examplePath := filepath.Join("..", "policies", "entity_graph_example.yaml")
	pol, err := LoadPolicy(examplePath)
	require.NoError(t, err)
	assert.True(t, pol.EntityGraph.Enabled)
	assert.Len(t, pol.EntityGraph.compiledCedar, 3)

	// ForwardAuth must reject entity_graph-enabled policies even without protected_writes.
	trackedOnly := &PolicySubset{Name: "eg-tracked-only"}
	trackedOnly.Session.CookieName = "sid"
	trackedOnly.Routing.TrackedActions = []TrackedActionSpec{
		{Method: http.MethodPost, Path: "/api/a", Action: "act_a"},
	}
	trackedOnly.EntityGraph.Enabled = true
	require.NoError(t, trackedOnly.Validate())
	router, err := NewRouter([]*PolicySubset{trackedOnly}, nil, Options{Mode: ModeObserve})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()
	err = router.ValidateForwardAuthCompatibility()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "entity_graph")

	// Reject path traversal and symlink cedar files.
	tmpDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "evil.cedar")
	require.NoError(t, os.WriteFile(outsideFile, []byte(`permit (principal, action, resource);`), 0o600))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(tmpDir, "link.cedar")))

	symlinkPol := `
name: symlink-test
session:
  cookie_name: sid
routing:
  tracked_actions:
    - { method: POST, path: /api/a, action: act_a }
entity_graph:
  enabled: true
  cedar_policies:
    - link.cedar
`
	polPath := filepath.Join(tmpDir, "site.yaml")
	require.NoError(t, os.WriteFile(polPath, []byte(symlinkPol), 0o600))
	_, err = LoadPolicy(polPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")

	escapePol := `
name: escape-test
session:
  cookie_name: sid
routing:
  tracked_actions:
    - { method: POST, path: /api/a, action: act_a }
entity_graph:
  enabled: true
  cedar_policies:
    - ../evil.cedar
`
	require.NoError(t, os.WriteFile(polPath, []byte(escapePol), 0o600))
	_, err = LoadPolicy(polPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "escapes")
}

type entityMockStream struct {
	grpc.ServerStream
	reqs []*extprocv3.ProcessingRequest
	idx  int
	sent []*extprocv3.ProcessingResponse
}

func newEntityMockStream(reqs []*extprocv3.ProcessingRequest) *entityMockStream {
	return &entityMockStream{reqs: reqs}
}

func (m *entityMockStream) Context() context.Context { return context.Background() }

func (m *entityMockStream) Recv() (*extprocv3.ProcessingRequest, error) {
	if m.idx >= len(m.reqs) {
		return nil, io.EOF
	}
	req := m.reqs[m.idx]
	m.idx++
	return req, nil
}

func (m *entityMockStream) Send(resp *extprocv3.ProcessingResponse) error {
	m.sent = append(m.sent, resp)
	return nil
}

func makeEntityHeadersReq(method, path string, hdrs map[string]string, endOfStream bool) *extprocv3.ProcessingRequest {
	list := make([]*corev3.HeaderValue, 0, len(hdrs)+2)
	list = append(list,
		&corev3.HeaderValue{Key: ":method", Value: method},
		&corev3.HeaderValue{Key: ":path", Value: path},
	)
	for k, v := range hdrs {
		list = append(list, &corev3.HeaderValue{Key: k, Value: v})
	}
	return &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers:     &corev3.HeaderMap{Headers: list},
				EndOfStream: endOfStream,
			},
		},
	}
}

func makeRespHeadersReq(statusCode int) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":status", Value: strconv.Itoa(statusCode)},
					},
				},
			},
		},
	}
}

type stubSharedValkeyMirror struct {
	mu          sync.Mutex
	zsets       map[string]map[string]int64
	inflight    map[string]map[string]int64
	inflightRes map[string]map[string]string
	base        map[string]map[string]resourceBaselineMeta
	failNext    bool
}

func newStubSharedValkeyMirror() *stubSharedValkeyMirror {
	return &stubSharedValkeyMirror{
		zsets:       map[string]map[string]int64{},
		inflight:    map[string]map[string]int64{},
		inflightRes: map[string]map[string]string{},
		base:        map[string]map[string]resourceBaselineMeta{},
	}
}

func (s *stubSharedValkeyMirror) EnqueueWrite(
	keys []string,
	rec entityGraphRecord,
	resObsID string,
	resourceID string,
	cutoffMs int64,
	_ time.Duration,
	releaseKeys []string,
	inflightMember string,
) {
	encoded := encodeEntityRecord(rec)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if s.zsets[k] == nil {
			s.zsets[k] = map[string]int64{}
		}
		if prev, ok := s.zsets[k][encoded]; !ok || rec.tsMs > prev {
			s.zsets[k][encoded] = rec.tsMs
		}
		if strings.HasPrefix(k, "res:") && rec.isProtected && !rec.stagedUnconfirmed && rec.action != "" {
			if s.base[k] == nil {
				s.base[k] = map[string]resourceBaselineMeta{}
			}
			cur := s.base[k][rec.action]
			if rec.tsMs > cur.lastTSMs {
				cur.lastTSMs = rec.tsMs
			}
			if rec.provenanceKnown && !rec.attested && (cur.earliestUnattMs == 0 || rec.tsMs < cur.earliestUnattMs) {
				cur.earliestUnattMs = rec.tsMs
			}
			if resObsID != "" {
				var pruned []releaseObsEntry
				dup := false
				for _, r := range cur.releases {
					if r.tsMs >= cutoffMs {
						pruned = append(pruned, r)
						if r.obsID == resObsID {
							dup = true
						}
					}
				}
				if !dup {
					pruned = append(pruned, releaseObsEntry{tsMs: rec.tsMs, obsID: resObsID})
					if len(pruned) > maxResourceReleaseObs {
						pruned = pruned[len(pruned)-maxResourceReleaseObs:]
					}
				}
				cur.releases = pruned
			}
			s.base[k][rec.action] = cur
		}
		if strings.HasPrefix(k, "crd:") && rec.isProtected && !rec.stagedUnconfirmed && rec.action != "" && resourceID != "" {
			if s.base[k] == nil {
				s.base[k] = map[string]resourceBaselineMeta{}
			}
			cur := s.base[k][rec.action]
			retentionCutoff := rec.tsMs - credentialBurstRetentionMs
			bucket := rec.tsMs / credentialBurstBucketMs
			var pruned []credBurstEntry
			earliest := rec.tsMs
			latest := rec.tsMs
			for _, b := range cur.burst {
				if b.latestTSMs < retentionCutoff {
					continue
				}
				effEarliest := b.earliestTSMs
				if effEarliest < retentionCutoff {
					effEarliest = b.latestTSMs
				}
				if b.resource == resourceID && b.bucket == bucket {
					if effEarliest < earliest {
						earliest = effEarliest
					}
					if b.latestTSMs > latest {
						latest = b.latestTSMs
					}
					continue
				}
				pruned = append(pruned, credBurstEntry{
					bucket:       b.bucket,
					earliestTSMs: effEarliest,
					latestTSMs:   b.latestTSMs,
					resource:     b.resource,
				})
			}
			pruned = append(pruned, credBurstEntry{
				bucket:       bucket,
				earliestTSMs: earliest,
				latestTSMs:   latest,
				resource:     resourceID,
			})
			if len(pruned) > maxCredentialBurstEntries {
				pruned = pruned[len(pruned)-maxCredentialBurstEntries:]
			}
			cur.burst = pruned
			s.base[k][rec.action] = cur
		}
	}
	if inflightMember != "" {
		leasePrefix, _, _ := strings.Cut(inflightMember, "|")
		for _, k := range releaseKeys {
			if m := s.inflight[k]; m != nil {
				delete(m, inflightMember)
			}
			if leasePrefix != "" {
				if rm := s.inflightRes[k]; rm != nil {
					delete(rm, leasePrefix)
				}
			}
		}
	}
}

func (s *stubSharedValkeyMirror) ReleaseInflight(keys []string, inflightMember, _, _ string) {
	if inflightMember == "" {
		return
	}
	leasePrefix, _, _ := strings.Cut(inflightMember, "|")
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if m := s.inflight[k]; m != nil {
			delete(m, inflightMember)
		}
		if leasePrefix != "" {
			if rm := s.inflightRes[k]; rm != nil {
				delete(rm, leasePrefix)
			}
		}
	}
}

func (s *stubSharedValkeyMirror) ReserveAndFetchNodes(
	readKeys []string,
	reserveKeys []string,
	inflightMember string,
	expiresAtMs int64,
	cutoffMs int64,
	nowMs int64,
	action string,
	resourceID string,
) (map[string][]entityGraphRecord, map[string][]remoteInflightEntry, map[string]resourceBaselineMeta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failNext {
		s.failNext = false
		return nil, nil, nil, false
	}
	if inflightMember != "" && expiresAtMs > nowMs {
		leasePrefix, _, _ := strings.Cut(inflightMember, "|")
		for _, k := range reserveKeys {
			if s.inflight[k] == nil {
				s.inflight[k] = map[string]int64{}
			}
			s.inflight[k][inflightMember] = expiresAtMs
			if leasePrefix != "" && resourceID != "" && strings.HasPrefix(k, "crd:") {
				if s.inflightRes[k] == nil {
					s.inflightRes[k] = map[string]string{}
				}
				s.inflightRes[k][leasePrefix] = resourceID
			}
		}
	}
	out := make(map[string][]entityGraphRecord, len(readKeys))
	infOut := make(map[string][]remoteInflightEntry, len(readKeys))
	var baseOut map[string]resourceBaselineMeta
	for _, k := range readKeys {
		for raw, tsMs := range s.zsets[k] {
			if rec, ok := decodeEntityMember(raw, tsMs); ok && rec.tsMs >= cutoffMs {
				out[k] = append(out[k], rec)
			}
		}
		for raw, expMs := range s.inflight[k] {
			if expMs <= nowMs {
				delete(s.inflight[k], raw)
				continue
			}
			if entry, ok := decodeInflightMember(raw, nowMs); ok {
				if rm := s.inflightRes[k]; rm != nil {
					entry.resource = rm[entry.originInstance+":"+strconv.FormatUint(entry.inflightID, 10)]
				}
				infOut[k] = append(infOut[k], entry)
			}
		}
		if action != "" && (strings.HasPrefix(k, "res:") || strings.HasPrefix(k, "crd:")) {
			if meta, ok := s.base[k][action]; ok {
				if baseOut == nil {
					baseOut = map[string]resourceBaselineMeta{}
				}
				baseOut[k] = meta
			}
		}
	}
	return out, infOut, baseOut, true
}

func (s *stubSharedValkeyMirror) DroppedWrites() int64 { return 0 }
func (s *stubSharedValkeyMirror) Close()               {}

func TestEntityGraphMultiReplicaDistributedMirror(t *testing.T) {
	shared := newStubSharedValkeyMirror()
	newPod := func() *Server {
		pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "account_history.cedar", "shared_destination.cedar")
		srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
		srv.entityGraph.mirror = shared
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}

	podA := newPod()
	podB := newPod()
	podC := newPod()

	// Cross-pod causal lineage: Pod A sees email_change, Pod B sees mfa_swap, Pod C sees payout -> HELD!
	runHTTPFlow(t, podA, http.MethodPost, "/api/account/email",
		map[string]string{"cookie": "sid=r1", "x-user-id": "cross-pod-victim"}, nil, http.StatusOK)
	time.Sleep(2 * time.Millisecond)
	runHTTPFlow(t, podB, http.MethodPost, "/api/account/mfa",
		map[string]string{"cookie": "sid=r1", "x-user-id": "cross-pod-victim"}, nil, http.StatusOK)
	time.Sleep(2 * time.Millisecond)
	rcLineage, _, decLineage := runHTTPFlow(t, podC, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=r1", "x-user-id": "cross-pod-victim", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"UNIQUE-IBAN-1"}}`), http.StatusOK)
	assert.True(t, rcLineage.EntityHold)
	assert.Contains(t, rcLineage.EntityHoldReason, "Email and MFA changed in sequence")
	assert.Equal(t, HTTPActionImmediate, decLineage.Action)

	// Cross-pod shared destination fan-in: Pod A sees u1, Pod B sees u2, Pod C sees u3 -> HELD!
	mule := []byte(`{"payout":{"iban":"CROSS-POD-MULE-IBAN"}}`)
	rc1, _, dec1 := runHTTPFlow(t, podA, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=m1", "x-user-id": "u1", "content-type": "application/json"}, mule, http.StatusOK)
	assert.False(t, rc1.EntityHold)
	assert.Equal(t, HTTPActionContinue, dec1.Action)

	rc2, _, dec2 := runHTTPFlow(t, podB, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=m2", "x-user-id": "u2", "content-type": "application/json"}, mule, http.StatusOK)
	assert.False(t, rc2.EntityHold)
	assert.Equal(t, HTTPActionContinue, dec2.Action)

	rc3, _, dec3 := runHTTPFlow(t, podC, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=m3", "x-user-id": "u3", "content-type": "application/json"}, mule, http.StatusOK)
	assert.True(t, rc3.EntityHold)
	assert.Contains(t, rc3.EntityHoldReason, "At least three accounts used the same payout destination")
	assert.Equal(t, HTTPActionImmediate, dec3.Action)
}

func TestEntityGraphDegradedValkeyFailsOpenWithBackoff(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "account_history.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge, RedisAddr: "127.0.0.1:1"})
	defer func() { _ = srv.Close() }()
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))

	// Even with an unreachable Valkey endpoint, local L1 shards continue evaluating fast and accurately.
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/email",
		map[string]string{"cookie": "sid=d1", "x-user-id": "degraded-user"}, nil, http.StatusOK)
	runHTTPFlow(t, srv, http.MethodPost, "/api/account/mfa",
		map[string]string{"cookie": "sid=d1", "x-user-id": "degraded-user"}, nil, http.StatusOK)
	rc, _, dec := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=d1", "x-user-id": "degraded-user", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"DE-FAIL-OPEN"}}`), http.StatusOK)
	assert.True(t, rc.EntityHold)
	assert.Equal(t, HTTPActionImmediate, dec.Action)
	assert.Positive(t, srv.redis.ErrorCount())
}

func TestEntityGraphOutOfOrderCommitAndEncodedSlashProtection(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "registry_publish_hardened.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv.Close() }()

	// Encoded %2F inside {pkg} must still match protected template /api/packages/{pkg}/publish.
	rcEnc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/%40scope%2Fpkg/publish",
		map[string]string{"cookie": "sid=enc1", "content-type": "application/json"}, false)
	assert.True(t, rcEnc.IsProtected, "percent-encoded slash inside {pkg} must not bypass protected write")
	require.NotNil(t, rcEnc.EntityRoute)
	assert.Equal(t, "package_publish", rcEnc.EntityRoute.action)

	// Out-of-order response commit: newer fast request commits before older slow request;
	// records must stay sorted by tsMs so expired older records are pruned accurately.
	now := time.Unix(1_700_000_500, 0)
	srv.entityGraph.now = func() time.Time { return now }
	acc := srv.pseudonymizeEntity("account", "oop-user")
	srv.entityGraph.RecordConfirmed(&EntityEvent{Action: "mfa_swap", Account: acc, TimestampMs: now.Add(-10 * time.Second).UnixMilli()})
	srv.entityGraph.RecordConfirmed(&EntityEvent{Action: "email_change", Account: acc, TimestampMs: now.Add(-500 * time.Second).UnixMilli()})
	// Advance clock by 200s -> email_change (-700s) is expired (>600s), mfa_swap (-210s) still valid.
	now = now.Add(200 * time.Second)
	sh := &srv.entityGraph.shards[entityShardIdx("acc:"+acc)]
	sh.mu.Lock()
	recs, _ := srv.entityGraph.prunedNodeInShardLocked(sh, "acc:"+acc, now.UnixMilli()-srv.entityGraph.windowMs, now.UnixMilli())
	sh.mu.Unlock()
	require.Len(t, recs, 1)
	assert.Equal(t, "mfa_swap", recs[0].action)
	assert.Equal(t, int64(1), srv.entityGraph.recordCount())
}

func TestEntityGraphUnknownKeyAndUnverifiedEnforcementRejected(t *testing.T) {
	tmpDir := t.TempDir()
	badKeyPol := `
name: typo-test
session:
  cookie_name: sid
routing:
  tracked_actions:
    - { method: POST, path: /api/a, action: act_a }
entity_graph:
  enabled: true
  hold_acton: block
`
	p := filepath.Join(tmpDir, "typo.yaml")
	require.NoError(t, os.WriteFile(p, []byte(badKeyPol), 0o600))
	_, err := LoadPolicy(p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown field")

	// Enforcing Cedar hold with trusted_ingress=false must fail validation.
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	pol.EntityGraph.TrustedIngress = false
	err = pol.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trusted_ingress")

	// Under enforcing hold_action, EVERY protected_writes route must have an effective extract.account
	// (a second protected route omitting extract must not silently escape enforcement).
	polMissingExtract := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	polMissingExtract.Routing.ProtectedWrites = append(polMissingExtract.Routing.ProtectedWrites, ProtectedWriteSpec{
		Method: http.MethodPost,
		Path:   "/api/unconfigured-write",
		Action: "payout_update",
	})
	err = polMissingExtract.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires an effective extract.account")

	// Under enforcing hold_action, client-controlled account sources (json/query/path_segment) must be rejected.
	polClientAcc := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	polClientAcc.Routing.ProtectedWrites[0].Extract.Account = &EntityExtractor{From: "json", Path: "user_id"}
	err = polClientAcc.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "client-controlled")

	// Typos under routing.*[].extract must be rejected at load time.
	typoExtract := `
name: typo-extract
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      extract:
        account: { from: header, name: x-user-id }
        unknown_dest_key: { from: json, path: iban }
`
	require.NoError(t, os.WriteFile(p, []byte(typoExtract), 0o600))
	_, err = LoadPolicy(p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown field")

	typoExclusivity := `
name: typo-excl
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      extract:
        account: { from: header, name: x-user-id }
        destination: { from: json, path: iban, unknown_excl_key: exclusive }
`
	require.NoError(t, os.WriteFile(p, []byte(typoExclusivity), 0o600))
	_, err = LoadPolicy(p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown field")
}

func TestEntityGraphFailClosedOnExtractionAmbiguityAndCedarError(t *testing.T) {
	reqForm := false
	pol := &PolicySubset{Name: "fail-closed-test"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "entity-graph-test-salt-at-least-thirty-two-bytes-0009"
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{
			Method:            http.MethodPost,
			Path:              "/api/transfer",
			Action:            "payout_update",
			RequireFormRender: &reqForm,
			Extract: &EntityExtractSpec{
				Account:     &EntityExtractor{From: "header", Name: "x-user-id"},
				Destination: &EntityExtractor{From: "query", Name: "dest", Exclusivity: EntityExclusivityExclusive},
			},
		},
		{
			Method:            http.MethodPost,
			Path:              "/api/form-payout",
			Action:            "payout_update",
			RequireFormRender: &reqForm,
			Extract: &EntityExtractSpec{
				Account:     &EntityExtractor{From: "header", Name: "x-user-id"},
				Destination: &EntityExtractor{From: "json", Path: "dest", Exclusivity: EntityExclusivityExclusive},
			},
		},
	}
	pol.EntityGraph = EntityGraphConfig{
		Enabled:        true,
		WindowSeconds:  600,
		HoldAction:     EntityHoldBlock,
		HoldStatus:     http.StatusForbidden,
		TrustedIngress: true,
	}
	require.NoError(t, pol.EntityGraph.AddInlineCedarPolicy("shared_destination.cedar", loadImpactCedar(t, "shared_destination.cedar")))
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv.Close() }()

	// 1. Missing required account header on an enforcing protected write must fail closed
	//    while recording entity_graph_missing_account (not entity_graph_eval_errors).
	rcNoAcc, hdrNoAcc, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/transfer?dest=safe",
		map[string]string{"cookie": "sid=q0"}, nil, http.StatusOK)
	assert.True(t, rcNoAcc.EntityHold)
	assert.Contains(t, rcNoAcc.EntityHoldReason, "missing required account")
	assert.Equal(t, HTTPActionImmediate, hdrNoAcc.Action)
	assert.Equal(t, http.StatusForbidden, hdrNoAcc.Immediate.StatusCode)
	assert.Equal(t, int64(1), srv.stats.EntityGraphMissingAccount.Load())
	assert.Equal(t, int64(0), srv.stats.EntityGraphEvalErrors.Load())

	// 1b. Missing account combined with a genuine extraction error (duplicate query param)
	//     must still surface the extraction error and increment entity_graph_eval_errors.
	rcNoAccDup, hdrNoAccDup, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/transfer?dest=safe&dest=victim",
		map[string]string{"cookie": "sid=q0b"}, nil, http.StatusOK)
	assert.True(t, rcNoAccDup.EntityHold)
	assert.Contains(t, rcNoAccDup.EntityHoldReason, "duplicate query parameter")
	assert.Equal(t, HTTPActionImmediate, hdrNoAccDup.Action)
	assert.Equal(t, http.StatusForbidden, hdrNoAccDup.Immediate.StatusCode)
	assert.Equal(t, int64(1), srv.stats.EntityGraphMissingAccount.Load())
	assert.Equal(t, int64(1), srv.stats.EntityGraphEvalErrors.Load())

	// 2. Duplicate query parameter (?dest=safe&dest=victim) must fail closed on enforcing block route.
	rcDup, hdrDup, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/transfer?dest=safe&dest=victim",
		map[string]string{"cookie": "sid=q1", "x-user-id": "alice"}, nil, http.StatusOK)
	assert.True(t, rcDup.EntityHold)
	assert.Contains(t, rcDup.EntityHoldReason, "duplicate query parameter")
	assert.Equal(t, HTTPActionImmediate, hdrDup.Action)
	assert.Equal(t, http.StatusForbidden, hdrDup.Immediate.StatusCode)
	assert.Equal(t, int64(2), srv.stats.EntityGraphEvalErrors.Load())

	// 2. Repeated form key (dest=safe&dest=victim -> []string) must fail closed.
	rcForm, _, bodyForm := runHTTPFlow(t, srv, http.MethodPost, "/api/form-payout",
		map[string]string{"cookie": "sid=f1", "x-user-id": "alice", "content-type": "application/x-www-form-urlencoded"},
		[]byte("dest=safe&dest=victim"), http.StatusOK)
	assert.True(t, rcForm.EntityHold)
	assert.Contains(t, rcForm.EntityHoldReason, "ambiguous or non-scalar")
	assert.Equal(t, HTTPActionImmediate, bodyForm.Action)

	// 3. Unparseable JSON body must fail closed.
	rcBadJSON, _, bodyBadJSON := runHTTPFlow(t, srv, http.MethodPost, "/api/form-payout",
		map[string]string{"cookie": "sid=j1", "x-user-id": "alice", "content-type": "application/json"},
		[]byte("{not-json"), http.StatusOK)
	assert.True(t, rcBadJSON.EntityHold)
	assert.Contains(t, rcBadJSON.EntityHoldReason, "unparseable request body")
	assert.Equal(t, HTTPActionImmediate, bodyBadJSON.Action)

	// 3b. Duplicate JSON keys (top-level or nested) fail closed with 422 before reaching upstream.
	_, _, bodyDupJSON := runHTTPFlow(t, srv, http.MethodPost, "/api/form-payout",
		map[string]string{"cookie": "sid=j2", "x-user-id": "alice", "content-type": "application/json"},
		[]byte(`{"dest":"safe","dest":"victim"}`), http.StatusOK)
	require.Equal(t, HTTPActionImmediate, bodyDupJSON.Action)
	assert.Equal(t, http.StatusUnprocessableEntity, bodyDupJSON.Immediate.StatusCode)

	// Nested duplicate JSON key, depth limit, and empty-array preservation in parseInspectableBody.
	nestedDup := parseInspectableBody("application/json", []byte(`{"payout":{"iban":"A","iban":"B"}}`))
	assert.False(t, nestedDup.parsed)
	assert.True(t, nestedDup.duplicateKey)

	deep := strings.Repeat(`{"a":`, 35) + `1` + strings.Repeat(`}`, 35)
	deepRes := parseInspectableBody("application/json", []byte(deep))
	assert.False(t, deepRes.parsed)
	assert.True(t, deepRes.tooDeep)

	emptyArrRes := parseInspectableBody("application/json", []byte(`{"tags":[],"nested":{"items":[]}}`))
	require.True(t, emptyArrRes.parsed)
	remarshaled, err := json.Marshal(emptyArrRes.fields)
	require.NoError(t, err)
	assert.JSONEq(t, `{"tags":[],"nested":{"items":[]}}`, string(remarshaled))

	// 4. Cedar runtime evaluation error fails closed by default (fail_open_on_error: false),
	//    and fails open only when explicitly configured (fail_open_on_error: true).
	badCedar := []byte(`permit (principal == Service::"guard", action == Action::"hold", resource is Transaction) when { context.missing_attr == "x" };`)
	polErr := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	polErr.EntityGraph.compiledCedar = nil
	require.NoError(t, polErr.EntityGraph.AddInlineCedarPolicy("broken.cedar", badCedar))
	srvClosed := NewServer(polErr, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srvClosed.Close() }()
	rcErr, _, decErr := runHTTPFlow(t, srvClosed, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=e1", "x-user-id": "alice", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"DE-ERR"}}`), http.StatusOK)
	assert.True(t, rcErr.EntityHold)
	assert.Equal(t, "cedar_evaluation_error", rcErr.EntityHoldReason)
	assert.Equal(t, HTTPActionImmediate, decErr.Action)
	assert.Positive(t, srvClosed.stats.EntityGraphEvalErrors.Load())

	polOpen := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	polOpen.EntityGraph.compiledCedar = nil
	polOpen.EntityGraph.FailOpenOnError = true
	require.NoError(t, polOpen.EntityGraph.AddInlineCedarPolicy("broken.cedar", badCedar))
	srvOpen := NewServer(polOpen, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srvOpen.Close() }()
	rcOpen, _, decOpen := runHTTPFlow(t, srvOpen, http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=e2", "x-user-id": "alice", "content-type": "application/json"},
		[]byte(`{"payout":{"iban":"DE-OPEN"}}`), http.StatusOK)
	assert.False(t, rcOpen.EntityHold)
	assert.Equal(t, HTTPActionContinue, decOpen.Action)
	assert.Positive(t, srvOpen.stats.EntityGraphEvalErrors.Load())
}

func TestEntityGraphConcurrentBurstInflightReservationAndRollback(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	defer func() { _ = srv.Close() }()

	mule := []byte(`{"payout":{"iban":"BURST-MULE-IBAN"}}`)

	// Simulate 3 concurrent in-flight writes before ANY upstream 2xx returns:
	// u1 & u2 enter upstream (reserved in-flight), u3 arrives concurrently -> sees accounts=3 -> HELD!
	rc1, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=b1", "x-user-id": "u1", "content-type": "application/json"}, false)
	dec1 := srv.EvaluateHTTPBody(rc1, mule, false)
	require.Equal(t, HTTPActionContinue, dec1.Action)

	rc2, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=b2", "x-user-id": "u2", "content-type": "application/json"}, false)
	dec2 := srv.EvaluateHTTPBody(rc2, mule, false)
	require.Equal(t, HTTPActionContinue, dec2.Action)

	rc3, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=b3", "x-user-id": "u3", "content-type": "application/json"}, false)
	dec3 := srv.EvaluateHTTPBody(rc3, mule, false)
	assert.True(t, rc3.EntityHold, "3rd concurrent in-flight account must be held before prior 2xx commits")
	assert.Equal(t, HTTPActionImmediate, dec3.Action)

	// Upstream rejects u1 with 403 -> u1's in-flight reservation MUST roll back, so u4 now sees only u2 + u4 = 2!
	_ = srv.EvaluateHTTPResponseHeaders(rc1, http.StatusForbidden)
	rc4, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout",
		map[string]string{"cookie": "sid=b4", "x-user-id": "u4", "content-type": "application/json"}, false)
	dec4 := srv.EvaluateHTTPBody(rc4, mule, false)
	assert.False(t, rc4.EntityHold, "rolled-back 403 reservation must not poison subsequent writes")
	assert.Equal(t, HTTPActionContinue, dec4.Action)

	// Confirm u2 and u4 with 200 -> recordCount gauge tracks confirmed records.
	_ = srv.EvaluateHTTPResponseHeaders(rc2, http.StatusOK)
	_ = srv.EvaluateHTTPResponseHeaders(rc4, http.StatusOK)
	assert.Positive(t, srv.entityGraph.recordCount())
}

func TestEntityGraphEvictionMetricCountsCapacityOnlyNotTTLPrune(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldObserve, "shared_destination.cedar")
	pol.EntityGraph.MaxEntities = 100 // 1-2 nodes per shard across 64 shards
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	defer func() { _ = srv.Close() }()

	now := time.Unix(1_700_000_000, 0)
	srv.entityGraph.now = func() time.Time { return now }

	// 1. TTL-prune removal MUST NOT increment evictionCount().
	acc := srv.pseudonymizeEntity("account", "ttl-user")
	srv.entityGraph.RecordConfirmed(&EntityEvent{Action: "email_change", Account: acc, TimestampMs: now.UnixMilli()})
	now = now.Add(700 * time.Second)
	sh := &srv.entityGraph.shards[entityShardIdx("acc:"+acc)]
	sh.mu.Lock()
	_, _ = srv.entityGraph.prunedNodeInShardLocked(sh, "acc:"+acc, now.UnixMilli()-srv.entityGraph.windowMs, now.UnixMilli())
	sh.mu.Unlock()
	assert.Equal(t, int64(0), srv.entityGraph.evictionCount(), "TTL expiry removal must not be counted as capacity eviction")
	assert.Equal(t, int64(0), srv.entityGraph.recordCount())

	// 2. Inserting >MaxEntities active confirmed nodes MUST trigger capacity evictions.
	for i := range 250 {
		u := srv.pseudonymizeEntity("account", "cap-user-"+strconv.Itoa(i))
		srv.entityGraph.RecordConfirmed(&EntityEvent{Action: "email_change", Account: u, TimestampMs: now.UnixMilli()})
	}
	assert.Positive(t, srv.entityGraph.evictionCount(), "overflowing per-shard LRU capacity must increment eviction counter")

	// 3. Overflowing capacity with in-flight-only nodes (no confirmed records) MUST also count
	//    as capacity evictions, while TTL pruning an expired in-flight-only node MUST NOT.
	srvInflight := NewServer(pol, nil, Options{Mode: ModeObserve})
	defer func() { _ = srvInflight.Close() }()
	nowInflight := time.Unix(1_700_000_000, 0)
	srvInflight.entityGraph.now = func() time.Time { return nowInflight }

	ttlEv := &EntityEvent{
		Action:               "payout_update",
		IsProtected:          true,
		Account:              srvInflight.pseudonymizeEntity("account", "inflight-ttl-user"),
		Destination:          srvInflight.pseudonymizeEntity("destination", "inflight-ttl-dst"),
		DestinationExclusive: true,
		TimestampMs:          nowInflight.UnixMilli(),
	}
	_, _, err := srvInflight.entityGraph.EvaluateHold(ttlEv)
	require.NoError(t, err)
	nowInflight = nowInflight.Add(60 * time.Second) // exceeds inflightReservationTTL (30s)
	shInf := &srvInflight.entityGraph.shards[entityShardIdx("acc:"+ttlEv.Account)]
	shInf.mu.Lock()
	_, _ = srvInflight.entityGraph.prunedNodeInShardLocked(shInf, "acc:"+ttlEv.Account, nowInflight.UnixMilli()-srvInflight.entityGraph.windowMs, nowInflight.UnixMilli())
	shInf.mu.Unlock()
	assert.Equal(t, int64(0), srvInflight.entityGraph.evictionCount(), "TTL expiry of in-flight-only node must not count as capacity eviction")

	for i := range 250 {
		ev := &EntityEvent{
			Action:               "payout_update",
			IsProtected:          true,
			Account:              srvInflight.pseudonymizeEntity("account", "inflight-cap-user-"+strconv.Itoa(i)),
			Destination:          srvInflight.pseudonymizeEntity("destination", "inflight-cap-dst-"+strconv.Itoa(i)),
			DestinationExclusive: true,
			TimestampMs:          nowInflight.UnixMilli(),
		}
		_, _, err := srvInflight.entityGraph.EvaluateHold(ev)
		require.NoError(t, err)
	}
	assert.Positive(t, srvInflight.entityGraph.evictionCount(), "overflowing per-shard LRU capacity with in-flight-only nodes must increment eviction counter")
}

func TestEntityGraphConcurrent64ShardsStress(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldObserve, "account_history.cedar", "shared_destination.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	defer func() { _ = srv.Close() }()

	var wg sync.WaitGroup
	var holds atomic.Int64
	for g := range 16 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 25 {
				uid := "user-" + strconv.Itoa(worker) + "-" + strconv.Itoa(i%4)
				dst := `{"payout":{"iban":"IBAN-` + strconv.Itoa(i%5) + `"}}`
				rc, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/payout",
					map[string]string{"cookie": "sid=" + uid, "x-user-id": uid, "content-type": "application/json"},
					[]byte(dst), http.StatusOK)
				if rc.EntityHold {
					holds.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	assert.Positive(t, holds.Load())
	assert.Positive(t, srv.entityGraph.nodeCount())
}

func BenchmarkEntityGraphEvaluateHold(b *testing.B) {
	pol := newEntityGraphTestPolicy(&testing.T{}, EntityHoldObserve, "account_history.cedar", "shared_destination.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	defer func() { _ = srv.Close() }()

	ev := &EntityEvent{
		Action:               "payout_update",
		IsProtected:          true,
		Account:              srv.pseudonymizeEntity("account", "bench-user"),
		Session:              "bench-sess",
		Destination:          srv.pseudonymizeEntity("destination", "DE89370400440532013000"),
		DestinationExclusive: true,
		TransactionID:        "tx-bench",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ev.TimestampMs = 0
		_, _, err := srv.entityGraph.EvaluateHold(ev)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEntityGraphParallel64Shards(b *testing.B) {
	pol := newEntityGraphTestPolicy(&testing.T{}, EntityHoldObserve, "account_history.cedar", "shared_destination.cedar")
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	defer func() { _ = srv.Close() }()

	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := seq.Add(1)
			uid := "u-" + strconv.FormatUint(n%1024, 10)
			dst := "d-" + strconv.FormatUint(n%256, 10)
			ev := &EntityEvent{
				Action:               "payout_update",
				IsProtected:          true,
				Account:              srv.pseudonymizeEntity("account", uid),
				Session:              "s-" + strconv.FormatUint(n%1024, 10),
				Destination:          srv.pseudonymizeEntity("destination", dst),
				DestinationExclusive: true,
				TransactionID:        "tx-" + strconv.FormatUint(n, 10),
			}
			_, _, err := srv.entityGraph.EvaluateHold(ev)
			if err != nil {
				b.Error(err)
				return
			}
			srv.entityGraph.RecordConfirmed(ev)
		}
	})
}

func TestEntityGraphResourceOnlySessionCorrelation(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	cfg := EntityGraphConfig{
		Enabled:       true,
		WindowSeconds: 1800,
		MaxEntities:   1000,
		HoldAction:    EntityHoldObserve,
	}
	must.NoError(cfg.AddInlineCedarPolicy("shared_resource_sessions.cedar", loadImpactCedar(t, "shared_resource_sessions.cedar")))
	eg := newEntityGraphStore(cfg, nil, "", "")
	t.Cleanup(eg.Close)

	now := time.Now().UnixMilli()
	const sharedRes = "deadbeef0123456789abcdef"

	// Sessions 1 and 2 have NO Account (public unauthenticated form without email extraction),
	// yet RecordConfirmed must store res:<sharedRes> so session 3 triggers context.resource.sessions >= 3.
	for i, sess := range []string{"sess-1", "sess-2"} {
		ev := &EntityEvent{
			Action:      "submission_create",
			IsProtected: true,
			TimestampMs: now + int64(i*1000),
			Session:     sess,
			Resource:    sharedRes,
		}
		held, _, evalErr := eg.EvaluateHold(ev)
		must.NoError(evalErr)
		is.False(held)
		eg.RecordConfirmed(ev)
	}

	is.Equal(1, eg.nodeCount(), "resource-only protected writes must populate L1 graph nodes")
	is.Equal(int64(2), eg.recordCount(), "resource-only protected writes must retain per-session records")

	ev3 := &EntityEvent{
		Action:      "submission_create",
		IsProtected: true,
		TimestampMs: now + 2000,
		Session:     "sess-3",
		Resource:    sharedRes,
	}
	held, reason, evalErr := eg.EvaluateHold(ev3)
	must.NoError(evalErr)
	is.True(held, "3rd distinct session targeting same resource must satisfy context.resource.sessions >= 3")
	is.Contains(reason, "At least three distinct sessions submitted the same shared resource")
	eg.RecordConfirmed(ev3)
	is.True(ev3.GraphIndexed)
	is.Equal(int64(3), eg.recordCount())

	// Expired record (older than window cutoff) must leave GraphIndexed=false.
	evExpired := &EntityEvent{
		Action:      "submission_create",
		IsProtected: true,
		TimestampMs: now - 3600_000,
		Session:     "sess-expired",
		Resource:    sharedRes,
	}
	eg.RecordConfirmed(evExpired)
	is.False(evExpired.GraphIndexed, "expired record rejected by append must not set GraphIndexed")

	// Accountless non-protected tracked_actions (e.g. public GET) must NEVER write into res: prior history.
	eg.RecordConfirmed(&EntityEvent{
		Action:            "skills_enum",
		IsProtected:       false,
		AccountConfigured: false,
		TimestampMs:       now + 2500,
		Session:           "sess-anon-get",
		Resource:          "res-tracked-must-not-index",
	})
	is.Equal(1, eg.nodeCount(), "non-protected accountless tracked action must not write graph nodes")
	is.Equal(int64(3), eg.recordCount())

	// Events from routes that DO configure an account extractor must still be dropped when
	// extraction yields an empty account.
	eg.RecordConfirmed(&EntityEvent{
		Action:            "token_create",
		IsProtected:       true,
		AccountConfigured: true,
		TimestampMs:       now + 3000,
		Session:           "sess-4",
		Credential:        "crd-unassociated",
		Resource:          "res-missing-acct",
	})
	is.Equal(1, eg.nodeCount(), "account-configured route with missing account must not write nodes")
	is.Equal(int64(3), eg.recordCount())

	// Accountless protected write carrying both Resource and varying Credentials from the same
	// session must omit Credential from the stored resource record and never index crd:/dst:.
	for i, cred := range []string{"crd-ignored-1", "crd-ignored-2"} {
		evBoth := &EntityEvent{
			Action:      "submission_create",
			IsProtected: true,
			TimestampMs: now + 4000 + int64(i*100),
			Session:     "sess-3",
			Resource:    sharedRes,
			Credential:  cred,
			Destination: "dst-ignored",
		}
		_, _, evalErr := eg.EvaluateHold(evBoth)
		must.NoError(evalErr)
		eg.RecordConfirmed(evBoth)
	}
	is.Equal(1, eg.nodeCount(), "accountless protected write must only index res: key")
	is.Equal(int64(3), eg.recordCount(), "same session with varying ignored credentials must dedup")

	// Exclusive resources (`ResourceExclusive: true`) must NOT be indexed by the accountless
	// shared-resource path, even when IsProtected && !AccountConfigured.
	eg.RecordConfirmed(&EntityEvent{
		Action:            "submission_create",
		IsProtected:       true,
		AccountConfigured: false,
		TimestampMs:       now + 5000,
		Session:           "sess-excl",
		Resource:          "res-exclusive-must-skip",
		ResourceExclusive: true,
	})
	is.Equal(1, eg.nodeCount(), "exclusive resource must not be indexed by accountless shared-resource path")
	is.Equal(int64(3), eg.recordCount())

	// Audit-only stores with no Cedar policies skip accountless resource writes while preserving
	// account-bearing precursor persistence (important during rolling Cedar policy activation).
	auditOnly := newEntityGraphStore(EntityGraphConfig{
		Enabled:       true,
		WindowSeconds: 1800,
		MaxEntities:   1000,
		HoldAction:    EntityHoldObserve,
	}, nil, "", "")
	t.Cleanup(auditOnly.Close)
	auditOnly.RecordConfirmed(&EntityEvent{
		Action:      "submission_create",
		IsProtected: true,
		TimestampMs: now,
		Session:     "sess-audit",
		Resource:    sharedRes,
	})
	is.Zero(auditOnly.nodeCount())
	is.Zero(auditOnly.recordCount())
	auditOnly.RecordConfirmed(&EntityEvent{
		Action:      "email_change",
		TimestampMs: now,
		Account:     "acc-rolling-precursor",
		Session:     "sess-acct",
	})
	is.Equal(1, auditOnly.nodeCount(), "account-bearing precursor must still persist with no local Cedar rules")
	is.Equal(int64(1), auditOnly.recordCount())
}

func TestPackageRegistryPolicyEndToEndHoldHeaders(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol, err := LoadPolicy("../policies/package_registry.yaml")
	must.NoError(err)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })
	now := time.Unix(1_700_000_000, 0)
	srv.entityGraph.now = func() time.Time { return now }

	// 1. Authenticated token_create for maint-a on tok-new (201 Created).
	rcTok, hdrDec, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/tokens", map[string]string{
		"x-registry-account":    "maint-a",
		"x-registry-credential": "tok-new",
		"content-type":          "application/json",
	}, []byte(`{}`), http.StatusCreated)
	is.False(rcTok.EntityHold)
	is.Empty(hdrDec.HeaderMutation)
	now = now.Add(5 * time.Second)

	// 2. Unattested publish by maint-a with newly created tok-new MUST inject hold headers.
	rcUnattested, _, bodyDecUnattested := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "maint-a",
		"x-registry-credential": "tok-new",
		"idempotency-key":       "pub-unattested-1",
		"content-type":          "application/json",
	}, []byte(`{"package":"core-sdk","version":"1.0.0","artifact_digest":"sha256:aaa"}`), http.StatusCreated)
	is.True(rcUnattested.EntityHold)
	is.Equal("true", bodyDecUnattested.HeaderMutation["x-defense-entity-hold"])
	is.Contains(bodyDecUnattested.HeaderMutation["x-defense-entity-reason"], "SLSA")
	is.NotEmpty(bodyDecUnattested.HeaderMutation["x-defense-entity-tx"])
	is.True(rcUnattested.EntityEvent.GraphIndexed)
	now = now.Add(5 * time.Second)

	// 2b. Idempotent replay returning 202 Accepted from the registry API must NOT re-index
	//     in the rolling graph or inflate session counts even from a rotated session.
	now = now.Add(5 * time.Second)
	rcRetry, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "maint-a",
		"x-registry-credential": "tok-new",
		"idempotency-key":       "pub-unattested-1",
		"content-type":          "application/json",
		"user-agent":            "rotated-retry-client/2.0",
	}, []byte(`{"package":"core-sdk","version":"1.0.0","artifact_digest":"sha256:aaa"}`), http.StatusAccepted)
	must.NotNil(rcRetry.EntityEvent)
	is.False(rcRetry.EntityEvent.GraphIndexed, "202 Accepted idempotent replay must not re-index in the rolling graph")

	// 3. SLSA + trusted OIDC CI attested publish by maint-a on tok-new MUST NOT be held.
	rcAttested, _, bodyDecAttested := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "maint-a",
		"x-registry-credential": "tok-new",
		"idempotency-key":       "pub-attested-2",
		"x-slsa-verified":       "true",
		"x-ci-trusted":          "true",
		"content-type":          "application/json",
	}, []byte(`{"package":"core-sdk","version":"1.0.1","artifact_digest":"sha256:bbb"}`), http.StatusCreated)
	is.False(rcAttested.EntityHold)
	is.Empty(bodyDecAttested.HeaderMutation)
	now = now.Add(5 * time.Second)

	// 4. Second publisher (maint-b) reusing the same newly created tok-new MUST be held even with SLSA+CI.
	rcShared, _, bodyDecShared := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "maint-b",
		"x-registry-credential": "tok-new",
		"idempotency-key":       "pub-shared-3",
		"x-slsa-verified":       "true",
		"x-ci-trusted":          "true",
		"content-type":          "application/json",
	}, []byte(`{"package":"core-sdk","version":"1.0.2","artifact_digest":"sha256:ccc"}`), http.StatusCreated)
	is.True(rcShared.EntityHold)
	is.Equal("true", bodyDecShared.HeaderMutation["x-defense-entity-hold"])
	is.Contains(bodyDecShared.HeaderMutation["x-defense-entity-reason"], "Two publishers")

	// Verify entity_graph_audit records were emitted with pseudonymized entities (no raw IDs).
	logs := logBuf.String()
	is.Contains(logs, `"event":"entity_graph_audit"`)
	is.Contains(logs, `"defense.policy":"open-package-registry"`)
	is.NotContains(logs, "maint-a")
	is.NotContains(logs, "tok-new")
	is.NotContains(logs, "core-sdk")
}

func TestEntityGraphCanonicalNormalizers(t *testing.T) {
	is := assert.New(t)

	// 1. Lowercase collapses internal whitespace and folds case.
	is.Equal("manifold inc.", normalizeEntityValue("  Manifold \t\n Inc.  ", EntityNormalizeLowercase))

	// 2. AlnumUpper strips formatting separators and folds case, without collapsing punctuation-only strings to empty.
	is.Equal("DE89370400440532013000", normalizeEntityValue("de89-3704 0044.0532/0130_00", EntityNormalizeAlnumUpper))
	is.Equal("---", normalizeEntityValue("---", EntityNormalizeAlnumUpper))

	// 3. URL normalizer canonicalizes scheme/host/default-port/bare-root-slash/fragment and strips
	//    userinfo while preserving non-root path structure, raw query order, and encoded delimiters
	//    (%2F, %3F) so origins that distinguish `/report` vs `/report/` or query order never collide.
	u1 := normalizeEntityValue("HTTPS://GitHub.COM:443/Example-Org/Example-Repo?b=2&a=1#readme", EntityNormalizeURL)
	u2 := normalizeEntityValue("https://github.com/Example-Org/Example-Repo?b=2&a=1", EntityNormalizeURL)
	uRoot1 := normalizeEntityValue("HTTPS://GitHub.com:443/#top", EntityNormalizeURL)
	uRoot2 := normalizeEntityValue("github.com", EntityNormalizeURL)
	is.Equal("https://github.com/Example-Org/Example-Repo?b=2&a=1", u1)
	is.Equal(u2, u1)
	is.Equal("https://github.com", uRoot1)
	is.Equal(uRoot2, uRoot1)
	is.NotEqual(
		normalizeEntityValue("https://alice@git.example.com:443/org/repo", EntityNormalizeURL),
		normalizeEntityValue("https://bob@git.example.com:443/org/repo", EntityNormalizeURL),
		"distinct URL userinfo identities must remain distinct graph nodes",
	)
	is.Equal(
		"https://github.com/Example-Org/Example-Repo?",
		normalizeEntityValue("HTTPS://GitHub.COM:443/Example-Org/Example-Repo?#frag", EntityNormalizeURL),
	)
	is.NotEqual(
		normalizeEntityValue("/Report?ref=A", EntityNormalizeURL),
		normalizeEntityValue("/report?ref=a", EntityNormalizeURL),
	)
	is.NotEqual(
		normalizeEntityValue("https://github.com/report/", EntityNormalizeURL),
		normalizeEntityValue("https://github.com/report", EntityNormalizeURL),
	)
	is.NotEqual(
		normalizeEntityValue("https://github.com/search?a=1&b=2", EntityNormalizeURL),
		normalizeEntityValue("https://github.com/search?b=2&a=1", EntityNormalizeURL),
	)
	is.NotEqual(
		normalizeEntityValue("https://github.com/org/a%2Fb", EntityNormalizeURL),
		normalizeEntityValue("https://github.com/org/a/b", EntityNormalizeURL),
	)
	is.NotEqual(
		normalizeEntityValue("https://github.com/org/a%3Fb=c", EntityNormalizeURL),
		normalizeEntityValue("https://github.com/org/a?b=c", EntityNormalizeURL),
	)

	// 4. Domain normalizer handles emails, URLs, ports, and trailing dots, while stripping
	//    path/query/fragment BEFORE cutting `@` so `evil.com/x@victim.com` never lands on `victim.com`.
	is.Equal("example.com", normalizeEntityValue("ops@Example.Com.", EntityNormalizeDomain))
	is.Equal("example.com", normalizeEntityValue("https://Example.Com:8443/contact?x=1", EntityNormalizeDomain))
	is.Equal("evil.com", normalizeEntityValue("evil.com/x@victim.com", EntityNormalizeDomain))
	is.Equal("evil.com", normalizeEntityValue("evil.com?next=user@victim.com", EntityNormalizeDomain))
	is.Equal("evil.com", normalizeEntityValue("evil.com#user@victim.com", EntityNormalizeDomain))
	// Non-standard IPv4/IPv6 encodings collapse to canonical IP under registrable_domain without
	// altering legacy domain normalization keys.
	is.Equal("169.254.169.254", normalizeEntityValue("http://2852039166/latest/meta-data/", EntityNormalizeRegistrableDomain))
	is.Equal("169.254.169.254", normalizeEntityValue("http://0xa9fea9fe/latest/meta-data/", EntityNormalizeRegistrableDomain))
	is.Equal("169.254.169.254", normalizeEntityValue("http://[::ffff:a9fe:a9fe]/latest/", EntityNormalizeRegistrableDomain))
	is.Equal("169.254.169.254", normalizeEntityValue("http://0251.0376.0251.0376/latest/", EntityNormalizeRegistrableDomain))
	// Residual percent signs in non-IP hosts preserve fallback key rather than truncating at %.
	is.Equal("example.com%zz", normalizeEntityValue("example.com%zz", EntityNormalizeRegistrableDomain))
	// registrable_domain collapses randomized subdomains while preserving PSL multi-tenant suffixes.
	is.Equal("attacker-vps.net", normalizeEntityValue("https://acct1.attacker-vps.net/cb", EntityNormalizeRegistrableDomain))
	is.Equal("attacker-vps.net", normalizeEntityValue("https://acct2.attacker-vps.net/cb", EntityNormalizeRegistrableDomain))
	is.Equal("oastify.com", normalizeEntityValue("https://probe99.oastify.com/hit", EntityNormalizeRegistrableDomain))
	is.Equal("evil.co.uk", normalizeEntityValue("https://a.b.evil.co.uk/hook", EntityNormalizeRegistrableDomain))
	is.Equal("tenant1.github.io", normalizeEntityValue("https://tenant1.github.io/hook", EntityNormalizeRegistrableDomain))
	is.Equal("tenant2.github.io", normalizeEntityValue("https://tenant2.github.io/hook", EntityNormalizeRegistrableDomain))
	is.Equal("internal-meta", normalizeEntityValue("http://internal-meta:8090/latest/", EntityNormalizeRegistrableDomain))
	// Unicode IDN and Punycode spellings collapse to the same ASCII registrable domain.
	is.Equal("xn--bcher-kva.example", normalizeEntityValue("https://sub.bücher.example/cb", EntityNormalizeRegistrableDomain))
	is.Equal("xn--bcher-kva.example", normalizeEntityValue("https://other.xn--bcher-kva.example/cb", EntityNormalizeRegistrableDomain))
	// Malformed URL fallback must never pass path text into the PSL.
	is.Equal("https://example.com:bad/report.example.org", normalizeEntityValue("https://example.com:bad/report.example.org", EntityNormalizeRegistrableDomain))
	// Non-numeric ports and unmatched brackets preserve fallback keys; scheme-relative and query URLs parse host cleanly.
	is.Equal("api.example.com:not-a-port", normalizeEntityValue("api.example.com:not-a-port", EntityNormalizeRegistrableDomain))
	is.Equal("example.com", normalizeEntityValue("api.example.com?next=https://other.example/", EntityNormalizeRegistrableDomain))
	is.Equal("example.com", normalizeEntityValue("//sub.example.com/callback", EntityNormalizeRegistrableDomain))
	// Deprecated IPv4-compatible IPv6 [::2] must not merge with 0.0.0.2 in graph fan-in.
	is.Equal("::2", normalizeEntityValue("http://[::2]/cb", EntityNormalizeRegistrableDomain))

	// 5. Valkey writeWorker failure with lease schedules non-blocking release retry and shuts down race-free.
	pol := newEntityGraphTestPolicy(t, EntityHoldObserve, "shared_destination.cedar")
	pol.Session.HashSalt = "entity-graph-test-salt-at-least-thirty-two-bytes-0199"
	unreachSrv := NewServer(pol, nil, Options{
		Mode:      ModeObserve,
		RedisAddr: "127.0.0.1:1",
	})
	vm, ok := unreachSrv.entityGraph.mirror.(*valkeyEntityGraphMirror)
	require.True(t, ok)
	vm.EnqueueWrite(
		[]string{"dst:abc"},
		entityGraphRecord{tsMs: time.Now().UnixMilli(), action: "payout_update", account: "a1", isProtected: true, provenanceKnown: true},
		"",
		"",
		time.Now().UnixMilli()-60_000,
		time.Minute,
		[]string{"dst:abc"},
		"pod1:1|1|13:payout_update|a1|s1||0|0",
	)
	require.Eventually(t, func() bool {
		return vm.DroppedWrites() >= 1
	}, 2*time.Second, 10*time.Millisecond)
	_ = unreachSrv.Close()
}

func TestEntityGraphPerRuleActionCeilingAndHeaderStripping(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// Invalid @action values or @action on forbid rules fail at compile time.
	_, err := CompileCedarPolicy("bad-act.cedar", []byte(`
		@action("drop")
		permit(principal, action == Action::"hold", resource);
	`))
	must.ErrorContains(err, "invalid @action")

	_, err = CompileCedarPolicy("forbid-act.cedar", []byte(`
		@action("header")
		forbid(principal, action == Action::"hold", resource);
	`))
	must.ErrorContains(err, "only supported on permit rules")

	// Load production www policy and activate entity_graph.hold_action = shadow (matching dev override).
	pol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "entity-graph-test-salt-at-least-thirty-two-bytes-0099"
	pol.EntityGraph.HoldAction = EntityHoldShadow
	must.NoError(pol.Validate())

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 3 distinct sessions spray 3 DIFFERENT form actions (form_demo, form_contact, form_tum) with
	// differently cased/spaced "Manifold Inc." -> cross-action allSessions + lowercase normalizer
	// matches shared_resource_sessions.cedar on the 3rd write and caps action to @action("observe")
	// (recording telemetry/metrics without injecting headers, shadowing, or blocking clean leads).
	forms := []struct {
		path    string
		session string
		company string
	}{
		{"/api/forms/demo", "s-demo", "Manifold  Inc."},
		{"/api/forms/contact", "s-contact", "manifold inc."},
		{"/api/forms/tum", "s-tum", "  MANIFOLD INC. "},
	}
	for i, tc := range forms {
		rcRender, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/bookdemo", map[string]string{
			"cookie": "hubspotutk=" + tc.session,
		}, true)
		_ = srv.EvaluateHTTPResponseHeaders(rcRender, http.StatusOK)

		rc, _, bodyDec := runHTTPFlow(t, srv, http.MethodPost, tc.path, map[string]string{
			"cookie":       "hubspotutk=" + tc.session,
			"content-type": "application/json",
		}, []byte(`{"company":"`+tc.company+`"}`), http.StatusOK)
		if i < 2 {
			is.False(rc.EntityHold, "form %d must not hold yet", i+1)
			is.Empty(bodyDec.HeaderMutation)
		} else {
			is.True(rc.EntityHold, "3rd cross-action session must trigger shared_resource_sessions.cedar")
			is.Equal(EntityHoldObserve, rc.EntityHoldAction, "@action(\"observe\") must cap under hold_action: shadow")
			is.Equal(HTTPActionContinue, bodyDec.Action, "observe hold must forward cleanly to upstream")
			is.Empty(bodyDec.HeaderMutation)
			is.False(rc.EntityHoldBlocked)
		}
	}

	// Authenticated policy with hold_action: shadow + @action("header") rule:
	// 1) Strips spoofed x-guard-entity-* headers even though policy hold_action is "shadow".
	// 2) Injects x-guard-entity-hold: true on normal EndOfStream requests.
	// 3) On HTTP/2 RequestTrailers (!allowHeaderMutation), falls back to shadowWriteResponse (200 OK)
	//    under ModeShadow instead of escalating to HTTP 403, or degrades to observe when fail_open_on_error=true.
	authHdrPol := newEntityGraphTestPolicy(t, EntityHoldShadow, "shared_destination.cedar")
	must.NoError(authHdrPol.EntityGraph.AddInlineCedarPolicy("adv-hdr.cedar", []byte(`
		@reason("Per-rule header tag")
		@action("header")
		permit(principal, action == Action::"hold", resource) when { context.mutation == "payout_update" };
	`)))
	authHdrSrv := NewServer(authHdrPol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = authHdrSrv.Close() })

	_, staticDec := authHdrSrv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", map[string]string{
		"x-guard-entity-hold": "true",
	}, true)
	is.Subset(staticDec.RemoveHeaders, []string{"x-guard-entity-hold", "x-guard-entity-reason", "x-guard-entity-tx"})

	rcHdrHold, hdrDecHold, bodyDecHold := runHTTPFlow(t, authHdrSrv, http.MethodPost, "/api/payout", map[string]string{
		"cookie":              "sid=h1",
		"x-user-id":           "u-hdr-1",
		"x-guard-entity-hold": "spoofed",
		"content-type":        "application/json",
	}, []byte(`{"payout":{"iban":"DE-HDR-1"}}`), http.StatusOK)
	is.Subset(hdrDecHold.RemoveHeaders, []string{"x-guard-entity-hold", "x-guard-entity-reason", "x-guard-entity-tx"})
	is.True(rcHdrHold.EntityHold)
	is.Equal(EntityHoldHeader, rcHdrHold.EntityHoldAction)
	is.Equal("true", bodyDecHold.HeaderMutation["x-guard-entity-hold"])

	trlStream := newEntityMockStream([]*extprocv3.ProcessingRequest{
		makeEntityHeadersReq(http.MethodPost, "/api/payout", map[string]string{
			"cookie": "sid=h2", "x-user-id": "u-hdr-2", "content-type": "application/json",
		}, false),
		{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        []byte(`{"payout":{"iban":"DE-HDR-2"}}`),
					EndOfStream: false,
				},
			},
		},
		{
			Request: &extprocv3.ProcessingRequest_RequestTrailers{
				RequestTrailers: &extprocv3.HttpTrailers{},
			},
		},
	})
	must.NoError(authHdrSrv.Process(trlStream))
	must.Len(trlStream.sent, 3)
	must.NotNil(trlStream.sent[2].GetImmediateResponse())
	is.Equal(int32(http.StatusOK), int32(trlStream.sent[2].GetImmediateResponse().GetStatus().GetCode()),
		"HTTP/2 trailer fallback under ModeShadow + hold_action: shadow must use shadow sink (200), not 403")
	is.Contains(string(trlStream.sent[2].GetImmediateResponse().GetBody()), "SHD-")

	authFailOpenPol := *authHdrPol
	authFailOpenPol.EntityGraph.FailOpenOnError = true
	authFailOpenSrv := NewServer(&authFailOpenPol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = authFailOpenSrv.Close() })
	foStream := newEntityMockStream([]*extprocv3.ProcessingRequest{
		makeEntityHeadersReq(http.MethodPost, "/api/payout", map[string]string{
			"cookie": "sid=h3", "x-user-id": "u-hdr-3", "content-type": "application/json",
		}, false),
		{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        []byte(`{"payout":{"iban":"DE-HDR-3"}}`),
					EndOfStream: false,
				},
			},
		},
		{
			Request: &extprocv3.ProcessingRequest_RequestTrailers{
				RequestTrailers: &extprocv3.HttpTrailers{},
			},
		},
		makeRespHeadersReq(http.StatusOK),
	})
	must.NoError(authFailOpenSrv.Process(foStream))
	must.Len(foStream.sent, 4)
	is.Nil(foStream.sent[2].GetImmediateResponse(), "fail_open_on_error=true must degrade trailer header holds to observe")

	// Extractor-free protected write (/api/careers) from a recon-tainted session (tested in ModeChallenge
	// so ShadowRouterStage does not pre-empt EntityGraphStage) MUST still evaluate recon_tainted_mutation.cedar!
	chalSrv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = chalSrv.Close() })
	rcCareersRender, _ := chalSrv.EvaluateHTTPHeaders(http.MethodGet, "/careers", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "hubspotutk=recon-applicant",
	}, true)
	_ = chalSrv.EvaluateHTTPResponseHeaders(rcCareersRender, http.StatusOK)
	_, _ = chalSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "hubspotutk=recon-applicant",
		"user-agent":               "nuclei/3.2",
	}, true)
	rcCareers, _ := chalSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/careers", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "hubspotutk=recon-applicant",
		"content-type":             "application/json",
	}, false)
	decCareers := chalSrv.EvaluateHTTPBody(rcCareers, []byte(`{"resume":"https://evil.example/cv.pdf"}`), false)
	is.Equal(HTTPActionImmediate, decCareers.Action, "extractor-free protected write from recon-tainted session must be held")
	is.True(rcCareers.EntityHold)
	is.Contains(rcCareers.EntityHoldReason, "recon-tainted session")
}

func TestEntityGraphMultiReplicaConcurrentInflightBurst(t *testing.T) {
	is := assert.New(t)
	shared := newStubSharedValkeyMirror()
	newPod := func() *Server {
		pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
		srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
		srv.entityGraph.mirror = shared
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}

	podA := newPod()
	podB := newPod()
	podC := newPod()
	payload := []byte(`{"payout":{"iban":"CONCURRENT-BURST-IBAN"}}`)

	// Pod A and Pod B both buffer request bodies BEFORE either upstream responds (zero confirmed records!).
	rcA, _ := podA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=sA", "x-user-id": "burst-u1", "content-type": "application/json",
	}, false)
	decA := podA.EvaluateHTTPBody(rcA, payload, false)
	is.Equal(HTTPActionContinue, decA.Action)
	is.False(rcA.EntityHold)

	rcB, _ := podB.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=sB", "x-user-id": "burst-u2", "content-type": "application/json",
	}, false)
	decB := podB.EvaluateHTTPBody(rcB, payload, false)
	is.Equal(HTTPActionContinue, decB.Action)
	is.False(rcB.EntityHold)

	// Pod C arrives while Pod A and Pod B are STILL in-flight upstream -> Valkey in-flight ZSET
	// exposes both reservations so Pod C immediately holds on the 3rd concurrent account!
	rcC, _ := podC.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=sC", "x-user-id": "burst-u3", "content-type": "application/json",
	}, false)
	decC := podC.EvaluateHTTPBody(rcC, payload, false)
	is.Equal(HTTPActionImmediate, decC.Action, "3rd concurrent pod must see sibling pods' Valkey in-flight reservations")
	is.True(rcC.EntityHold)

	// Now Pod B fails upstream with 500 -> ReleaseInflight clears Pod B's Valkey in-flight reservation,
	// while Pod A succeeds with 200 -> only 1 account (burst-u1) remains on the destination, so a new
	// 2nd account (burst-u4) is NOT falsely held!
	_ = podA.EvaluateHTTPResponseHeaders(rcA, http.StatusOK)
	_ = podB.EvaluateHTTPResponseHeaders(rcB, http.StatusInternalServerError)

	rcD, _, decD := runHTTPFlow(t, podC, http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=sD", "x-user-id": "burst-u4", "content-type": "application/json",
	}, payload, http.StatusOK)
	is.Equal(HTTPActionContinue, decD.Action, "rolled-back Valkey in-flight reservation must not poison subsequent writes")
	is.False(rcD.EntityHold)

	// Local fallback lease retention across Valkey outage recovery:
	// Request 1 on Pod A hits a transient Valkey failure (failNext=true -> localOnly=true), then Valkey
	// recovers for Request 2 (Pod B) and Request 3 (Pod A) while Request 1 is still in-flight locally.
	// Pod A MUST still count Request 1's local-only fallback lease and hold Request 3!
	const backoffIBAN = "BACKOFF-RECOVERY-IBAN"
	backoffPayload := []byte(`{"payout":{"iban":"` + backoffIBAN + `"}}`)
	shared.mu.Lock()
	shared.failNext = true
	shared.mu.Unlock()

	rcB1, _ := podA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=sb1", "x-user-id": "bo-u1", "content-type": "application/json",
	}, false)
	is.Equal(HTTPActionContinue, podA.EvaluateHTTPBody(rcB1, backoffPayload, false).Action)

	rcB2, _ := podB.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=sb2", "x-user-id": "bo-u2", "content-type": "application/json",
	}, false)
	is.Equal(HTTPActionContinue, podB.EvaluateHTTPBody(rcB2, backoffPayload, false).Action)

	rcB3, _ := podA.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=sb3", "x-user-id": "bo-u3", "content-type": "application/json",
	}, false)
	decB3 := podA.EvaluateHTTPBody(rcB3, backoffPayload, false)
	is.Equal(HTTPActionImmediate, decB3.Action, "Pod A must retain local-only fallback lease after Valkey recovers")
	is.True(rcB3.EntityHold)
	_ = podA.EvaluateHTTPResponseHeaders(rcB1, http.StatusInternalServerError)
	_ = podB.EvaluateHTTPResponseHeaders(rcB2, http.StatusInternalServerError)
}

func TestEntityGraphPublicAccountlessValidation(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// Both production site policies validate cleanly when overridden to hold_action: shadow or header.
	for _, p := range []string{"../policies/saas_scanner_site.yaml", "../policies/marketing_site.yaml"} {
		pol, err := LoadPolicy(p)
		must.NoError(err)
		pol.EntityGraph.HoldAction = EntityHoldShadow
		must.NoError(pol.Validate(), "policy %s must validate under hold_action=shadow", p)
	}

	// Setting public_accountless: true on a policy with account, destination, credential, provenance,
	// transaction_id, or exclusive resource extractors must be rejected.
	bad := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	bad.EntityGraph.TrustedIngress = false
	bad.EntityGraph.PublicAccountless = true
	err := bad.Validate()
	must.Error(err)
	is.Contains(err.Error(), "public_accountless")

	txIDPol := &PolicySubset{Name: "txid-accountless"}
	txIDPol.Session.CookieName = "sid"
	txIDPol.Routing.ProtectedWrites = []ProtectedWriteSpec{{
		Method: http.MethodPost,
		Path:   "/api/submit",
		Action: "submit",
		Extract: &EntityExtractSpec{
			TransactionID: &EntityExtractor{From: "header", Name: "idempotency-key"},
		},
	}}
	txIDPol.EntityGraph = EntityGraphConfig{
		Enabled:           true,
		PublicAccountless: true,
		HoldAction:        EntityHoldHeader,
	}
	must.NoError(txIDPol.EntityGraph.AddInlineCedarPolicy("m.cedar", []byte(`
		permit(principal, action == Action::"hold", resource) when { context.mutation == "submit" };
	`)))
	must.ErrorContains(txIDPol.Validate(), "transaction_id cannot be set when entity_graph.public_accountless is true")

	// Explicit null or empty normalize in YAML is rejected at parse time; WithEntityHoldAction
	// validates against the effective override (allowing observe override on an unattested block YAML).
	tmpDir := t.TempDir()
	nullNormPath := filepath.Join(tmpDir, "null_norm.yaml")
	must.NoError(os.WriteFile(nullNormPath, []byte(`
name: null-norm
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/submit
      action: submit
      extract:
        resource: { from: json, path: company, exclusivity: shared, normalize: "" }
`), 0o600))
	_, err = LoadPolicy(nullNormPath)
	must.ErrorContains(err, "normalize must be a non-empty string")

	enforcingYAMLPath := filepath.Join(tmpDir, "block_no_trust.yaml")
	must.NoError(os.WriteFile(enforcingYAMLPath, []byte(`
name: block-no-trust
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/submit
      action: submit
entity_graph:
  enabled: true
  hold_action: block
`), 0o600))
	_, err = LoadPolicy(enforcingYAMLPath)
	must.Error(err)
	loadedObs, err := LoadPolicy(enforcingYAMLPath, WithEntityHoldAction("observe"))
	must.NoError(err, "EXTPROC_ENTITY_HOLD_ACTION=observe must override before action-dependent validation")
	is.Equal(EntityHoldObserve, loadedObs.EntityGraph.HoldAction)

	_, err = LoadPolicy(enforcingYAMLPath, WithEntityHoldAction("bogus"))
	must.ErrorContains(err, "hold action")

	// Invalid declared hold_action typo in YAML must still fail even when EXTPROC_ENTITY_HOLD_ACTION=observe is set.
	typoYAMLPath := filepath.Join(tmpDir, "typo_hold.yaml")
	must.NoError(os.WriteFile(typoYAMLPath, []byte(`
name: typo-hold
session:
  cookie_name: sid
entity_graph:
  enabled: true
  hold_action: oberve
`), 0o600))
	_, err = LoadPolicy(typoYAMLPath, WithEntityHoldAction("observe"))
	must.ErrorContains(err, "hold_action")

	// emit_audit_logs: null remains valid (pointer default = true), while public_accountless: null is rejected.
	emitNullPath := filepath.Join(tmpDir, "emit_null.yaml")
	must.NoError(os.WriteFile(emitNullPath, []byte(`
name: emit-null
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/submit
      action: submit
entity_graph:
  enabled: true
  emit_audit_logs: null
`), 0o600))
	loadedEmitNull, err := LoadPolicy(emitNullPath)
	must.NoError(err)
	is.Nil(loadedEmitNull.EntityGraph.EmitAuditLogs)

	paNullPath := filepath.Join(tmpDir, "pa_null.yaml")
	must.NoError(os.WriteFile(paNullPath, []byte(`
name: pa-null
session:
  cookie_name: sid
entity_graph:
  enabled: true
  public_accountless: null
`), 0o600))
	_, err = LoadPolicy(paNullPath)
	must.ErrorContains(err, "public_accountless must not be null")

	// Case-variant routing keys (e.g. Protected_Writes) must be rejected before typed decode.
	caseRoutingPath := filepath.Join(tmpDir, "case_routing.yaml")
	must.NoError(os.WriteFile(caseRoutingPath, []byte(`
name: case-routing
session:
  cookie_name: sid
routing:
  Protected_Writes:
    - method: POST
      path: /api/submit
      action: submit
      extract:
        resource: { from: json, path: company, exclusivity: shared, normalize: null }
`), 0o600))
	_, err = LoadPolicy(caseRoutingPath)
	must.ErrorContains(err, "Protected_Writes")

	// Overriding a declared hold_action: header policy to observe via WithEntityHoldAction
	// MUST still strip client-supplied <prefix>-hold, -reason, and -tx headers!
	hdrDeclPath := filepath.Join(tmpDir, "hdr_decl.yaml")
	must.NoError(os.WriteFile(hdrDeclPath, []byte(`
name: hdr-decl
session:
  cookie_name: sid
  hash_salt: entity-graph-test-salt-at-least-thirty-two-bytes-0101
routing:
  protected_writes:
    - method: POST
      path: /api/submit
      action: submit
      require_form_render: false
      extract:
        account: { from: header, name: x-user-id }
entity_graph:
  enabled: true
  trusted_ingress: true
  hold_action: header
`), 0o600))
	hdrObsPol, err := LoadPolicy(hdrDeclPath, WithEntityHoldAction("observe"))
	must.NoError(err)
	hdrObsSrv := NewServer(hdrObsPol, nil, Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = hdrObsSrv.Close() })
	_, hdrObsDec := hdrObsSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/submit", map[string]string{
		"x-user-id":           "u1",
		"x-guard-entity-hold": "true",
	}, true)
	is.Subset(hdrObsDec.RemoveHeaders, []string{"x-guard-entity-hold", "x-guard-entity-reason", "x-guard-entity-tx"})

	// Fail-closed error upgrade: a weak @action("observe") match must NOT suppress fail-closed block
	// when a sibling rule triggers a runtime Cedar evaluation error.
	errPol := newEntityGraphTestPolicy(t, EntityHoldBlock, "shared_destination.cedar")
	must.NoError(errPol.EntityGraph.AddInlineCedarPolicy("weak-obs-plus-err.cedar", []byte(`
		@reason("Weak observe match")
		@action("observe")
		permit(principal, action == Action::"hold", resource) when { context.mutation == "payout_update" };

		@reason("Broken type access")
		permit(principal, action == Action::"hold", resource) when { context.nonexistentAttr > 0 };
	`)))
	errSrv := NewServer(errPol, nil, Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = errSrv.Close() })
	rcErr, _, decErr := runHTTPFlow(t, errSrv, http.MethodPost, "/api/payout", map[string]string{
		"cookie": "sid=e1", "x-user-id": "u-err", "content-type": "application/json",
	}, []byte(`{"payout":{"iban":"DE-ERR"}}`), http.StatusOK)
	is.Equal(HTTPActionImmediate, decErr.Action, "evaluation error must fail closed even when @action(\"observe\") also matched")
	is.Equal(EntityHoldBlock, rcErr.EntityHoldAction)
	is.Contains(rcErr.EntityHoldReason, "cedar_evaluation_error")

	// Public accountless session-confirmed boundary + IP-signal masking + extractor-free route evaluation:
	// Clean (non-reconTainted) sessions MUST be capped at observe even if an unannotated Cedar rule matches,
	// whereas recon-tainted sessions enforce the configured hold_action (shadow).
	reqForm := false
	paPol := &PolicySubset{Name: "public-accountless-boundary"}
	paPol.Session.CookieName = "sid"
	paPol.Session.HashSalt = "entity-graph-test-salt-at-least-thirty-two-bytes-0100"
	paPol.Decoys = []DecoySpec{{
		ID:          "dotenv",
		Type:        "text_template",
		Paths:       []string{"/.env"},
		ContentType: "text/plain",
		Body:        "SECRET={{canary_token}}",
	}}
	paPol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{
			Method:            http.MethodPost,
			Path:              "/api/leads",
			Action:            "lead_submit",
			RequireFormRender: &reqForm,
			Extract: &EntityExtractSpec{
				Resource: &EntityExtractor{
					From:        "json",
					Path:        "company",
					Exclusivity: EntityExclusivityShared,
					Normalize:   EntityNormalizeLowercase,
				},
			},
		},
		{
			Method:            http.MethodPost,
			Path:              "/api/no-extract",
			Action:            "raw_submit",
			RequireFormRender: &reqForm,
		},
	}
	paPol.EntityGraph = EntityGraphConfig{
		Enabled:           true,
		PublicAccountless: true,
		WindowSeconds:     1800,
		HoldAction:        EntityHoldShadow,
	}
	must.NoError(paPol.EntityGraph.AddInlineCedarPolicy("ip-and-mut.cedar", []byte(`
		@reason("IP signal must stay masked in public_accountless")
		permit(principal, action == Action::"hold", resource) when {
			context.canaryIPTainted || context.swarmElevated || context.swarmSessions > 0
		};
		@reason("Unannotated rule on extractor-free route")
		permit(principal, action == Action::"hold", resource) when {
			context.mutation == "raw_submit"
		};
		@reason("Broken attribute access alongside public_accountless match")
		permit(principal, action == Action::"hold", resource) when {
			context.mutation == "raw_submit" && context.missingAttr > 0
		};
	`)))
	must.NoError(paPol.Validate())
	paSrv := NewServer(paPol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = paSrv.Close() })

	// Taint IP via decoy on one session, then verify clean peer session on same NAT IP is NOT held.
	_, _ = paSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"cookie":                   "sid=nat-scanner",
		"user-agent":               "gobuster/3.6",
	}, true)
	rcSingleLead, _, _ := runHTTPFlow(t, paSrv, http.MethodPost, "/api/leads", map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"cookie":                   "sid=clean-nat-peer",
		"content-type":             "application/json",
	}, []byte(`{"company":"Unique Co"}`), http.StatusOK)
	is.False(rcSingleLead.EntityHold, "public_accountless must mask canaryIPTainted in Cedar context")
	is.True(rcSingleLead.EntityEvent.CanaryIPTainted, "audit telemetry still retains CanaryIPTainted")

	// Clean session hitting unannotated mutation rule AND runtime Cedar eval error (and malformed extraction)
	// on public_accountless MUST stay capped at observe (never shadowing or blocking untainted sessions)!
	rcMutClean, _, decMutClean := runHTTPFlow(t, paSrv, http.MethodPost, "/api/no-extract", map[string]string{
		"cookie": "sid=clean-2", "content-type": "application/json",
	}, []byte(`{}`), http.StatusOK)
	is.True(rcMutClean.EntityHold)
	is.Equal(EntityHoldObserve, rcMutClean.EntityHoldAction, "non-reconTainted public_accountless hold+evalErr must cap at observe")
	is.Equal(HTTPActionContinue, decMutClean.Action)
	is.Empty(decMutClean.HeaderMutation)

	rcBadExtractClean, _, decBadExtractClean := runHTTPFlow(t, paSrv, http.MethodPost, "/api/leads", map[string]string{
		"cookie": "sid=clean-3", "content-type": "application/json",
	}, []byte(`{"company":[1,2]}`), http.StatusOK)
	is.False(rcBadExtractClean.EntityHoldBlocked, "untainted public_accountless extraction error must not block")
	is.Equal(HTTPActionContinue, decBadExtractClean.Action)

	// Session with confirmed recon taint in ModeChallenge resolves HoldAction=shadow to block!
	paChalSrv := NewServer(paPol, nil, Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = paChalSrv.Close() })
	_, _ = paChalSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.89",
		"cookie":                   "sid=tainted-writer",
		"user-agent":               "gobuster/3.6",
	}, true)
	rcMutTainted, _ := paChalSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/no-extract", map[string]string{
		"x-envoy-external-address": "198.51.100.89",
		"cookie":                   "sid=tainted-writer",
		"content-type":             "application/json",
	}, false)
	decMutTainted := paChalSrv.EvaluateHTTPBody(rcMutTainted, []byte(`{}`), false)
	is.True(rcMutTainted.EntityHold)
	is.Equal(EntityHoldBlock, rcMutTainted.EntityHoldAction, "shadow hold_action in ModeChallenge must record block")
	is.Equal(HTTPActionImmediate, decMutTainted.Action)
}

func TestEntityGraphProvenanceRegressionDormancySchemaRepairAndLLMsTxt(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. saas_scanner_site.yaml classifies GET /llms.txt as non-static tracked_action llm_manifest_discovery.
	manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	manifestSrv := NewServer(manifestPol, nil, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = manifestSrv.Close() })
	rcLLMs, _ := manifestSrv.EvaluateHTTPHeaders(http.MethodGet, "/llms.txt", map[string]string{
		"cookie":     "manifest_sid=agent-llms-1",
		"user-agent": "norma/1.0",
	}, true)
	is.False(rcLLMs.IsStatic, "GET /llms.txt must not be counted as a browser static subresource")
	must.NotNil(rcLLMs.EntityRoute)
	is.Equal("llm_manifest_discovery", rcLLMs.EntityRoute.action)

	// 2. Versioned eg2: Valkey wire member round-trips attested + stagedUnconfirmed with tuple
	//    collapse (no per-request obsID), while legacy 5-field eg: strings decode only via the
	//    rolling-upgrade dual-read decoder (provenanceKnown=false).
	_, legacyOK := decodeEntityMember("1|15:package_publish|acc-old|sess-old|crd-old", 1_700_000_000_000)
	is.False(legacyOK, "eg2: decoder must reject unversioned legacy 5-field strings")
	legacyRec, legacyDualOK := decodeLegacyEntityMember("1|15:package_publish|acc-old|sess-old|crd-old", 1_700_000_000_000)
	must.True(legacyDualOK)
	is.False(legacyRec.provenanceKnown)
	is.Equal("acc-old", legacyRec.account)
	roundRec, ok := decodeEntityMember(encodeEntityRecord(entityGraphRecord{
		tsMs:              1_700_000_000_000,
		action:            "package_publish",
		account:           "acc-1",
		session:           "sess-1",
		isProtected:       true,
		credential:        "crd-1",
		attested:          true,
		provenanceKnown:   true,
		stagedUnconfirmed: true,
	}), 1_700_000_000_000)
	must.True(ok)
	is.True(roundRec.attested)
	is.True(roundRec.provenanceKnown)
	is.True(roundRec.stagedUnconfirmed)

	// 3. Cross-replica Valkey 2-slot tuple encoding preserves priorCount >= 2 && priorAllAttested
	//    even when a single static CI bot identity publishes multiple versions across pods.
	shared := newStubSharedValkeyMirror()
	now := time.Unix(1_700_000_000, 0)
	newRegistryPod := func(buf *bytes.Buffer) *Server {
		pol, pErr := LoadPolicy("../policies/package_registry.yaml")
		must.NoError(pErr)
		pol.Session.HashSalt = "shared-registry-salt-0123456789abcdef"
		var logger *slog.Logger
		if buf != nil {
			logger = slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		}
		s := NewServer(pol, logger, Options{Mode: ModeChallenge})
		s.entityGraph.mirror = shared
		s.entityGraph.now = func() time.Time { return now }
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	podA := newRegistryPod(nil)
	podB := newRegistryPod(nil)
	var podCLogs bytes.Buffer
	podC := newRegistryPod(&podCLogs)

	// Static CI bot publishes v1.0.0 on Pod A and v1.0.1 on Pod B (same account, session, credential).
	rcV1, _, _ := runHTTPFlow(t, podA, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=ci-static-sess",
		"x-registry-account":    "ci-bot",
		"x-registry-credential": "tok-ci-static",
		"idempotency-key":       "pub-v1",
		"x-slsa-verified":       "true",
		"x-ci-trusted":          "true",
		"content-type":          "application/json",
	}, []byte(`{"package":"@mono/core","version":"1.0.0","artifact_digest":"sha256:100"}`), http.StatusCreated)
	is.False(rcV1.EntityHold)

	now = now.Add(10 * time.Minute)
	rcV2, _, _ := runHTTPFlow(t, podB, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=ci-static-sess",
		"x-registry-account":    "ci-bot",
		"x-registry-credential": "tok-ci-static",
		"idempotency-key":       "pub-v2",
		"x-slsa-verified":       "true",
		"x-ci-trusted":          "true",
		"content-type":          "application/json",
	}, []byte(`{"package":"@mono/core","version":"1.0.1","artifact_digest":"sha256:101"}`), http.StatusCreated)
	is.False(rcV2.EntityHold)

	// Compromised long-lived maintainer PAT (>24h old, no token_create) publishes unattested v1.0.2 on Pod C -> HELD by Rule 3!
	now = now.Add(10 * time.Minute)
	rcRegress, _, decRegress := runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=stolen-pat-sess",
		"x-registry-account":    "maint-compromised",
		"x-registry-credential": "tok-longlived-pat",
		"idempotency-key":       "pub-regress",
		"content-type":          "application/json",
	}, []byte(`{"package":"@mono/core","version":"1.0.2","artifact_digest":"sha256:102"}`), http.StatusCreated)
	is.True(rcRegress.EntityHold, "unattested publish on established SLSA+CI package must be held across Valkey pods")
	is.Equal("true", decRegress.HeaderMutation["x-defense-entity-hold"])
	is.Contains(rcRegress.EntityHoldReason, "prior releases were all SLSA and CI attested")

	// 4. Dormant package (>= 7d since last unattested publish): historical maintainer passes,
	//    while a brand-new account without SLSA/CI is HELD by Rule 4!
	rcSeed, _, _ := runHTTPFlow(t, podA, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=orig-maint-sess",
		"x-registry-account":    "orig-maint",
		"x-registry-credential": "tok-orig",
		"idempotency-key":       "pub-dormant-seed",
		"content-type":          "application/json",
	}, []byte(`{"package":"dormant-lib","version":"0.1.0","artifact_digest":"sha256:d0"}`), http.StatusCreated)
	is.False(rcSeed.EntityHold)

	now = now.Add(8 * 24 * time.Hour)
	rcOrigReturn, _, _ := runHTTPFlow(t, podB, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=orig-maint-sess-2",
		"x-registry-account":    "orig-maint",
		"x-registry-credential": "tok-orig",
		"idempotency-key":       "pub-dormant-orig",
		"content-type":          "application/json",
	}, []byte(`{"package":"dormant-lib","version":"0.1.1","artifact_digest":"sha256:d1"}`), http.StatusCreated)
	is.False(rcOrigReturn.EntityHold, "historical maintainer returning after >=7d must not trigger new-account dormancy hold")

	now = now.Add(8 * 24 * time.Hour)
	rcHijack, _, _ := runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=hijack-sess",
		"x-registry-account":    "new-attacker-maint",
		"x-registry-credential": "tok-attacker-old",
		"idempotency-key":       "pub-dormant-hijack",
		"content-type":          "application/json",
	}, []byte(`{"package":"dormant-lib","version":"0.2.0","artifact_digest":"sha256:d2"}`), http.StatusCreated)
	is.True(rcHijack.EntityHold, "first-time unattested publisher after >=7d dormancy must be held by Rule 4")
	is.Contains(rcHijack.EntityHoldReason, "Unattested first-time publisher")

	// 5. Cookie-bound 422 -> 2xx SchemaRepair (without UI form render) sets defense.schema_repair=true
	//    and holds corroborated 2-session writes via recon_tainted_mutation.cedar Rule 4, whereas a
	//    valid 200 GET form render suppresses SchemaRepair.
	now = now.Add(time.Minute)
	_, _, _ = runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=repair-agent-1",
		"x-registry-account":    "agent-acct-1",
		"x-registry-credential": "tok-agent-1",
		"idempotency-key":       "pub-422-1",
		"content-type":          "application/json",
	}, []byte(`{"package":"repair-pkg","version":"1.0.0"}`), http.StatusUnprocessableEntity)

	now = now.Add(4 * time.Second)
	podCLogs.Reset()
	rcRep1, _, _ := runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=repair-agent-1",
		"x-registry-account":    "agent-acct-1",
		"x-registry-credential": "tok-agent-1",
		"idempotency-key":       "pub-201-1",
		"content-type":          "application/json",
	}, []byte(`{"package":"repair-pkg","version":"1.0.0","artifact_digest":"sha256:r1"}`), http.StatusCreated)
	is.False(rcRep1.EntityHold, "uncorroborated single-session schema repair must stay allow-until-corroborated")
	is.Contains(podCLogs.String(), `"defense.schema_repair":true`)

	// Second distinct session touches repair-pkg, then repair-agent-1 publishes again -> corroborated Rule 4 HOLD!
	now = now.Add(2 * time.Second)
	_, _, _ = runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=peer-sess-2",
		"x-registry-account":    "peer-acct-2",
		"x-registry-credential": "tok-peer-2",
		"idempotency-key":       "pub-peer-2",
		"content-type":          "application/json",
	}, []byte(`{"package":"repair-pkg","version":"1.0.1","artifact_digest":"sha256:r2"}`), http.StatusCreated)

	now = now.Add(2 * time.Second)
	rcRepHeld, _, _ := runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=repair-agent-1",
		"x-registry-account":    "agent-acct-1",
		"x-registry-credential": "tok-agent-1",
		"idempotency-key":       "pub-201-held",
		"content-type":          "application/json",
	}, []byte(`{"package":"repair-pkg","version":"1.0.2","artifact_digest":"sha256:r3"}`), http.StatusCreated)
	is.True(rcRepHeld.EntityHold)
	is.Contains(rcRepHeld.EntityHoldReason, "schema-repair")

	// Browser session that renders GET /publish-ui (200 OK) does NOT trigger SchemaRepair on a 400 -> 201 typo fix.
	_, _, _ = runHTTPFlow(t, podC, http.MethodGet, "/publish-ui", map[string]string{
		"cookie": "registry_session=human-ui-sess",
	}, nil, http.StatusOK)
	_, _, _ = runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=human-ui-sess",
		"x-registry-account":    "human-acct",
		"x-registry-credential": "tok-human",
		"idempotency-key":       "pub-ui-400",
		"content-type":          "application/json",
	}, []byte(`{"package":"repair-pkg"}`), http.StatusBadRequest)
	now = now.Add(3 * time.Second)
	podCLogs.Reset()
	rcHumanFix, _, _ := runHTTPFlow(t, podC, http.MethodPost, "/api/packages/publish", map[string]string{
		"cookie":                "registry_session=human-ui-sess",
		"x-registry-account":    "human-acct",
		"x-registry-credential": "tok-human",
		"idempotency-key":       "pub-ui-201",
		"content-type":          "application/json",
	}, []byte(`{"package":"repair-pkg","version":"1.0.3","artifact_digest":"sha256:r4"}`), http.StatusCreated)
	is.False(rcHumanFix.EntityHold)
	is.Contains(podCLogs.String(), `"defense.schema_repair":false`)
}

func TestEntityGraphTupleCollapseSaturationAndCommittedHeaderStripping(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol, err := LoadPolicy("../policies/package_registry.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "collapse-saturation-test-salt-0123456789abcdef"
	now := time.Unix(1_700_000_000, 0)
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	srv.entityGraph.now = func() time.Time { return now }
	defer func() { _ = srv.Close() }()

	// 1. N repeated confirmed writes from the same actor leave the res: record count at 1
	//    (acc:/crd:/res: = 3 total records) while still advancing release observations for Rule 3.
	var collapseResID string
	for i := range 20 {
		idx := strconv.Itoa(i)
		now = now.Add(time.Second)
		rc, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
			"x-registry-account":    "repeat-ci-bot",
			"x-registry-credential": "tok-repeat-ci",
			"x-slsa-verified":       "true",
			"x-ci-trusted":          "true",
			"idempotency-key":       "rep-" + idx,
			"content-type":          "application/json",
		}, []byte(`{"package":"collapse-pkg","version":"1.0.`+idx+`","artifact_digest":"sha256:c`+idx+`"}`), http.StatusCreated)
		is.False(rc.EntityHold)
		collapseResID = rc.EntityEvent.Resource
	}
	resKey := "res:" + collapseResID
	resShard := &srv.entityGraph.shards[entityShardIdx(resKey)]
	resShard.mu.Lock()
	h, ok := resShard.nodes.Get(resKey)
	must.True(ok)
	is.Len(h.records, 1, "N repeated confirmed writes from one actor must collapse to 1 res: record")
	resShard.mu.Unlock()
	is.Equal(int64(3), srv.entityGraph.recordCount(), "acc + crd + res must each hold exactly 1 collapsed record")

	// 2. Saturate res:<sat-pkg> to maxEventsPerEntityNode (2048) with distinct attested publishers:
	//    both Rule 3 (provenance regression) and Rule 4 (first-time publisher after dormancy) must
	//    stay fail-closed (HOLD) at saturation, while a founding maintainer stays recognized.
	var satResID string
	for i := range maxEventsPerEntityNode + 10 {
		idx := strconv.Itoa(i)
		now = now.Add(10 * time.Millisecond)
		rc, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
			"x-registry-account":    "sat-acct-" + idx,
			"x-registry-credential": "sat-cred-" + idx,
			"x-slsa-verified":       "true",
			"x-ci-trusted":          "true",
			"idempotency-key":       "sat-" + idx,
			"content-type":          "application/json",
		}, []byte(`{"package":"sat-pkg","version":"2.0.`+idx+`","artifact_digest":"sha256:s`+idx+`"}`), http.StatusCreated)
		is.False(rc.EntityHold)
		satResID = rc.EntityEvent.Resource
	}
	satKey := "res:" + satResID
	satShard := &srv.entityGraph.shards[entityShardIdx(satKey)]
	satShard.mu.Lock()
	satHist, satOK := satShard.nodes.Get(satKey)
	must.True(satOK)
	is.Len(satHist.records, maxEventsPerEntityNode)
	satShard.mu.Unlock()

	now = now.Add(8 * 24 * time.Hour)
	rcSatRegress, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "sat-acct-0",
		"x-registry-credential": "sat-cred-0",
		"x-slsa-verified":       "false",
		"x-ci-trusted":          "false",
		"idempotency-key":       "sat-regress",
		"content-type":          "application/json",
	}, []byte(`{"package":"sat-pkg","version":"3.0.0","artifact_digest":"sha256:reg"}`), http.StatusCreated)
	is.True(rcSatRegress.EntityHold, "Rule 3 provenance regression must still hold at maxEventsPerEntityNode saturation")
	is.Contains(rcSatRegress.EntityHoldReason, "prior releases were all SLSA and CI attested")

	// Seed one unattested release on sat-unatt-pkg, saturate with 2048 attested releases, then after
	// 8d dormancy verify Rule 4 holds a brand-new publisher while allowing founding sat-founder.
	now = now.Add(time.Second)
	_, _, _ = runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "sat-founder",
		"x-registry-credential": "sat-founder-cred",
		"x-slsa-verified":       "false",
		"x-ci-trusted":          "false",
		"idempotency-key":       "sat-u-0",
		"content-type":          "application/json",
	}, []byte(`{"package":"sat-unatt-pkg","version":"0.1.0","artifact_digest":"sha256:u0"}`), http.StatusCreated)
	for i := range maxEventsPerEntityNode + 5 {
		idx := strconv.Itoa(i)
		now = now.Add(10 * time.Millisecond)
		_, _, _ = runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
			"x-registry-account":    "sat-u-acct-" + idx,
			"x-registry-credential": "sat-u-cred-" + idx,
			"x-slsa-verified":       "true",
			"x-ci-trusted":          "true",
			"idempotency-key":       "sat-u-next-" + idx,
			"content-type":          "application/json",
		}, []byte(`{"package":"sat-unatt-pkg","version":"1.0.`+idx+`","artifact_digest":"sha256:u`+idx+`"}`), http.StatusCreated)
	}
	now = now.Add(8 * 24 * time.Hour)
	rcFounderDormant, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "sat-founder",
		"x-registry-credential": "sat-founder-cred",
		"x-slsa-verified":       "false",
		"x-ci-trusted":          "false",
		"idempotency-key":       "sat-founder-dormant",
		"content-type":          "application/json",
	}, []byte(`{"package":"sat-unatt-pkg","version":"2.0.0","artifact_digest":"sha256:fd"}`), http.StatusCreated)
	is.False(rcFounderDormant.EntityHold, "evicted founding maintainer + preserved earliestUnattMs must not false-hold")

	now = now.Add(8 * 24 * time.Hour)
	rcHijackSat, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "sat-brand-new-attacker",
		"x-registry-credential": "sat-brand-new-cred",
		"x-slsa-verified":       "false",
		"x-ci-trusted":          "false",
		"idempotency-key":       "sat-hijack",
		"content-type":          "application/json",
	}, []byte(`{"package":"sat-unatt-pkg","version":"3.0.0","artifact_digest":"sha256:hj"}`), http.StatusCreated)
	is.True(rcHijackSat.EntityHold, "Rule 4 first-time publisher after dormancy must still hold at saturation")
	is.Contains(rcHijackSat.EntityHoldReason, "Unattested first-time publisher")

	// 3. gRPC response-headers path reads X-Defense-Mutation-Committed and strips it when debugHeaders=false.
	staged, present := responseMutationStaged(&extprocv3.HttpHeaders{
		Headers: &corev3.HeaderMap{
			Headers: []*corev3.HeaderValue{
				{Key: ":status", Value: "201"},
				{Key: "x-defense-mutation-committed", Value: "false"},
			},
		},
	})
	is.True(staged)
	is.True(present)

	// 4. Reusing a constant client Idempotency-Key across two distinct 201 publishes from one CI
	//    actor still advances server-generated release observations so Rule 3 holds on regression.
	for i := range 2 {
		idx := strconv.Itoa(i)
		now = now.Add(time.Second)
		rcConst, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
			"x-registry-account":    "const-key-ci",
			"x-registry-credential": "const-key-cred",
			"x-slsa-verified":       "true",
			"x-ci-trusted":          "true",
			"idempotency-key":       "constant-client-key",
			"content-type":          "application/json",
		}, []byte(`{"package":"const-key-pkg","version":"1.0.`+idx+`","artifact_digest":"sha256:ck`+idx+`"}`), http.StatusCreated)
		is.False(rcConst.EntityHold)
	}
	now = now.Add(time.Second)
	rcConstRegress, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "const-key-ci",
		"x-registry-credential": "const-key-cred",
		"x-slsa-verified":       "false",
		"x-ci-trusted":          "false",
		"idempotency-key":       "constant-client-key",
		"content-type":          "application/json",
	}, []byte(`{"package":"const-key-pkg","version":"1.0.2","artifact_digest":"sha256:ck2"}`), http.StatusCreated)
	is.True(rcConstRegress.EntityHold, "constant client Idempotency-Key must not suppress Rule 3 provenance regression")
	is.Contains(rcConstRegress.EntityHoldReason, "prior releases were all SLSA and CI attested")

	// 5. Body-sourced slsa_verified/ci_trusted under observe mode (ProvenanceTrusted=false) must NOT
	//    persist as attested history or trigger observe-only provenance-regression holds.
	untrustedPol := newEntityGraphTestPolicy(t, EntityHoldObserve, "registry_publish_hardened.cedar")
	untrustedPol.EntityGraph.TrustedIngress = false
	untrustedPol.Routing.ProtectedWrites[1].Extract.SLSAVerified = &BoolExtractor{From: "json", Path: "slsa"}
	untrustedPol.Routing.ProtectedWrites[1].Extract.CITrusted = &BoolExtractor{From: "json", Path: "ci"}
	must.NoError(untrustedPol.Validate())
	var untrustedLogs bytes.Buffer
	untrustedLogger := slog.New(slog.NewJSONHandler(&untrustedLogs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	untrustedSrv := NewServer(untrustedPol, untrustedLogger, Options{Mode: ModeObserve})
	untrustedSrv.entityGraph.now = func() time.Time { return now }
	defer func() { _ = untrustedSrv.Close() }()
	jwtMaint := makeTestJWT(map[string]any{"sub": "body-prov-maint"})
	for range 2 {
		now = now.Add(time.Second)
		rcBody, _, _ := runHTTPFlow(t, untrustedSrv, http.MethodPost, "/api/packages/body-pkg/publish", map[string]string{
			"authorization": "Bearer " + jwtMaint,
			"content-type":  "application/json",
		}, []byte(`{"slsa":true,"ci":true}`), http.StatusCreated)
		is.False(rcBody.EntityHold)
	}
	is.Contains(untrustedLogs.String(), `"entity.provenance_trusted":false`)
	now = now.Add(time.Second)
	rcBodyUnatt, _, _ := runHTTPFlow(t, untrustedSrv, http.MethodPost, "/api/packages/body-pkg/publish", map[string]string{
		"authorization": "Bearer " + jwtMaint,
		"content-type":  "application/json",
	}, []byte(`{"slsa":false,"ci":false}`), http.StatusCreated)
	is.False(rcBodyUnatt.EntityHold, "forged JSON-body provenance must not establish an attested baseline")

	// 6. StatsSnapshot and Prometheus MetricsHandler expose redis_dropped_writes / extproc_storage_events_total{subsystem="redis_drop",kind=...}.
	untrustedSrv.redis = &RedisMirror{
		writeCh: make(chan redisWriteOp),
		done:    make(chan struct{}),
	}
	defer func() { untrustedSrv.redis = nil }()
	is.False(untrustedSrv.redis.SetMaxUnixAsync("srepclr:test", 123, 35), "nil client returns false without drop")
	metricsRec := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	is.Contains(metricsRec.Body.String(), `extproc_storage_events_total{kind="schema_repair",policy="`+srv.pol.Name+`",subsystem="redis_drop"} 0`)
	is.Contains(metricsRec.Body.String(), `extproc_storage_events_total{kind="watermark",policy="`+srv.pol.Name+`",subsystem="redis_drop"} 0`)
	is.Equal(int64(0), srv.StatsSnapshot()["redis_dropped_writes"])

	satSrvPol := newEntityGraphTestPolicy(t, EntityHoldObserve, "registry_publish_hardened.cedar")
	satSrv := NewServer(satSrvPol, nil, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = satSrv.Close() })
	// Replace satSrv's nil RedisMirror client with a non-nil stub & unbuffered writeCh so saturated
	// async writes increment per-kind counters without dialing a network socket.
	satMirror := &RedisMirror{
		client:    redis.NewClient(&redis.Options{Addr: "127.0.0.1:0"}),
		metrics:   newRedisMetrics(),
		keyPrefix: "p:site:v2:",
		writeCh:   make(chan redisWriteOp),
		done:      make(chan struct{}),
	}
	t.Cleanup(func() { _ = satMirror.client.Close() })
	satSrv.redis = satMirror
	satSrv.metrics = newPromMetrics(promMetricsConfig{
		policyName: satSrvPol.Name,
		mode:       ModeObserve,
		mirror:     satMirror,
	})
	is.False(satMirror.SetMaxUnixAsync("p:site:v2:srepclr:sess1", 100, 35))
	is.False(satMirror.SetMaxPrefixPayloadAsync("p:site:v2:srep4xx:sess1", 101, "101|/api/pub", 31))
	is.False(satMirror.TrySetEXAsync("p:site:v2:wm:alias1", "sess1|f", 60))
	is.False(satMirror.TrySetEXAsync("p:site:v2:dec:ip:abc", "{}", 60))
	is.False(satMirror.TrySetEXAsync("p:site:v2:canary_ip:abc", "{}", 60))
	is.False(satMirror.TrySetEXAsync("p:site:v2:shadow:sess1", "1", 60))
	is.False(satMirror.TrySetEXAsync("p:site:v2:form:sess1", "1", 60))
	is.False(satMirror.TrySetEXAsync("p:site:v2:custom:k", "v", 60))
	is.Equal(int64(8), satSrv.StatsSnapshot()["redis_dropped_writes"])
	satRec := httptest.NewRecorder()
	satSrv.MetricsHandler().ServeHTTP(satRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	satBody := satRec.Body.String()
	is.Contains(satBody, `extproc_storage_events_total{kind="schema_repair",policy="`+satSrvPol.Name+`",subsystem="redis_drop"} 2`)
	is.Contains(satBody, `extproc_storage_events_total{kind="watermark",policy="`+satSrvPol.Name+`",subsystem="redis_drop"} 1`)
	is.Contains(satBody, `extproc_storage_events_total{kind="decision",policy="`+satSrvPol.Name+`",subsystem="redis_drop"} 1`)
	is.Contains(satBody, `extproc_storage_events_total{kind="canary",policy="`+satSrvPol.Name+`",subsystem="redis_drop"} 1`)
	is.Contains(satBody, `extproc_storage_events_total{kind="shadow",policy="`+satSrvPol.Name+`",subsystem="redis_drop"} 1`)
	is.Contains(satBody, `extproc_storage_events_total{kind="form",policy="`+satSrvPol.Name+`",subsystem="redis_drop"} 1`)
	is.Contains(satBody, `extproc_storage_events_total{kind="other",policy="`+satSrvPol.Name+`",subsystem="redis_drop"} 1`)

	// 7. Rule 5 (credential.burstResources >= 4 within 60s on an aged >24h PAT):
	//    Replicates across pods via stubSharedValkeyMirror (including concurrent in-flight leases),
	//    holds the 4th unattested package within 60s, exempts SLSA+CI bursts, and resets after >60s.
	burstShared := newStubSharedValkeyMirror()
	burstNow := time.Unix(1_800_100_000, 0)
	newBurstPod := func() *Server {
		p := newEntityGraphTestPolicy(t, EntityHoldBlock, "registry_publish_hardened.cedar")
		s := NewServer(p, nil, Options{Mode: ModeChallenge})
		s.entityGraph.mirror = burstShared
		s.entityGraph.now = func() time.Time { return burstNow }
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	bPodA := newBurstPod()
	bPodB := newBurstPod()

	wormAuth := "Bearer " + makeTestJWT(map[string]any{"sub": "maint-worm", "jti": "tok-aged-pat"})
	// Seed 3 confirmed unattested publishes across 3 distinct packages on Pod A (t=5s, 10s, 15s).
	for i := 1; i <= 3; i++ {
		burstNow = time.Unix(1_800_100_000+int64(i*5), 0)
		rcB, _, decB := runHTTPFlow(t, bPodA, http.MethodPost, "/api/packages/unatt-pkg-"+strconv.Itoa(i)+"/publish", map[string]string{
			"authorization": wormAuth,
			"cookie":        "sid=s-worm",
			"content-type":  "application/json",
		}, []byte(`{"version":"1.0.0"}`), http.StatusCreated)
		is.False(rcB.EntityHold, "package %d (<4 in 60s) must not hold", i)
		is.Equal(HTTPActionContinue, decB.Action)
	}

	// Simulate 3-observation straddle + out-of-order confirmations on unatt-pkg-1:
	// unatt-pkg-1 already confirmed at t=5s (before t=68s's 8s cutoff); add an in-window
	// confirmation at t=50s plus unatt-pkg-2/3 refreshes at t=52s/54s, then confirm a newer
	// repeat on unatt-pkg-1 at t=70s (> 68s) AND execute an out-of-order L1 read on Pod A at t=72s
	// BEFORE evaluating the 4th-package request captured at t=68s ([8s, 68s]).
	for _, step := range []struct {
		sec int64
		pkg string
	}{
		{50, "unatt-pkg-1"},
		{52, "unatt-pkg-2"},
		{54, "unatt-pkg-3"},
		{70, "unatt-pkg-1"},
	} {
		burstNow = time.Unix(1_800_100_000+step.sec, 0)
		_, _, _ = runHTTPFlow(t, bPodA, http.MethodPost, "/api/packages/"+step.pkg+"/publish", map[string]string{
			"authorization":   wormAuth,
			"x-slsa-verified": "true",
			"x-ci-trusted":    "true",
			"cookie":          "sid=s-worm",
			"content-type":    "application/json",
		}, []byte(`{"version":"1.0.1"}`), http.StatusCreated)
	}
	// Out-of-order newer evaluation on Pod A at t=72s must not prune t=50s..54s or older in-slack entries.
	burstNow = time.Unix(1_800_100_072, 0)
	_, _, _ = runHTTPFlow(t, bPodA, http.MethodPost, "/api/packages/attested-probe/publish", map[string]string{
		"authorization":   wormAuth,
		"x-slsa-verified": "true",
		"x-ci-trusted":    "true",
		"cookie":          "sid=s-worm",
		"content-type":    "application/json",
	}, []byte(`{"version":"1.0.0"}`), http.StatusCreated)

	// 4th distinct unattested package on sibling Pod B captured at t=68s ([8s, 68s]) -> HELD by Rule 5!
	burstNow = time.Unix(1_800_100_068, 0)
	rcB4, _, decB4 := runHTTPFlow(t, bPodB, http.MethodPost, "/api/packages/unatt-pkg-4/publish", map[string]string{
		"authorization": wormAuth,
		"cookie":        "sid=s-worm",
		"content-type":  "application/json",
	}, []byte(`{"version":"1.0.0"}`), http.StatusConflict)
	is.True(rcB4.EntityHold, "4th distinct unattested package within [8s, 68s] must hold despite t=5s and t=70s straddle")
	is.Equal(HTTPActionImmediate, decB4.Action)
	is.Contains(rcB4.EntityHoldReason, "4 or more packages within 60 seconds")

	// Attested SLSA+CI publish on the same credential during the burst -> exempt!
	rcBAtt, _, decBAtt := runHTTPFlow(t, bPodB, http.MethodPost, "/api/packages/attested-mono-pkg/publish", map[string]string{
		"authorization":   wormAuth,
		"x-slsa-verified": "true",
		"x-ci-trusted":    "true",
		"cookie":          "sid=s-worm",
		"content-type":    "application/json",
	}, []byte(`{"version":"1.0.0"}`), http.StatusCreated)
	is.False(rcBAtt.EntityHold)
	is.Equal(HTTPActionContinue, decBAtt.Action)

	// Advance clock past 60s (>60s after t=72s) -> single unattested publish passes cleanly again.
	burstNow = time.Unix(1_800_100_140, 0)
	rcBAfter, _, decBAfter := runHTTPFlow(t, bPodB, http.MethodPost, "/api/packages/unatt-pkg-later/publish", map[string]string{
		"authorization": wormAuth,
		"cookie":        "sid=s-worm",
		"content-type":  "application/json",
	}, []byte(`{"version":"1.0.0"}`), http.StatusCreated)
	is.False(rcBAfter.EntityHold, "publish after 60s burst window expires must pass cleanly")
	is.Equal(HTTPActionContinue, decBAfter.Action)

	// L1-only mode: a newer request crossing the 60s boundary (t=70s) must not prematurely prune
	// t=5s from shared L1 state while an older concurrent request (t=62s, window [2s, 62s]) evaluates.
	l1Pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "registry_publish_hardened.cedar")
	l1Pod := NewServer(l1Pol, nil, Options{Mode: ModeChallenge})
	l1Pod.entityGraph.now = func() time.Time { return burstNow }
	t.Cleanup(func() { _ = l1Pod.Close() })
	l1Auth := "Bearer " + makeTestJWT(map[string]any{"sub": "maint-l1", "jti": "tok-l1-skew"})
	for i := 1; i <= 3; i++ {
		burstNow = time.Unix(1_800_200_000+int64(i*5), 0)
		_, _, _ = runHTTPFlow(t, l1Pod, http.MethodPost, "/api/packages/l1-pkg-"+strconv.Itoa(i)+"/publish", map[string]string{
			"authorization": l1Auth,
			"cookie":        "sid=s-l1",
			"content-type":  "application/json",
		}, []byte(`{"version":"1.0.0"}`), http.StatusCreated)
	}
	burstNow = time.Unix(1_800_200_070, 0)
	_, _, _ = runHTTPFlow(t, l1Pod, http.MethodPost, "/api/packages/l1-attested/publish", map[string]string{
		"authorization":   l1Auth,
		"x-slsa-verified": "true",
		"x-ci-trusted":    "true",
		"cookie":          "sid=s-l1",
		"content-type":    "application/json",
	}, []byte(`{"version":"1.0.0"}`), http.StatusCreated)
	burstNow = time.Unix(1_800_200_062, 0)
	rcL1, _, decL1 := runHTTPFlow(t, l1Pod, http.MethodPost, "/api/packages/l1-pkg-4/publish", map[string]string{
		"authorization": l1Auth,
		"cookie":        "sid=s-l1",
		"content-type":  "application/json",
	}, []byte(`{"version":"1.0.0"}`), http.StatusConflict)
	is.True(rcL1.EntityHold, "L1-only out-of-order read at t=70s must not evict t=5s before t=62s evaluates")
	is.Equal(HTTPActionImmediate, decL1.Action)
}
