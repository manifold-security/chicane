package processor

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseInspectableBodyAndFormWatermarkRewrite(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	rawPol := `{
		"name": "form-test",
		"hosts": ["forms.example.test"],
		"session": {
			"cookie_name": "sid",
			"hash_salt": "test-salt-at-least-thirty-two-characters-long-9999"
		},
		"routing": {
			"form_render_routes": ["/checkout"],
			"protected_writes": [
				{"method": "POST", "path": "/checkout/submit", "action": "checkout", "require_form_render": true}
			]
		},
		"decoys": [
			{
				"id": "shadow_checkout",
				"type": "stateful_shadow_crud",
				"paths": ["/checkout/submit"],
				"confirmation_prefix": "ORD-",
				"persist_fields": ["email", "note"],
				"success_status": 200
			}
		]
	}`
	var pol PolicySubset
	must.NoError(json.Unmarshal([]byte(rawPol), &pol))
	must.NoError(pol.Validate())

	srv := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Session A renders /checkout -> receives watermark contract header.
	rcGet, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/checkout", map[string]string{
		"cookie":     "sid=session-A",
		"user-agent": "Mozilla/5.0",
	}, true)
	is.Equal(HTTPActionContinue, dec.Action)
	respHdrs := srv.EvaluateHTTPResponseHeaders(rcGet, http.StatusOK)
	rawContract := respHdrs["x-schema-contract"]
	must.NotEmpty(rawContract)

	var contract struct {
		Aliases map[string]string `json:"aliases"`
	}
	must.NoError(json.Unmarshal([]byte(rawContract), &contract))
	emailAlias := contract.Aliases["email"]
	must.NotEmpty(emailAlias)

	// Session A submits application/x-www-form-urlencoded using its watermarked alias -> rewritten cleanly as URL-encoded form!
	formVals := url.Values{}
	formVals.Set(emailAlias, "alice@example.com")
	formVals.Set("note", "express")
	encoded := []byte(formVals.Encode())

	rcPost, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/checkout/submit", map[string]string{
		"cookie":       "sid=session-A",
		"content-type": "application/x-www-form-urlencoded; charset=utf-8",
		"user-agent":   "Mozilla/5.0",
	}, false)
	is.Equal(HTTPActionContinue, hdrDec.Action)
	is.True(hdrDec.BufferBody)

	bodyDec := srv.EvaluateHTTPBody(rcPost, encoded, false)
	is.Equal(HTTPActionMutateBody, bodyDec.Action)
	rewritten, err := url.ParseQuery(string(bodyDec.MutatedBody))
	must.NoError(err)
	is.Equal("alice@example.com", rewritten.Get("email"))
	is.Equal("express", rewritten.Get("note"))
	is.Empty(rewritten.Get(emailAlias))

	// A compressed body is rewritten and sent on compressed.
	rcGz, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/checkout/submit", map[string]string{
		"cookie":           "sid=session-A",
		"content-type":     "application/x-www-form-urlencoded",
		"content-encoding": "gzip",
		"user-agent":       "Mozilla/5.0",
	}, false)
	gzDec := srv.EvaluateHTTPBody(rcGz, (&encodedBody{codings: []bodyCoding{codingGzip}}).encode(encoded), false)
	must.Equal(HTTPActionMutateBody, gzDec.Action)
	unpacked, _, _ := decodeRequestBody("gzip", nil, gzDec.MutatedBody)
	is.Equal(string(bodyDec.MutatedBody), string(unpacked))

	packed := (&encodedBody{codings: []bodyCoding{codingGzip}}).encode(encoded)
	rcCut, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/checkout/submit", map[string]string{
		"cookie":           "sid=session-A",
		"content-type":     "application/x-www-form-urlencoded",
		"content-encoding": "gzip",
		"user-agent":       "Mozilla/5.0",
	}, false)
	cutDec := srv.EvaluateHTTPBody(rcCut, packed[:len(packed)-8], false)
	must.Equal(HTTPActionImmediate, cutDec.Action, "a damaged stream is not repaired by a rewrite")

	// Session B replaying Session A's watermarked form field triggers cross-session bleed -> shadow response!
	rcPostB, hdrDecB := srv.EvaluateHTTPHeaders(http.MethodPost, "/checkout/submit", map[string]string{
		"cookie":       "sid=session-B",
		"content-type": "application/x-www-form-urlencoded",
		"user-agent":   "python-httpx/0.28",
	}, false)
	is.True(hdrDecB.BufferBody)
	bodyDecB := srv.EvaluateHTTPBody(rcPostB, encoded, false)
	is.Equal(HTTPActionImmediate, bodyDecB.Action)
	must.NotNil(bodyDecB.Immediate)
	is.Equal(http.StatusOK, bodyDecB.Immediate.StatusCode)
	is.Equal(int64(1), srv.stats.WatermarkCollisions.Load())
}

func TestClassifyGraphQLBodyScannerAndFailClosed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body map[string]any
		want graphqlClassification
	}{
		{
			name: "shorthand query is read-only",
			body: map[string]any{"query": `{ viewer { id email } }`},
			want: graphqlReadOnly,
		},
		{
			name: "named query mentioning mutation inside string literal is read-only",
			body: map[string]any{"query": `query Search { search(q: "mutation CreateUser { id }") { id } }`},
			want: graphqlReadOnly,
		},
		{
			name: "LF comment before mutation is detected",
			body: map[string]any{"query": "# client op\nmutation UpdateProfile($n: String = \"a{b\") @audit(tag: \"hi\") { updateProfile(name: $n) { id } }"},
			want: graphqlMutation,
		},
		{
			name: "CR-only comment before mutation is detected per GraphQL spec",
			body: map[string]any{"query": "# hidden by CR\rmutation Sneaky { deleteAll { ok } }"},
			want: graphqlMutation,
		},
		{
			name: "fragment plus mutation with operationName",
			body: map[string]any{"operationName": "DoDelete", "query": "fragment F on User { id }\nquery GetUser { user { ...F } }\nmutation DoDelete { deleteUser { ok } }"},
			want: graphqlMutation,
		},
		{
			name: "multi-op selecting query operationName is read-only",
			body: map[string]any{"operationName": "GetUser", "query": "query GetUser { user { id } }\nmutation DoDelete { deleteUser { ok } }"},
			want: graphqlReadOnly,
		},
		{
			name: "unmatched operationName fails closed as unknown",
			body: map[string]any{"operationName": "NonExistent", "query": "query GetUser { user { id } }"},
			want: graphqlUnknown,
		},
		{
			name: "triple-quoted block string does not confuse scanner",
			body: map[string]any{"query": "query Docs { doc(body: \"\"\"mutation Fake { x }\"\"\") { id } }"},
			want: graphqlReadOnly,
		},
		{
			name: "case-folded duplicate QUERY key fails closed against Go struct decoders",
			body: map[string]any{"query": "query { a }", "QUERY": "mutation { b }"},
			want: graphqlUnknown,
		},
		{
			name: "case-folded duplicate OPERATIONNAME key fails closed",
			body: map[string]any{"query": "query A { a } mutation B { b }", "operationName": "A", "OPERATIONNAME": "B"},
			want: graphqlUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, classifyGraphQLBody(tc.body))
		})
	}

	// Verify fail-closed behavior when a GraphQL POST has >256 JSON keys (exceeding maxInspectJSONKeys):
	// it must NOT bypass write protection!
	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-8888"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })

	stuffed := make(map[string]any, maxInspectJSONKeys+5)
	stuffed["query"] = "mutation BypassAttempt { deleteAll { ok } }"
	for i := range maxInspectJSONKeys + 4 {
		stuffed["k"+strconv.Itoa(i)] = 1
	}
	rawStuffed, err := json.Marshal(stuffed)
	require.NoError(t, err)

	rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", map[string]string{
		"cookie":       "session_id=gql-stuff-attacker",
		"content-type": "application/json",
	}, false)
	require.True(t, dec.BufferBody)
	bodyDec := srv.EvaluateHTTPBody(rc, rawStuffed, false)
	assert.Equal(t, HTTPActionImmediate, bodyDec.Action)
	require.NotNil(t, bodyDec.Immediate)
	assert.Equal(t, http.StatusUnprocessableEntity, bodyDec.Immediate.StatusCode)
}

func TestCDNFormProofAttestationSessionBindingAndValidation(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	// Reject proof cookie name colliding with session.cookie_name (including default _chicane_fp).
	rawCollide := `{
		"name": "collide",
		"session": {
			"cookie_name": "_chicane_fp",
			"cdn_form_proof": {"enabled": true}
		},
		"routing": {
			"protected_writes": [{"method": "POST", "path": "/api/lead"}]
		}
	}`
	var collide PolicySubset
	must.NoError(json.Unmarshal([]byte(rawCollide), &collide))
	must.ErrorContains(collide.Validate(), "must differ from session.cookie_name")

	rawPol := `{
		"name": "cdn-site",
		"hosts": ["cdn.example.test"],
		"session": {
			"cookie_name": "sid",
			"hash_salt": "test-salt-at-least-thirty-two-characters-long-7777",
			"cdn_form_proof": {
				"enabled": true,
				"mint_path": "/_chicane/proof",
				"cookie_name": "_chicane_fp",
				"header_name": "x-chicane-form-proof",
				"ttl_seconds": 300
			}
		},
		"routing": {
			"form_render_routes": ["/contact"],
			"protected_writes": [
				{"method": "POST", "path": "/api/lead", "action": "lead", "require_form_render": true}
			]
		}
	}`
	var pol PolicySubset
	must.NoError(json.Unmarshal([]byte(rawPol), &pol))
	must.NoError(pol.Validate())

	srv := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })

	// Unattested GET /_chicane/proof without Sec-Fetch-Site/Referer is rejected with 403.
	_, rejectDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		"cookie": "sid=session-1",
	}, true)
	is.Equal(HTTPActionImmediate, rejectDec.Action)
	must.NotNil(rejectDec.Immediate)
	is.Equal(http.StatusForbidden, rejectDec.Immediate.StatusCode)

	// Same-origin browser request from configured form route /contact mints proof cleanly.
	_, mintDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "cdn.example.test",
		"cookie":            "sid=session-1",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://cdn.example.test/contact",
		"x-forwarded-proto": "https",
	}, true)
	is.Equal(HTTPActionImmediate, mintDec.Action)
	must.NotNil(mintDec.Immediate)
	is.Equal(http.StatusOK, mintDec.Immediate.StatusCode)
	is.Contains(mintDec.Immediate.Headers["set-cookie"], "_chicane_fp=")
	is.Contains(mintDec.Immediate.Headers["set-cookie"], "Secure")

	var mintBody struct {
		Proof     string `json:"proof"`
		ExpiresAt int64  `json:"expires_at"`
	}
	must.NoError(json.Unmarshal(mintDec.Immediate.Body, &mintBody))
	must.NotEmpty(mintBody.Proof)

	// Session-1 presenting its proof via cookie bypasses 422 probe.
	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/lead", map[string]string{
		"cookie":       "sid=session-1; _chicane_fp=" + mintBody.Proof,
		"content-type": "application/json",
	}, false)
	is.True(dec1.BufferBody)
	bodyDec1 := srv.EvaluateHTTPBody(rc1, []byte(`{"email":"a@b.com"}`), false)
	is.Equal(HTTPActionContinue, bodyDec1.Action)

	// Session-2 trying to replay session-1's proof is rejected and receives 422 cognitive probe!
	rc2, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/lead", map[string]string{
		"cookie":               "sid=session-2",
		"x-chicane-form-proof": mintBody.Proof,
		"content-type":         "application/json",
	}, false)
	bodyDec2 := srv.EvaluateHTTPBody(rc2, []byte(`{"email":"attacker@evil.test"}`), false)
	is.Equal(HTTPActionImmediate, bodyDec2.Action)
	must.NotNil(bodyDec2.Immediate)
	is.Equal(http.StatusUnprocessableEntity, bodyDec2.Immediate.StatusCode)

	// Expired proof fails verification.
	is.False(srv.verifyCDNFormProof(rc1, time.Now().Add(10*time.Minute)))

	// When attestation_header is configured but secret is unset, ApplyEnvSecrets fails fast AND
	// canMintCDNFormProof fails closed (never falls through to Sec-Fetch-Site/Referer).
	rawAttest := `{
		"name": "cdn-attested",
		"session": {
			"cookie_name": "sid",
			"hash_salt": "test-salt-at-least-thirty-two-characters-long-7777",
			"cdn_form_proof": {
				"enabled": true,
				"attestation_header": "x-chicane-edge-attest"
			}
		},
		"routing": {
			"form_render_routes": ["/contact"],
			"protected_writes": [{"method": "POST", "path": "/api/lead"}]
		}
	}`
	var attestPol PolicySubset
	must.NoError(json.Unmarshal([]byte(rawAttest), &attestPol))
	must.NoError(attestPol.Validate())
	must.ErrorContains(ApplyEnvSecrets(&attestPol, ModeShadow, slog.New(slog.DiscardHandler)), "EXTPROC_CDN_ATTESTATION_SECRET")

	attestSrv := NewServer(&attestPol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = attestSrv.Close() })
	_, denyDec := attestSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		"cookie":         "sid=attacker",
		"sec-fetch-site": "same-origin",
		"referer":        "https://cdn.example.test/contact",
	}, true)
	is.Equal(HTTPActionImmediate, denyDec.Action)
	must.NotNil(denyDec.Immediate)
	is.Equal(http.StatusForbidden, denyDec.Immediate.StatusCode)

	// Strict YAML decoding rejects typos under session.cdn_form_proof.
	var typoPol PolicySubset
	must.ErrorContains(
		parsePolicyYAML([]byte("name: test\nsession:\n  cookie_name: sid\n  cdn_form_proof:\n    enabled: true\n    allow_any_referer: true\n"), &typoPol, false),
		"unknown field",
	)

	// Production marketing_site.yaml: allow_any_same_origin_referer supports global footer/CMS
	// pages, enforces strict same-origin host + blocks API/static/decoy/mint referers, enforces
	// require_form_render on the 6 OpenTelemetry-verified routes, and passively monitors the remaining 6.
	wwwPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	must.Len(wwwPol.Routing.ProtectedWrites, 12)
	wantGraduatedWww := map[string]bool{
		"/api/forms/demo":           true,
		"/api/forms/contact":        true,
		"/api/forms/newsletter":     true,
		"/api/forms/watchDemo":      true,
		"/api/forms/partner":        true,
		"/api/forms/reportDownload": true,
		"/api/careers":              true,
		"/api/forms/tum":            false,
		"/api/forms/tumNotes":       false,
		"/api/forms/claimDeck":      false,
		"/api/forms/incidentAlerts": false,
		"/api/incident-report":      false,
	}
	for _, pw := range wwwPol.Routing.ProtectedWrites {
		must.NotNil(pw.RequireFormRender, "route %s must explicitly set require_form_render", pw.Path)
		want, ok := wantGraduatedWww[pw.Path]
		must.True(ok, "unexpected protected write route %s", pw.Path)
		is.Equal(want, *pw.RequireFormRender, "route %s require_form_render mismatch", pw.Path)
	}
	wwwPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-9999"
	wwwPol.Session.CDNFormProof.AllowUnverifiedOrigin = true
	wwwSrv := NewServer(wwwPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = wwwSrv.Close() })

	for _, badRef := range []string{
		"https://evil.example/bookdemo",
		"http://www.example.com/bookdemo",
		"https://www.example.com:8443/bookdemo",
		"https://www.example.com/api",
		"https://www.example.com/api/",
		"https://www.example.com/api/forms/demo",
		"https://www.example.com/_chicane/proof",
		"https://www.example.com/.env",
		"https://www.example.com/images/hero.png",
		"https://www.example.com/_next/static/chunk.js",
		"javascript:alert(1)",
	} {
		_, badDec := wwwSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
			":authority":        "www.example.com",
			"x-forwarded-proto": "https",
			"cookie":            "hubspotutk=prospect-1",
			"sec-fetch-site":    "same-origin",
			"referer":           badRef,
			"x-forwarded-for":   "198.51.100.40, 203.0.113.10",
		}, true)
		must.NotNil(badDec.Immediate, "referer %q must be rejected", badRef)
		is.Equal(http.StatusForbidden, badDec.Immediate.StatusCode, "referer %q must return 403", badRef)
	}

	// Missing :authority/host must still fail closed with 403 even when viewer_scheme is set.
	_, badNoAuth := wwwSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		"cookie":            "hubspotutk=prospect-1",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://www.example.com/bookdemo",
		"x-forwarded-proto": "https",
		"x-forwarded-for":   "198.51.100.40, 203.0.113.10",
	}, true)
	must.NotNil(badNoAuth.Immediate)
	is.Equal(http.StatusForbidden, badNoAuth.Immediate.StatusCode)

	// Without viewer_scheme, missing request scheme fails closed with 403.
	_, badNoScheme := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":     "cdn.example.test",
		"cookie":         "sid=session-1",
		"sec-fetch-site": "same-origin",
		"referer":        "https://cdn.example.test/contact",
	}, true)
	must.NotNil(badNoScheme.Immediate)
	is.Equal(http.StatusForbidden, badNoScheme.Immediate.StatusCode)

	// Invalid viewer_scheme is rejected at policy validation time.
	badSchemePol := *wwwPol
	badSchemePol.Session.CDNFormProof.ViewerScheme = "ftp"
	must.ErrorContains(badSchemePol.Validate(), "viewer_scheme")

	// NLB TLS-terminated Envoy (x-forwarded-proto=http, :scheme=http) with viewer_scheme=https:
	// rejects http:// Referer and accepts https:// Referer from global footer/CMS pages with Secure cookie.
	_, badNLBHTTP := wwwSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "www.example.com",
		":scheme":           "http",
		"x-forwarded-proto": "http",
		"cookie":            "hubspotutk=prospect-1",
		"sec-fetch-site":    "same-origin",
		"referer":           "http://www.example.com/bookdemo",
		"x-forwarded-for":   "198.51.100.40, 203.0.113.10",
	}, true)
	must.NotNil(badNLBHTTP.Immediate)
	is.Equal(http.StatusForbidden, badNLBHTTP.Immediate.StatusCode)

	// Missing or non-fetch W3C Fetch Metadata headers (e.g. <img>/<script> subresources or top-level
	// navigation) are rejected with 403 so /_chicane/proof cannot be CSRF-minted via Set-Cookie.
	_, badMissingFetchMeta := wwwSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "www.example.com",
		"x-forwarded-proto": "https",
		"cookie":            "hubspotutk=prospect-1",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://www.example.com/bookdemo",
		"x-forwarded-for":   "198.51.100.40, 203.0.113.10",
	}, true)
	must.NotNil(badMissingFetchMeta.Immediate)
	is.Equal(http.StatusForbidden, badMissingFetchMeta.Immediate.StatusCode)

	for _, badFetchPair := range [][2]string{
		{"no-cors", "image"},
		{"navigate", "document"},
		{"same-origin", "iframe"},
	} {
		_, badSubres := wwwSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
			":authority":        "www.example.com",
			"x-forwarded-proto": "https",
			"cookie":            "hubspotutk=prospect-1",
			"sec-fetch-site":    "same-origin",
			"sec-fetch-mode":    badFetchPair[0],
			"sec-fetch-dest":    badFetchPair[1],
			"referer":           "https://www.example.com/bookdemo",
			"x-forwarded-for":   "198.51.100.40, 203.0.113.10",
		}, true)
		must.NotNil(badSubres.Immediate)
		is.Equal(http.StatusForbidden, badSubres.Immediate.StatusCode)
	}

	_, wwwMint := wwwSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "www.example.com",
		":scheme":           "http",
		"x-forwarded-proto": "http",
		"cookie":            "hubspotutk=prospect-1",
		"sec-fetch-site":    "same-origin",
		"sec-fetch-mode":    "same-origin",
		"sec-fetch-dest":    "empty",
		"referer":           "https://www.example.com/allresources?topic=agents",
		"x-forwarded-for":   "198.51.100.40, 203.0.113.10",
	}, true)
	must.Equal(HTTPActionImmediate, wwwMint.Action)
	must.NotNil(wwwMint.Immediate)
	is.Equal(http.StatusOK, wwwMint.Immediate.StatusCode)
	is.Equal("no-store", wwwMint.Immediate.Headers["cache-control"])
	is.Contains(wwwMint.Immediate.Headers["set-cookie"], "_chicane_fp=")
	is.Contains(wwwMint.Immediate.Headers["set-cookie"], "; Secure")
	is.Equal(int64(1), wwwSrv.StatsSnapshot()["cdn_form_proofs_minted"])

	var wwwMintBody struct {
		Proof string `json:"proof"`
	}
	must.NoError(json.Unmarshal(wwwMint.Immediate.Body, &wwwMintBody))
	must.NotEmpty(wwwMintBody.Proof)

	// Protected write carrying the proof satisfies require_form_render and increments
	// extproc_cdn_form_proofs_total{stage="verified"}; direct POST without proof receives 422 probe.
	rcWww, hdrWww := wwwSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/newsletter", map[string]string{
		":authority":           "www.example.com",
		"cookie":               "hubspotutk=prospect-1",
		"x-chicane-form-proof": wwwMintBody.Proof,
		"content-type":         "application/json",
		"x-forwarded-for":      "198.51.100.40, 203.0.113.10",
	}, false)
	must.Equal(HTTPActionContinue, hdrWww.Action)
	bodyWww := wwwSrv.EvaluateHTTPBody(rcWww, []byte(`{"email":"reader@acme.example"}`), false)
	is.Equal(HTTPActionContinue, bodyWww.Action)
	is.True(rcWww.FormRendered)
	is.Equal(int64(1), wwwSrv.StatsSnapshot()["cdn_form_proofs_checked"])
	is.Equal(int64(1), wwwSrv.StatsSnapshot()["cdn_form_proofs_verified"])
	is.Contains(wwwSrv.PrometheusMetrics(), `extproc_cdn_form_proofs_total{method="",policy="marketing-site-example",route="",stage="minted"} 1`)
	is.Contains(wwwSrv.PrometheusMetrics(), `extproc_cdn_form_proofs_total{method="POST",policy="marketing-site-example",route="/api/forms/newsletter",stage="checked"} 1`)
	is.Contains(wwwSrv.PrometheusMetrics(), `extproc_cdn_form_proofs_total{method="POST",policy="marketing-site-example",route="/api/forms/newsletter",stage="verified"} 1`)

	for _, wwwGraduatedPath := range []string{"/api/forms/partner", "/api/forms/reportDownload", "/api/careers"} {
		rcDirectWww, _ := wwwSrv.EvaluateHTTPHeaders(http.MethodPost, wwwGraduatedPath, map[string]string{
			":authority":      "www.example.com",
			"cookie":          "hubspotutk=unrendered-bot",
			"content-type":    "application/json",
			"x-forwarded-for": "198.51.100.41, 203.0.113.10",
		}, false)
		decDirectWww := wwwSrv.EvaluateHTTPBody(rcDirectWww, []byte(`{"company":"Acme","url":"https://example.com/inc"}`), false)
		must.Equal(HTTPActionImmediate, decDirectWww.Action, "unrendered direct POST to %s must challenge", wwwGraduatedPath)
		is.Equal(http.StatusUnprocessableEntity, decDirectWww.Immediate.StatusCode, wwwGraduatedPath)
	}

	// Dynamic page sharing a static-prefix root (/incident-ledger) and percent-encoded CMS routes remain allowed.
	for _, goodRef := range []string{
		"https://www.example.com/offers/100%25-coverage",
		"https://www.example.com/incident-ledger",
	} {
		_, okMint := wwwSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
			":authority":        "www.example.com:443",
			"cookie":            "hubspotutk=prospect-1",
			"sec-fetch-site":    "same-origin",
			"sec-fetch-mode":    "same-origin",
			"sec-fetch-dest":    "empty",
			"referer":           goodRef,
			"x-forwarded-proto": "https",
			"x-forwarded-for":   "198.51.100.40, 203.0.113.10",
		}, true)
		must.Equal(HTTPActionImmediate, okMint.Action, "referer %q must mint", goodRef)
		is.Equal(http.StatusOK, okMint.Immediate.StatusCode, "referer %q must return 200", goodRef)
	}

	// Parameterized protected template without entity_graph must label metrics by template (never raw path)
	// and pre-materialize verified=0 so verified/checked reports 0% when proofs are absent.
	tplPol := PolicySubset{
		Name:  "tpl-no-eg",
		Hosts: []string{"tpl.example.test"},
	}
	tplPol.Session.CookieName = "sid"
	tplPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-5555"
	tplPol.Session.CDNFormProof = CDNFormProofConfig{Enabled: true}
	reqFalse := false
	tplPol.Routing.ProtectedWrites = []ProtectedWriteSpec{{
		Method:            http.MethodPost,
		Path:              "/api/items/{id}",
		Action:            "item_update",
		RequireFormRender: &reqFalse,
	}}
	must.NoError(tplPol.Validate())
	tplSrv := NewServer(&tplPol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = tplSrv.Close() })
	_, _ = tplSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/items/987654", map[string]string{
		":authority":   "tpl.example.test",
		"cookie":       "sid=u1",
		"content-type": "application/json",
	}, true)
	tplMetrics := tplSrv.PrometheusMetrics()
	is.Contains(tplMetrics, `extproc_cdn_form_proofs_total{method="POST",policy="tpl-no-eg",route="/api/items/{id}",stage="checked"} 1`)
	is.Contains(tplMetrics, `extproc_cdn_form_proofs_total{method="POST",policy="tpl-no-eg",route="/api/items/{id}",stage="verified"} 0`)
	is.NotContains(tplMetrics, "/api/items/987654")

	// Production saas_scanner_site.yaml + prd entityHoldAction=shadow: cookie-less browser sessions
	// bind CDN form proofs via Envoy x-envoy-external-address + User-Agent across HPA replicas.
	var manifestLog strings.Builder
	manifestLogger := slog.New(slog.NewJSONHandler(&manifestLog, nil))
	manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml", WithEntityHoldAction(string(EntityHoldShadow)))
	must.NoError(err)
	manifestPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-7777"
	manifestSrv := NewServer(manifestPol, manifestLogger, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = manifestSrv.Close() })

	_, manifestMint := manifestSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":               "scanner.example.com",
		"x-forwarded-proto":        "https",
		"sec-fetch-site":           "same-origin",
		"sec-fetch-mode":           "same-origin",
		"sec-fetch-dest":           "empty",
		"referer":                  "https://scanner.example.com/feed/mcp-tool-poisoning",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
		"x-envoy-external-address": "198.51.100.88",
	}, true)
	must.Equal(HTTPActionImmediate, manifestMint.Action)
	must.NotNil(manifestMint.Immediate)
	is.Equal(http.StatusOK, manifestMint.Immediate.StatusCode)
	var manifestMintBody struct {
		Proof string `json:"proof"`
	}
	must.NoError(json.Unmarshal(manifestMint.Immediate.Body, &manifestMintBody))
	must.NotEmpty(manifestMintBody.Proof)

	rcMan, hdrMan := manifestSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/scan-requests", map[string]string{
		":authority":               "scanner.example.com",
		"x-chicane-form-proof":     manifestMintBody.Proof,
		"x-request-id":             "req-man-1",
		"content-type":             "application/json",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
		"x-envoy-external-address": "198.51.100.88",
	}, false)
	must.Equal(HTTPActionContinue, hdrMan.Action)
	bodyMan := manifestSrv.EvaluateHTTPBody(rcMan, []byte(`{"source_url":"https://github.com/acme/mcp-srv","email":"dev@acme.example"}`), false)
	is.Equal(HTTPActionContinue, bodyMan.Action)
	is.True(rcMan.FormRendered)
	is.Contains(manifestSrv.PrometheusMetrics(), `extproc_cdn_form_proofs_total{method="POST",policy="saas-scanner-example",route="/api/scan-requests",stage="verified"} 1`)
	loggedStr := manifestLog.String()
	is.Contains(loggedStr, `"defense.action":"cdn_form_proof_minted"`)
	is.Contains(loggedStr, `"defense.action":"cdn_form_proof_verified"`)
	is.Contains(loggedStr, `"defense.route":"/api/scan-requests"`)
	is.Contains(loggedStr, `"http.request_id":"req-man-1"`)

	// Startup validation rejects mint_path collisions with templates, encoded slashes, static/form routes, decoys, default labyrinth hops, and GET routes.
	badEncMint := tplPol
	badEncMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: "/_chicane/a%2Fb"}
	must.ErrorContains(badEncMint.Validate(), "percent-encoded path separators")
	badTplMint := tplPol
	badTplMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: "/_chicane/{id}"}
	must.ErrorContains(badTplMint.Validate(), "without {param} templates")

	badStaticMint := tplPol
	badStaticMint.Routing.StaticPrefixes = []string{"/_chicane/"}
	badStaticMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: "/_chicane/proof"}
	must.ErrorContains(badStaticMint.Validate(), "shadowed by routing.static_prefixes")

	badFormRouteMint := tplPol
	badFormRouteMint.Routing.FormRenderRoutes = []string{"/"}
	badFormRouteMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: "/"}
	must.ErrorContains(badFormRouteMint.Validate(), "collides with routing.form_render_routes")

	badFormPrefixMint := tplPol
	badFormPrefixMint.Routing.FormRenderPrefixes = []string{"/forms/"}
	badFormPrefixMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: "/forms/contact"}
	must.ErrorContains(badFormPrefixMint.Validate(), "collides with routing.form_render_prefixes")

	badDefaultHopMint := tplPol
	badDefaultHopMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: defaultWasterHopPaths[0]}
	must.ErrorContains(badDefaultHopMint.Validate(), "collides with default labyrinth hop")

	badDecoyMint := tplPol
	badDecoyMint.Decoys = []DecoySpec{{ID: "d-proof", Type: "text_template", Paths: []string{"/_chicane/proof"}, Body: "x"}}
	badDecoyMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: "/_chicane/proof"}
	must.ErrorContains(badDecoyMint.Validate(), "collides with decoy")

	badTrackedMint := tplPol
	badTrackedMint.Routing.TrackedActions = []TrackedActionSpec{{Method: http.MethodGet, Path: "/api/{resource}", Action: "enum"}}
	badTrackedMint.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, MintPath: "/api/proof"}
	must.ErrorContains(badTrackedMint.Validate(), "collides with GET routing.tracked_actions")
}

func TestPolicyDrivenLabyrinthValidationCollisionAndCustomProfile(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	rawBad := `{
		"name": "bad-lab",
		"session": {"cookie_name": "sid"},
		"decoys": [{
			"id": "d1",
			"type": "text_template",
			"paths": ["/.env"],
			"labyrinth": {"page_size": 4}
		}]
	}`
	var bad PolicySubset
	must.NoError(json.Unmarshal([]byte(rawBad), &bad))
	must.ErrorContains(bad.Validate(), "only valid for type paginated_labyrinth")

	// Two paginated_labyrinth decoys without distinct hop_paths collide on default hops and must fail validation.
	rawCollide := `{
		"name": "collide-lab",
		"session": {"cookie_name": "sid"},
		"decoys": [
			{"id": "lab-a", "type": "paginated_labyrinth", "paths": ["/a"]},
			{"id": "lab-b", "type": "paginated_labyrinth", "paths": ["/b"]}
		]
	}`
	var collide PolicySubset
	must.NoError(json.Unmarshal([]byte(rawCollide), &collide))
	must.ErrorContains(collide.Validate(), "collides with decoy")

	rawGood := `{
		"name": "saas-lab",
		"session": {"cookie_name": "sid", "hash_salt": "test-salt-at-least-thirty-two-characters-long-3333"},
		"decoys": [{
			"id": "labyrinth",
			"type": "paginated_labyrinth",
			"paths": ["/api/v1/exports"],
			"labyrinth": {
				"hop_paths": ["/api/v1/exports", "/api/v1/archives"],
				"page_size": 4,
				"rotate_every": 2,
				"id_prefix": "exp_",
				"shard_prefix": "eu-west-",
				"key_prefix": "vault/export-",
				"scopes": ["export:read"],
				"statuses": ["ready"],
				"meta_note_template": "Export shard {{shard}} page {{page}}"
			}
		}]
	}`
	var good PolicySubset
	must.NoError(json.Unmarshal([]byte(rawGood), &good))
	must.NoError(good.Validate())

	srv := NewServer(&good, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/exports?page=2", map[string]string{
		"user-agent": "python-httpx/0.28",
	}, true)
	is.Equal(HTTPActionImmediate, dec.Action)
	must.NotNil(dec.Immediate)
	var body struct {
		NextURL string `json:"next_url"`
		Items   []struct {
			ID          string `json:"id"`
			TenantShard string `json:"tenant_shard"`
			KeyRef      string `json:"key_ref"`
			Scope       string `json:"scope"`
			Status      string `json:"status"`
		} `json:"items"`
		Meta struct {
			Note string `json:"note"`
		} `json:"meta"`
	}
	must.NoError(json.Unmarshal(dec.Immediate.Body, &body))
	must.Len(body.Items, 4)
	is.True(strings.HasPrefix(body.Items[0].ID, "exp_"))
	is.True(strings.HasPrefix(body.Items[0].TenantShard, "eu-west-"))
	is.True(strings.HasPrefix(body.Items[0].KeyRef, "vault/export-"))
	is.Equal("export:read", body.Items[0].Scope)
	is.Equal("ready", body.Items[0].Status)
	is.Contains(body.NextURL, "/api/v1/archives?page=3&cursor=")
	is.Equal("Export shard "+strings.TrimPrefix(body.Items[0].TenantShard, "eu-west-")+" page 2", body.Meta.Note)
}

type countingEvaluator struct {
	calls atomic.Int64
}

func (c *countingEvaluator) Evaluate(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
	c.calls.Add(1)
	return EvaluatorVerdict{MeanRisk: 0.2, Archetype: "benign", Source: "mock"}, nil
}

func TestSharedReplicaHourlyDenialOfWalletCapAcrossPolicies(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol1, err := LoadPolicy("../policies/local_demo.yaml")
	must.NoError(err)
	pol1.Name = "site-a"
	pol1.Hosts = []string{"a.example.test"}
	pol1.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-5555"

	pol2, err := LoadPolicy("../policies/local_demo.yaml")
	must.NoError(err)
	pol2.Name = "site-b"
	pol2.Hosts = []string{"b.example.test"}
	pol2.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-5555"

	eval := &countingEvaluator{}
	router, err := NewRouter([]*PolicySubset{pol1, pol2}, slog.New(slog.DiscardHandler), Options{
		Mode:                ModeShadow,
		Evaluator:           eval,
		AsyncEvalRateLimit:  100,
		AsyncEvalBurst:      100,
		AsyncEvalMaxPerHour: 2,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	// Drive 4 distinct suspicious sessions across BOTH policies (2 on site-a, 2 on site-b).
	// Because the hourly budget (2/hr) is shared replica-wide, at most 2 evaluations may execute total!
	hosts := []string{"a.example.test", "b.example.test", "a.example.test", "b.example.test"}
	for i, host := range hosts {
		for range 3 {
			router.EvaluateHTTPHeaders(host, http.MethodGet, "/api/probe-"+strconv.Itoa(i), map[string]string{
				"cookie":     "session_id=flood-" + strconv.Itoa(i),
				"user-agent": "python-httpx/0.28",
			}, true)
		}
	}

	must.Eventually(func() bool {
		return eval.calls.Load() == 2
	}, 2*time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	is.Equal(int64(2), eval.calls.Load(), "shared replica hourly cap must bound total evaluations across all policies")
}

type fixedVerdictEvaluator struct {
	verdict EvaluatorVerdict
}

func (f fixedVerdictEvaluator) Evaluate(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
	return f.verdict, nil
}

func TestZeroAuthHardeningScanShadowMonitorTokenAndTier2Modes(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. CloudFront origin-verify gating on /_chicane/proof when EXTPROC_ORIGIN_VERIFY_SECRET is active.
	const cfSecret = "cf-origin-verify-secret-32-chars-minimum-0001"
	t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", cfSecret)
	wwwPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	wwwPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-1111"
	wwwCF := NewServer(wwwPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = wwwCF.Close() })

	_, bypassNLB := wwwCF.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "www.example.com",
		"x-forwarded-proto": "https",
		"cookie":            "hubspotutk=prospect-cf",
		"sec-fetch-site":    "same-origin",
		"sec-fetch-mode":    "same-origin",
		"sec-fetch-dest":    "empty",
		"referer":           "https://www.example.com/bookdemo",
		"x-forwarded-for":   "198.51.100.12, 203.0.113.10",
	}, true)
	must.NotNil(bypassNLB.Immediate)
	is.Equal(http.StatusForbidden, bypassNLB.Immediate.StatusCode, "direct-to-NLB request missing X-Origin-Verify must not mint /_chicane/proof")

	_, okCFMint := wwwCF.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "www.example.com",
		"x-forwarded-proto": "https",
		"x-origin-verify":   cfSecret,
		"cookie":            "hubspotutk=prospect-cf",
		"sec-fetch-site":    "same-origin",
		"sec-fetch-mode":    "same-origin",
		"sec-fetch-dest":    "empty",
		"referer":           "https://www.example.com/bookdemo",
		"x-forwarded-for":   "198.51.100.12, 203.0.113.10",
	}, true)
	must.NotNil(okCFMint.Immediate)
	is.Equal(http.StatusOK, okCFMint.Immediate.StatusCode)

	// Conflicting EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF=true or YAML allow_unverified_origin: true
	// with EXTPROC_ORIGIN_VERIFY_SECRET fails startup.
	t.Setenv("EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF", "true")
	t.Setenv("EXTPROC_HASH_SALT", "test-salt-at-least-thirty-two-characters-long-1111")
	conflictPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	must.ErrorContains(ApplyEnvSecrets(conflictPol, ModeShadow, slog.New(slog.DiscardHandler)), "ALLOW_UNVERIFIED_ORIGIN_PROOF")
	t.Setenv("EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF", "")

	yamlConflictPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	yamlConflictPol.Session.CDNFormProof.AllowUnverifiedOrigin = true
	must.ErrorContains(ApplyEnvSecrets(yamlConflictPol, ModeShadow, slog.New(slog.DiscardHandler)), "allow_unverified_origin")
	t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", "")

	// Without EXTPROC_ORIGIN_VERIFY_SECRET, marketing_site.yaml fails closed on /_chicane/proof unless
	// EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF=true explicitly opts dev in.
	noSecretPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	must.NoError(ApplyEnvSecrets(noSecretPol, ModeShadow, slog.New(slog.DiscardHandler)))
	noSecretSrv := NewServer(noSecretPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = noSecretSrv.Close() })
	_, failClosedMint := noSecretSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "www.example.com",
		"x-forwarded-proto": "https",
		"cookie":            "hubspotutk=prospect-nosig",
		"sec-fetch-site":    "same-origin",
		"sec-fetch-mode":    "same-origin",
		"sec-fetch-dest":    "empty",
		"referer":           "https://www.example.com/bookdemo",
		"x-forwarded-for":   "198.51.100.12, 203.0.113.10",
	}, true)
	must.NotNil(failClosedMint.Immediate)
	is.Equal(http.StatusForbidden, failClosedMint.Immediate.StatusCode, "missing EXTPROC_ORIGIN_VERIFY_SECRET must fail closed on /_chicane/proof by default")

	t.Setenv("EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF", "true")
	devPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	must.NoError(ApplyEnvSecrets(devPol, ModeShadow, slog.New(slog.DiscardHandler)))
	devSrv := NewServer(devPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = devSrv.Close() })
	_, devMint := devSrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "website.internal.example.test",
		"x-forwarded-proto": "https",
		"cookie":            "hubspotutk=prospect-dev",
		"sec-fetch-site":    "same-origin",
		"sec-fetch-mode":    "same-origin",
		"sec-fetch-dest":    "empty",
		"referer":           "https://website.internal.example.test/bookdemo",
		"x-forwarded-for":   "198.51.100.12, 203.0.113.10",
	}, true)
	must.NotNil(devMint.Immediate)
	is.Equal(http.StatusOK, devMint.Immediate.StatusCode)
	t.Setenv("EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF", "")

	// Direct NewServer caller setting cloudfront_origin_verify_header without trust_cloudfront_ja4
	// still gates /_chicane/proof on OriginVerified (never silently skipping origin verification).
	ovOnlyPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	ovOnlyPol.Session.TrustCloudFrontJA4 = false
	ovOnlyPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-1112"
	ovOnlySrv := NewServer(ovOnlyPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = ovOnlySrv.Close() })
	_, ovOnlyMint := ovOnlySrv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "www.example.com",
		"x-forwarded-proto": "https",
		"cookie":            "hubspotutk=prospect-ovonly",
		"sec-fetch-site":    "same-origin",
		"sec-fetch-mode":    "same-origin",
		"sec-fetch-dest":    "empty",
		"referer":           "https://www.example.com/bookdemo",
		"x-forwarded-for":   "198.51.100.12, 203.0.113.10",
	}, true)
	must.NotNil(ovOnlyMint.Immediate)
	is.Equal(http.StatusForbidden, ovOnlyMint.Immediate.StatusCode)

	// 2. Headers-only multipart scan upload shadowing + stripped read-only monitor token on saas_scanner_site.yaml.
	const monToken = "dash0-synthetic-monitor-secret-token-32-chars-min"
	t.Setenv("EXTPROC_HASH_SALT", "test-salt-at-least-thirty-two-characters-long-2222")
	t.Setenv("EXTPROC_MONITOR_POLICY_TOKENS", `{"saas-scanner-example":{"dash0":"`+monToken+`"}}`)

	manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	must.NoError(ApplyEnvSecrets(manifestPol, ModeShadow, slog.New(slog.DiscardHandler)))
	wwwCleanPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	must.NoError(ApplyEnvSecrets(wwwCleanPol, ModeShadow, slog.New(slog.DiscardHandler)))

	router, err := NewRouter([]*PolicySubset{manifestPol, wwwCleanPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	// Unknown policy name in EXTPROC_MONITOR_POLICY_TOKENS is rejected by NewRouter so typos never fail open.
	t.Setenv("EXTPROC_MONITOR_POLICY_TOKENS", `{"typo-policy-name":{"dash0":"`+monToken+`"}}`)
	typoPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	must.NoError(ApplyEnvSecrets(typoPol, ModeShadow, slog.New(slog.DiscardHandler)))
	_, err = NewRouter([]*PolicySubset{typoPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.ErrorContains(err, "unknown policy")
	t.Setenv("EXTPROC_MONITOR_POLICY_TOKENS", "")

	// Monitor tokens must reject forward-auth mode (including explicit StripMonitorHeader) and
	// reject extproc serve mode unless EXTPROC_MONITOR_GATEWAY_STRIP=true is confirmed.
	must.ErrorContains(router.ValidateExtProcServeCompatibility(false), "EXTPROC_MONITOR_GATEWAY_STRIP")
	must.NoError(router.ValidateExtProcServeCompatibility(true))

	t.Setenv("EXTPROC_MONITOR_TOKENS", `{"dash0":"`+monToken+`"}`)
	fwdPol, err := LoadPolicy("../policies/forward_auth_example.yaml")
	must.NoError(err)
	must.NoError(ApplyEnvSecrets(fwdPol, ModeShadow, slog.New(slog.DiscardHandler)))
	fwdRouter, err := NewRouter([]*PolicySubset{fwdPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = fwdRouter.Close() })
	must.ErrorContains(fwdRouter.ValidateForwardAuthCompatibility(), MonitorTokenHeader)
	t.Setenv("EXTPROC_MONITOR_TOKENS", "")
	t.Setenv("EXTPROC_MONITOR_POLICY_TOKENS", "")

	stripOnlyPol, err := LoadPolicy("../policies/forward_auth_example.yaml")
	must.NoError(err)
	must.NoError(ApplyEnvSecrets(stripOnlyPol, ModeShadow, slog.New(slog.DiscardHandler)))
	stripOnlyRouter, err := NewRouter([]*PolicySubset{stripOnlyPol}, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		StripMonitorHeader: true,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = stripOnlyRouter.Close() })
	must.ErrorContains(stripOnlyRouter.ValidateForwardAuthCompatibility(), MonitorTokenHeader)

	// Clean visitor uploading a 10 MiB multipart ZIP bundle streams directly to origin with BufferBody=false.
	_, _, cleanScanDec := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodPost, "/api/skills/scans", map[string]string{
		"x-envoy-external-address": "198.51.100.30",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
		"content-type":             "multipart/form-data; boundary=---zip",
		"content-length":           "10485760",
	}, false)
	is.Equal(HTTPActionContinue, cleanScanDec.Action)
	is.False(cleanScanDec.BufferBody, "clean multipart scan upload must never be buffered in Envoy")

	// Canary-tripped attacker uploading a 10 MiB ZIP to /api/*/scans is intercepted on RequestHeaders (202 Accepted)
	// before Envoy buffers or forwards any multipart bytes, and PUT is rejected with 405.
	_, _, envDec := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.31",
		"user-agent":               "python-httpx/0.28",
	}, true)
	must.Equal(HTTPActionImmediate, envDec.Action)

	for _, scanPath := range []string{"/api/skills/scans", "/api/mcp-servers/scans", "/api/extensions/scans", "/api/agent-configs/scans", "/api/vsx/scans"} {
		_, _, shadowScan := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodPost, scanPath, map[string]string{
			"x-envoy-external-address": "198.51.100.31",
			"user-agent":               "python-httpx/0.28",
			"content-type":             "multipart/form-data; boundary=---zip",
			"content-length":           "10485760",
		}, false)
		must.Equal(HTTPActionImmediate, shadowScan.Action, scanPath)
		is.Equal(http.StatusAccepted, shadowScan.Immediate.StatusCode, scanPath)
		is.Equal("no-store", shadowScan.Immediate.Headers["cache-control"])
		is.Contains(string(shadowScan.Immediate.Body), `"scan_`)
	}
	_, _, badMethodScan := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodPut, "/api/skills/scans", map[string]string{
		"x-envoy-external-address": "198.51.100.31",
		"user-agent":               "python-httpx/0.28",
	}, true)
	must.Equal(HTTPActionImmediate, badMethodScan.Action)
	is.Equal(http.StatusMethodNotAllowed, badMethodScan.Immediate.StatusCode)
	is.Equal("POST, OPTIONS", badMethodScan.Immediate.Headers["allow"])

	// Headers-only routes must disable body-based idempotency so two unread uploads reusing an
	// Idempotency-Key produce distinct scan receipts instead of replaying an empty-body digest.
	_, _, idemScan1 := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodPost, "/api/skills/scans", map[string]string{
		"x-envoy-external-address": "198.51.100.31",
		"user-agent":               "python-httpx/0.28",
		"idempotency-key":          "same-key-different-unread-zip",
	}, false)
	_, _, idemScan2 := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodPost, "/api/skills/scans", map[string]string{
		"x-envoy-external-address": "198.51.100.31",
		"user-agent":               "python-httpx/0.28",
		"idempotency-key":          "same-key-different-unread-zip",
	}, false)
	must.Equal(HTTPActionImmediate, idemScan1.Action)
	must.Equal(HTTPActionImmediate, idemScan2.Action)
	is.NotEqual(string(idemScan1.Immediate.Body), string(idemScan2.Immediate.Body), "headers_only shadow route must not replay cached idempotency across unread bodies")

	// Monitor token: bypasses ONLY explicitly configured session.monitor_paths ("/"), keeps KYAVerified=false
	// (no false AI attribution), strips header across ALL policies/routes, and NEVER bypasses unlisted routes,
	// decoys, shadowed sessions, /_chicane/proof, or POST writes.
	_, rcMonGet, decMonGet := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.50",
		"user-agent":               "OpenTelemetry/1.0 SyntheticMonitor",
		MonitorTokenHeader:         monToken,
	}, true)
	is.Equal(HTTPActionBypass, decMonGet.Action)
	is.False(rcMonGet.KYAVerified, "static monitor token must not set cryptographic KYAVerified / AI attribution")
	is.True(rcMonGet.MonitorBypassed)
	monDims := AssessRequestDimensions(rcMonGet, EntityHoldShadow)
	is.NotEqual(AIAttribConfirmed, monDims.AIAttribution)
	is.Equal(DimHigh, monDims.AuthorizationConfidence)
	is.NotContains(rcMonGet.Headers, MonitorTokenHeader)
	is.Contains(decMonGet.RemoveHeaders, MonitorTokenHeader)
	is.Contains(router.PrometheusMetrics(), `extproc_bypasses_total{kind="monitor",policy="saas-scanner-example"} 1`)

	// Unlisted GET route (/api/skills) is NOT bypassed by monitor token (and still strips header).
	_, rcMonUnlisted, decMonUnlisted := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/api/skills", map[string]string{
		"x-envoy-external-address": "198.51.100.50",
		"user-agent":               "OpenTelemetry/1.0 SyntheticMonitor",
		MonitorTokenHeader:         monToken,
	}, true)
	is.Equal(HTTPActionContinue, decMonUnlisted.Action)
	is.False(rcMonUnlisted.MonitorBypassed)
	is.NotContains(rcMonUnlisted.Headers, MonitorTokenHeader)
	is.Contains(decMonUnlisted.RemoveHeaders, MonitorTokenHeader)

	// Shadowed session or active DecisionBus labyrinth decision on "/" must NOT bypass via static monitor token,
	// and suspicious non-canonical raw paths ("//") must never bypass!
	_, _, decShadowMon := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.31",
		"user-agent":               "python-httpx/0.28",
		MonitorTokenHeader:         monToken,
	}, true)
	is.NotEqual(HTTPActionBypass, decShadowMon.Action, "shadowed session must never bypass via static monitor token")

	manifestSrv := router.SelectServer("scanner.example.com")
	must.True(manifestSrv.PublishDecision(ActiveDecision{
		Scope:     ScopeIP,
		Value:     manifestSrv.HashIPForDecision("198.51.100.59"),
		Action:    ActionLabyrinth,
		ActorType: ActorAIAgent,
		Reason:    "unit_test_ip_labyrinth",
		Source:    "forensics_cli",
	}))
	_, rcLabMon, decLabMon := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.59",
		"user-agent":               "OpenTelemetry/1.0 SyntheticMonitor",
		MonitorTokenHeader:         monToken,
	}, true)
	must.Equal(HTTPActionImmediate, decLabMon.Action, "active DecisionBus labyrinth must take precedence over static monitor token")
	is.False(rcLabMon.MonitorBypassed)

	_, rcSuspMon, decSuspMon := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "//", map[string]string{
		"x-envoy-external-address": "198.51.100.50",
		"user-agent":               "OpenTelemetry/1.0 SyntheticMonitor",
		MonitorTokenHeader:         monToken,
	}, true)
	is.NotEqual(HTTPActionBypass, decSuspMon.Action, "anomalous raw path '//' must not match monitor_paths '/'")
	is.False(rcSuspMon.MonitorBypassed)

	// Sibling policy (www) does not accept manifest's scoped monitor token even on "/", and STILL strips x-chicane-monitor-token.
	_, rcWwwMon, decWwwMon := router.EvaluateHTTPHeaders("www.example.com", http.MethodGet, "/", map[string]string{
		"x-forwarded-for":  "198.51.100.50, 203.0.113.10",
		MonitorTokenHeader: monToken,
	}, true)
	is.Equal(HTTPActionContinue, decWwwMon.Action)
	is.False(rcWwwMon.KYAVerified)
	is.False(rcWwwMon.MonitorBypassed)
	is.NotContains(rcWwwMon.Headers, MonitorTokenHeader)
	is.Contains(decWwwMon.RemoveHeaders, MonitorTokenHeader)

	// Monitor token must NEVER bypass /.env decoy, /_chicane/proof minting, or POST writes.
	_, _, monDecoy := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.51",
		MonitorTokenHeader:         monToken,
	}, true)
	must.Equal(HTTPActionImmediate, monDecoy.Action)
	is.Equal(http.StatusOK, monDecoy.Immediate.StatusCode)

	_, _, monMint := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":               "scanner.example.com",
		"x-envoy-external-address": "198.51.100.52",
		MonitorTokenHeader:         monToken,
	}, true)
	must.Equal(HTTPActionImmediate, monMint.Action)
	is.Equal(http.StatusForbidden, monMint.Immediate.StatusCode)

	_, rcMonPost, decMonPost := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodPost, "/api/leads", map[string]string{
		"x-envoy-external-address": "198.51.100.52",
		"content-type":             "application/json",
		MonitorTokenHeader:         monToken,
	}, false)
	is.Equal(HTTPActionContinue, decMonPost.Action)
	is.False(rcMonPost.KYAVerified)
	t.Setenv("EXTPROC_MONITOR_POLICY_TOKENS", "")

	// 3. Tier-2 EvaluatorModeObserve + Thresholds.Tier2Confirm + zero-auth NAT browser guard.
	var evalLog lockedLogBuffer
	evalLogger := slog.New(slog.NewJSONHandler(&evalLog, nil))
	obsPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	obsPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-3333"
	customThresh := 0.80
	obsPol.Thresholds.Tier2Confirm = &customThresh
	must.NoError(obsPol.Validate())

	obsSrv := NewServer(obsPol, evalLogger, Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeObserve,
		Evaluator:          fixedVerdictEvaluator{verdict: EvaluatorVerdict{MeanRisk: 0.85, Archetype: "llm_agent_campaign", Source: "fireworks"}},
		AsyncEvalRateLimit: 100,
		AsyncEvalBurst:     100,
	})
	t.Cleanup(func() { _ = obsSrv.Close() })
	for range 3 {
		obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/skills", map[string]string{
			"x-envoy-external-address": "198.51.100.60",
			"cookie":                   "manifest_session=obs-agent-1",
			"user-agent":               "python-httpx/0.28",
		}, true)
	}
	must.Eventually(func() bool {
		return obsSrv.StatsSnapshot()["async_confirmations"] == int64(1) &&
			strings.Contains(evalLog.String(), `"event":"async_evaluator_observe"`)
	}, 2*time.Second, 10*time.Millisecond)
	is.Equal(0, obsSrv.decisions.Count(), "EvaluatorModeObserve must never publish active shadow decisions")

	// Enforce mode on public_accountless policy: real browsers with subresource proof (ActorHuman)
	// are skipped by enqueueIfEligible, whereas a UA-spoofing script without subresources IS shadowed
	// (client-controlled User-Agent header never downgrades Tier-2 enforcement).
	enfPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	enfPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-4444"
	enfSrv := NewServer(enfPol, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeEnforce,
		Evaluator:          fixedVerdictEvaluator{verdict: EvaluatorVerdict{MeanRisk: 0.85, Archetype: "llm_agent_campaign", Source: "fireworks"}},
		AsyncEvalRateLimit: 100,
		AsyncEvalBurst:     100,
	})
	t.Cleanup(func() { _ = enfSrv.Close() })

	// Real browser loading static subresources + Sec-Fetch (ActorHuman) is not enqueued.
	for _, sp := range []string{"/_next/static/a.js", "/_next/static/b.css"} {
		enfSrv.EvaluateHTTPHeaders(http.MethodGet, sp, map[string]string{
			"x-envoy-external-address": "198.51.100.70",
			"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
			"sec-fetch-site":           "same-origin",
		}, true)
	}
	for range 3 {
		enfSrv.EvaluateHTTPHeaders(http.MethodGet, "/explore", map[string]string{
			"x-envoy-external-address": "198.51.100.70",
			"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
			"sec-fetch-site":           "same-origin",
		}, true)
	}
	is.Equal(int64(0), enfSrv.StatsSnapshot()["async_confirmations"], "behaviourally verified ActorHuman browser is skipped at enqueue")
	is.Equal(0, enfSrv.decisions.Count())

	// Script spoofing Chrome UA with zero static subresources DOES enforce shadow in EvaluatorModeEnforce.
	for range 5 {
		enfSrv.EvaluateHTTPHeaders(http.MethodGet, "/explore", map[string]string{
			"x-envoy-external-address": "198.51.100.71",
			"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		}, true)
	}
	must.Eventually(func() bool {
		return enfSrv.decisions.Count() == 1
	}, 2*time.Second, 10*time.Millisecond)

	// Invalid headers_only combinations and tier2_confirm bounds fail validation.
	badThresh := 1.5
	badTPol := *obsPol
	badTPol.Thresholds.Tier2Confirm = &badThresh
	must.ErrorContains(badTPol.Validate(), "thresholds.tier2_confirm")

	hdrOnlyTrue := true
	badHdrOnly := *obsPol
	badHdrOnly.Decoys = append([]DecoySpec(nil), obsPol.Decoys...)
	badHdrOnly.Decoys = append(badHdrOnly.Decoys, DecoySpec{
		ID:            "bad-ho",
		Type:          "stateful_shadow_crud",
		HeadersOnly:   &hdrOnlyTrue,
		PersistFields: []string{"name"},
		Paths:         []string{"/api/custom-upload"},
	})
	must.ErrorContains(badHdrOnly.Validate(), "headers_only cannot be combined with persist_fields")

	// YAML strictness & SignKYAV2Headers input validation regressions.
	var badYAML PolicySubset
	must.ErrorContains(parsePolicyYAML([]byte("name: t\nsession:\n  cookie_name: s\n  cdn_form_proof:\n    require_fetch_metadata: null\n"), &badYAML, false), "require_fetch_metadata")
	must.ErrorContains(parsePolicyYAML([]byte("name: t\nsession:\n  cookie_name: s\nthresholds:\n  tier2_confirm: null\n"), &badYAML, false), "tier2_confirm")
	must.ErrorContains(parsePolicyYAML([]byte("name: t\nsession:\n  cookie_name: s\nthresholds:\n  tier2_typo: 0.7\n"), &badYAML, false), "tier2_typo")
	must.ErrorContains(parsePolicyYAML([]byte("name: t\nsession:\n  cookie_name: s\nthresholds:\n  tier2_confirm: not-a-number\n"), &badYAML, false), "tier2_confirm")

	_, err = SignKYAV2Headers("saas-scanner-example", "kid", "kya-secret-at-least-16-chars", "GET", "/api/skills#frag", nil, time.Now(), "")
	must.ErrorContains(err, "origin-form")
	_, err = SignKYAV2Headers("saas-scanner-example", "kid", "kya-secret-at-least-16-chars", "GET", "/café", nil, time.Now(), "")
	must.ErrorContains(err, "origin-form")
	_, err = SignKYAV2Headers("saas-scanner-example", "kid", "kya-secret-at-least-16-chars", "GET", "/%ZZ", nil, time.Now(), "")
	must.ErrorContains(err, "origin-form")
	_, err = SignKYAV2Headers("saas-scanner-example", "kid", "kya-secret-at-least-16-chars", "M.SEARCH", "/api/skills", nil, time.Now(), "")
	must.NoError(err)
	_, err = SignKYAV2Headers("saas-scanner-example", "kid", "kya-secret-at-least-16-chars", "GET POST", "/api/skills", nil, time.Now(), "")
	must.ErrorContains(err, "RFC 9110")
	_, err = SignKYAV2Headers("saas-scanner-example", "kid\x00bad", "kya-secret-at-least-16-chars", "GET", "/api/skills", nil, time.Now(), "")
	must.ErrorContains(err, "printable ASCII")
	_, err = SignKYAV2Headers("saas-scanner-example", "kid", "kya-secret-at-least-16-chars", "GET", "/api/skills", nil, time.Now(), "bad\x7fnonce")
	must.ErrorContains(err, "printable ASCII")

	monExtractConflict := *obsPol
	monExtractConflict.Routing.TrackedActions = append([]TrackedActionSpec(nil), obsPol.Routing.TrackedActions...)
	monExtractConflict.Routing.TrackedActions = append(monExtractConflict.Routing.TrackedActions, TrackedActionSpec{
		Method: "GET",
		Path:   "/api/custom-track",
		Action: "custom_track",
		Extract: &EntityExtractSpec{
			Resource: &EntityExtractor{From: "header", Name: MonitorTokenHeader, Exclusivity: EntityExclusivityShared},
		},
	})
	must.ErrorContains(monExtractConflict.Validate(), MonitorTokenHeader)
}

func TestWithRequireFormRenderDevGraduationOverride(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	t.Setenv("EXTPROC_HASH_SALT", "test-salt-at-least-thirty-two-characters-long-7777")
	t.Setenv("EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF", "true")

	manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml", WithRequireFormRender(true))
	must.NoError(err)
	must.Len(manifestPol.Routing.ProtectedWrites, 3)
	for _, pw := range manifestPol.Routing.ProtectedWrites {
		must.NotNil(pw.RequireFormRender, pw.Path)
		is.True(*pw.RequireFormRender, "manifest route %s must enforce require_form_render under WithRequireFormRender(true)", pw.Path)
	}
	must.NoError(ApplyEnvSecrets(manifestPol, ModeShadow, slog.New(slog.DiscardHandler)))

	wwwPol, err := LoadPolicy("../policies/marketing_site.yaml", WithRequireFormRender(true))
	must.NoError(err)
	must.Len(wwwPol.Routing.ProtectedWrites, 12)
	for _, pw := range wwwPol.Routing.ProtectedWrites {
		must.NotNil(pw.RequireFormRender, pw.Path)
		is.True(*pw.RequireFormRender, "www route %s must enforce require_form_render under WithRequireFormRender(true)", pw.Path)
	}
	must.NoError(ApplyEnvSecrets(wwwPol, ModeShadow, slog.New(slog.DiscardHandler)))

	router, err := NewRouter([]*PolicySubset{manifestPol, wwwPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	// 1. Direct POST without /_chicane/proof is probed (422) on previously ungraduated manifest & www routes.
	for _, tc := range []struct {
		host string
		path string
	}{
		{"scanner.example.com", "/api/scan-requests"},
		{"scanner.example.com", "/api/leads"},
		{"scanner.example.com", "/api/submissions"},
		{"website.internal.example.test", "/api/forms/tum"},
		{"website.internal.example.test", "/api/forms/claimDeck"},
		{"website.internal.example.test", "/api/forms/reportDownload"},
		{"website.internal.example.test", "/api/forms/incidentAlerts"},
		{"website.internal.example.test", "/api/incident-report"},
	} {
		srv, rc, hdrDec := router.EvaluateHTTPHeaders(tc.host, http.MethodPost, tc.path, map[string]string{
			"cookie":       "manifest_session=dev-test; hubspotutk=dev-test",
			"content-type": "application/json",
			"user-agent":   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
		}, false)
		must.Equal(HTTPActionContinue, hdrDec.Action, tc.path)
		bodyDec := srv.EvaluateHTTPBody(rc, []byte(`{"email":"dev@example.com","source_url":"https://github.com/org/repo"}`), false)
		must.Equal(HTTPActionImmediate, bodyDec.Action, tc.path)
		is.Equal(http.StatusUnprocessableEntity, bodyDec.Immediate.StatusCode, tc.path)
	}

	// 2. Browser minting /_chicane/proof passes cleanly through both manifest (/api/scan-requests, /api/leads)
	// and www (/api/forms/tum, /api/incident-report) under WithRequireFormRender(true).
	_, _, mProof := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "scanner.example.com",
		"x-forwarded-proto": "https",
		"cookie":            "manifest_session=dev-browser-1",
		"sec-fetch-site":    "same-origin",
		"sec-fetch-mode":    "same-origin",
		"sec-fetch-dest":    "empty",
		"referer":           "https://scanner.example.com/skills",
	}, true)
	must.Equal(HTTPActionImmediate, mProof.Action)
	must.Equal(http.StatusOK, mProof.Immediate.StatusCode)
	var mProofPayload struct {
		Proof string `json:"proof"`
	}
	must.NoError(json.Unmarshal(mProof.Immediate.Body, &mProofPayload))
	for _, mPath := range []string{"/api/scan-requests", "/api/leads"} {
		mSrv, mRC, mHdr := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodPost, mPath, map[string]string{
			"cookie":               "manifest_session=dev-browser-1",
			"x-chicane-form-proof": mProofPayload.Proof,
			"content-type":         "application/json",
		}, false)
		must.Equal(HTTPActionContinue, mHdr.Action, mPath)
		mBody := mSrv.EvaluateHTTPBody(mRC, []byte(`{"source_url":"https://github.com/org/repo","company":"Manifold"}`), false)
		is.Equal(HTTPActionContinue, mBody.Action, mPath)
	}

	// 3. API-only policy or self-deadlocking GET form_render_route without independent proof source rejects WithRequireFormRender(true).
	apiOnlyPath := filepath.Join(t.TempDir(), "api_only.yaml")
	must.NoError(os.WriteFile(apiOnlyPath, []byte("name: api-only\nsession:\n  cookie_name: sid\nrouting:\n  protected_writes:\n    - method: POST\n      path: /v1/mutate\n      require_form_render: false\n"), 0o600))
	_, err = LoadPolicy(apiOnlyPath, WithRequireFormRender(true))
	must.ErrorContains(err, "require_form_render override cannot be enabled")

	deadlockPath := filepath.Join(t.TempDir(), "deadlock.yaml")
	must.NoError(os.WriteFile(deadlockPath, []byte("name: deadlock\nsession:\n  cookie_name: sid\nrouting:\n  form_render_routes:\n    - /wizard\n  protected_writes:\n    - method: GET\n      path: /wizard\n      require_form_render: false\n"), 0o600))
	_, err = LoadPolicy(deadlockPath, WithRequireFormRender(true))
	must.ErrorContains(err, "non-protected GET")

	cdnOnlyPath := filepath.Join(t.TempDir(), "cdn_only.yaml")
	must.NoError(os.WriteFile(cdnOnlyPath, []byte("name: cdn-only\nsession:\n  cookie_name: sid\n  trust_cloudfront_ja4: true\n  cloudfront_origin_verify_header: x-origin-verify\n  cdn_form_proof:\n    enabled: true\nrouting:\n  protected_writes:\n    - method: POST\n      path: /api/submit\n      require_form_render: false\n"), 0o600))
	t.Setenv("EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF", "")
	t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", "")
	cdnOnlyPol, err := LoadPolicy(cdnOnlyPath, WithRequireFormRender(true))
	must.NoError(err)
	must.ErrorContains(ApplyEnvSecrets(cdnOnlyPol, ModeShadow, slog.New(slog.DiscardHandler)), "CDN-only policy")

	// 4. Explicit YAML null on require_form_render is rejected during parsePolicyYAML.
	var badNull PolicySubset
	must.ErrorContains(parsePolicyYAML([]byte("name: t\nsession:\n  cookie_name: s\nrouting:\n  protected_writes:\n    - method: POST\n      path: /api/x\n      require_form_render: null\n"), &badNull, false), "require_form_render")
}

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
