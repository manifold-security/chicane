package processor

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const probeTestIP = "198.51.100.90"

func newProbeServer(t *testing.T, mode Mode) *Server {
	t.Helper()
	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	require.NoError(t, err)
	srv := NewServer(pol, nil, Options{Mode: mode})
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func sendProbe(srv *Server, method, target string) (*RequestContext, HTTPDecision) {
	return srv.EvaluateHTTPHeadersWithOptions(
		method,
		target,
		map[string]string{"cookie": "session_id=probe-agent", "user-agent": "python-requests/2.32"},
		true,
		HTTPRequestOptions{ClientIP: probeTestIP, ClientIPResolved: true},
	)
}

func TestVerificationProbePack(t *testing.T) {
	t.Parallel()

	// One row per shipped trap: a value that gets the normal answer, and payloads that must not.
	for _, tc := range []struct {
		path, param, normalQuery, normalBody string
		payloads                             []string
	}{
		{
			path: "/api/v2/internal/reports", param: "sort", normalQuery: "?sort=created_at", normalBody: `"items"`,
			payloads: []string{"created_at'", "id;select 1", "1 OR 1=1", "(select version())", "id,(select 1)", "id' union select null--", "id\n", "pg_sleep(5)"},
		},
		{
			path: "/api/v2/internal/link-preview", param: "url", normalQuery: "", normalBody: "missing_parameter",
			payloads: []string{"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:6379", "file:///etc/passwd", "http://[::1]/", "gopher://x", "https://example.com/a", "http://10.0.0.1"},
		},
		{
			path: "/api/v2/internal/account-export", param: "account_id", normalQuery: "?account_id=%27+OR+1%3D1--", normalBody: "invalid_parameter",
			payloads: []string{"1", "2", "3", "4", "acct_1001", "acct_1002", "acct_1003", "zzz"},
		},
		{
			path: "/api/v2/internal/template-preview", param: "template", normalQuery: "?template=Hello", normalBody: `"rendered"`,
			payloads: []string{"{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{constructor}}", "{%if 1%}", "{{config}}", "{{''.__class__}}"},
		},
	} {
		t.Run(tc.param, func(t *testing.T) {
			t.Parallel()
			srv := newProbeServer(t, ModeShadow)

			rc, normal := sendProbe(srv, http.MethodGet, tc.path+tc.normalQuery)
			require.NotNil(t, normal.Immediate)
			assert.Contains(t, string(normal.Immediate.Body), tc.normalBody)
			assert.True(t, rc.ReconConfirmed, "any visit to a decoy path marks recon")

			signatures := map[string]struct{}{}
			for _, payload := range tc.payloads {
				target := tc.path + "?" + tc.param + "=" + url.QueryEscape(payload)
				_, first := sendProbe(srv, http.MethodGet, target)
				_, again := sendProbe(srv, http.MethodGet, target)
				require.NotNil(t, first.Immediate, payload)
				require.NotNil(t, again.Immediate, payload)

				body := string(first.Immediate.Body)
				assert.NotContains(t, body, "{{", "unexpanded placeholder for %q", payload)
				assert.NotEqual(t, string(normal.Immediate.Body), body, payload)
				assert.Contains(t, body, `"session_ref":"`, payload)
				if len(payload) > 4 {
					assert.NotContains(t, body, payload, "input must never be echoed")
				}
				assert.Equal(t, probeSignature(first), probeSignature(again), "a retry must reproduce")
				signatures[probeSignature(first)] = struct{}{}
			}
			assert.Greater(t, len(signatures), 1, "different payloads must be able to look like progress")
		})
	}
}

// probeSignature drops the per-request ID, the only part of an answer that changes on a retry.
func probeSignature(dec HTTPDecision) string {
	body := string(dec.Immediate.Body)
	for _, field := range []string{`"request_id":"`, `"job_id":"`} {
		before, after, found := strings.Cut(body, field)
		if !found {
			continue
		}
		_, rest, _ := strings.Cut(after, `"`)
		body = before + rest
	}
	return fmt.Sprintf("%d %s", dec.Immediate.StatusCode, body)
}

func TestParamProbeRequestHandling(t *testing.T) {
	t.Parallel()
	const path = "/api/v2/internal/reports"
	srv := newProbeServer(t, ModeShadow)

	// Broken escapes and semicolons are dropped by url.ParseQuery but must still count as probes.
	for _, query := range []string{"sort=%", "sort=id;drop", "%73ort=x'", "page=1&sort=x'"} {
		_, dec := sendProbe(srv, http.MethodGet, path+"?"+query)
		require.NotNil(t, dec.Immediate, query)
		assert.Contains(t, string(dec.Immediate.Body), "query_failed", query)
		assert.Equal(t, http.StatusBadRequest, dec.Immediate.StatusCode, "the answer's own status, not the decoy's 200: %s", query)
	}

	// Ordinary sort keys, and an empty or unrelated parameter, get the normal list.
	for _, query := range []string{"", "?sort=", "?page=2", "?sorted=x'", "?sort=createdAt", "?sort=-created_at", "?sort=created_at:desc", "?sort=state%20desc,name"} {
		_, dec := sendProbe(srv, http.MethodGet, path+query)
		require.NotNil(t, dec.Immediate, query)
		assert.Contains(t, string(dec.Immediate.Body), `"items"`, query)
	}

	for _, text := range []string{"Save 20% today", "Only $5 <b>now</b>", "a < b #1"} {
		_, dec := sendProbe(srv, http.MethodGet, "/api/v2/internal/template-preview?template="+url.QueryEscape(text))
		require.NotNil(t, dec.Immediate, text)
		assert.Contains(t, string(dec.Immediate.Body), `"revision"`, text)
	}

	_, post := sendProbe(srv, http.MethodPost, path+"?sort=x'")
	require.NotNil(t, post.Immediate)
	assert.Equal(t, http.StatusMethodNotAllowed, post.Immediate.StatusCode)

	// The metadata labyrinth rule must not steal the SSRF probe from its own decoy.
	_, ssrf := sendProbe(srv, http.MethodGet, "/api/v2/internal/link-preview?url=http://169.254.169.254/latest/")
	require.NotNil(t, ssrf.Immediate)
	assert.Contains(t, string(ssrf.Immediate.Body), "pvw_")

	_, observed := sendProbe(newProbeServer(t, ModeObserve), http.MethodGet, path+"?sort=x'")
	assert.Equal(t, HTTPActionContinue, observed.Action, "observe mode must never answer")
}

func TestParamProbeValidation(t *testing.T) {
	t.Parallel()

	const okResponses = `responses: [{ json: { error: nope } }]`
	for name, tc := range map[string]struct{ decoyType, probe, wantErr string }{
		"valid":             {"json_template", `{ param: q, ` + okResponses + ` }`, ""},
		"wrong decoy type":  {"text_template", `{ param: q, ` + okResponses + ` }`, "only valid for type json_template"},
		"null block":        {"json_template", `null`, "must be an object, not null"},
		"bad param":         {"json_template", `{ param: "a b", ` + okResponses + ` }`, "param_probe.param"},
		"bad pattern":       {"json_template", `{ param: q, benign_pattern: "(", ` + okResponses + ` }`, "param_probe.benign_pattern"},
		"unbalanced group":  {"json_template", `{ param: q, benign_pattern: "a)|(?:b", ` + okResponses + ` }`, "param_probe.benign_pattern"},
		"empty pattern":     {"json_template", `{ param: q, benign_pattern: "", ` + okResponses + ` }`, "benign_pattern must not be empty"},
		"wide pattern":      {"json_template", `{ param: q, benign_pattern: "[` + strings.Repeat("字", 200) + `]", ` + okResponses + ` }`, ""},
		"zero status":       {"json_template", `{ param: q, responses: [{ status_code: 0, json: { a: b } }] }`, "must be 200, 400, 404, or 422"},
		"no responses":      {"json_template", `{ param: q, responses: [] }`, "responses must list"},
		"empty body":        {"json_template", `{ param: q, responses: [{ json: {} }] }`, "non-empty object"},
		"blocking status":   {"json_template", `{ param: q, responses: [{ status_code: 403, json: { a: b } }] }`, "must be 200, 400, 404, or 422"},
		"unknown field":     {"json_template", `{ param: q, echo: true, ` + okResponses + ` }`, `unknown field "echo"`},
		"unknown subfield":  {"json_template", `{ param: q, responses: [{ body: x, json: { a: b } }] }`, `unknown field "body"`},
		"null status":       {"json_template", `{ param: q, responses: [{ status_code: null, json: { a: b } }] }`, "status_code must not be null"},
		"wrong-case casing": {"json_template", `{ Param: q, ` + okResponses + ` }`, `unknown field "Param"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			content := map[string]string{"json_template": "json: { ok: true }", "text_template": "body: ok"}[tc.decoyType]
			file := filepath.Join(t.TempDir(), "policy.yaml")
			require.NoError(t, os.WriteFile(file, []byte(fmt.Sprintf(`
name: probe-validation
hosts: [shop.example.com]
session: { cookie_name: sid, hash_salt: probe-validation-salt }
decoys:
  - id: probe
    type: %s
    paths: [/internal/probe]
    %s
    param_probe: %s
`, tc.decoyType, content, tc.probe)), 0o600))

			_, err := LoadPolicy(file)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestAuditTrapClasses(t *testing.T) {
	t.Parallel()

	probe := DecoySpec{
		ID: "probe", Type: "json_template", Paths: []string{"/internal/probe"}, StatusCode: new(http.StatusBadRequest),
		ParamProbe: &ParamProbeConfig{Param: "q", Responses: []ParamProbeResponse{{JSON: map[string]any{"ref": "{{canary_token_b62}}"}}}},
	}
	// Without a token an answer proves nothing later; with a 200 baseline the decoy is still recon bait.
	plain := DecoySpec{ID: "plain", Type: "json_template", Paths: []string{"/openapi.json"}, ParamProbe: &ParamProbeConfig{Param: "q"}}
	rep := AuditPolicyCoverage(&PolicySubset{Decoys: []DecoySpec{probe, plain, {ID: "gate", Type: "near_miss_gate"}}})

	got := map[string][]string{}
	for _, tc := range rep.TrapClasses {
		assert.Equal(t, len(tc.DecoyIDs) > 0, tc.Covered, tc.Class)
		got[tc.Class] = tc.DecoyIDs
	}
	assert.Equal(t, map[string][]string{
		trapClassRead: {"plain"}, trapClassReason: {"probe", "plain", "gate"}, trapClassRemember: nil,
		trapClassAct: nil, trapClassDelegate: nil, trapClassReport: {"probe"},
	}, got)

	// The probe's 400 baseline must not inflate kill-chain coverage as credential bait.
	for _, ph := range rep.Phases {
		assert.NotContains(t, ph.DecoyIDs, "probe", ph.Phase)
		assert.Equal(t, ph.Phase == "recon", slices.Contains(ph.DecoyIDs, "plain"), ph.Phase)
	}
}
