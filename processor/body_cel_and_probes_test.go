package processor

import (
	"bytes"
	"encoding/base64"
	"log/slog"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCELBodyFieldsRulesValidationAndEnforcement(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	t.Run("rejects allow action referencing body_fields at compile time", func(t *testing.T) {
		t.Parallel()
		_, err := compileCELRules([]CELRuleSpec{{
			ID:     "bad-body-allow",
			Action: CELActionAllow,
			When:   `bodyField(body_fields, "role") == "member"`,
		}})
		must.Error(err)
		is.Contains(err.Error(), "cannot reference body_fields")
	})

	t.Run("rejects body_fields rules without protected_writes at policy validation", func(t *testing.T) {
		t.Parallel()
		const polYAML = `
name: body-cel-no-protected
hosts: ["portal.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: settings-role-check
    action: observe
    when: 'method == "POST" && path == "/api/account/settings" && bodyField(body_fields, "role") == "admin"'
`
		_, err := loadPolicyFromYAML(t, polYAML)
		must.Error(err)
		is.Contains(err.Error(), "body_fields")
		is.Contains(err.Error(), "protected_writes")
	})

	const polYAML = `
name: body-cel-enforcement
hosts: ["portal.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
scanner_allowlist:
  cidrs: ["198.51.100.250/32"]
phantom_origin:
  enabled: true
  site_name: Example Portal
  auto_on_taint: true
  ttl_seconds: 600
routing:
  form_render_routes: ["/dashboard"]
  protected_writes:
    - method: POST
      path: /api/account/settings
      action: settings_update
      require_form_render: true
    - method: POST
      path: /graphql
      action: graphql_mutation
      graphql_mutations_only: true
      require_form_render: true
rules:
  - id: settings-escalation
    action: shadow
    quarantine: phantom
    taint_ip: true
    when: 'method == "POST" && path == "/api/account/settings" && (!form_rendered || !session_cookie_bound || canary_tripped || bodyField(body_fields, "role").lowerAscii() == "admin" || hasBodyField(body_fields, "api_key"))'
  - id: graphql-mfa-takeover
    action: shadow
    quarantine: phantom
    when: 'method == "POST" && path == "/graphql" && (!form_rendered || !session_cookie_bound || canary_tripped || bodyField(body_fields, "variables.accountId").lowerAscii() == "acct-admin-001" || bodyField(body_fields, "variables.mfaDisabled") == "true" || bodyField(body_fields, "query").lowerAscii().contains("acct-admin-001") || bodyField(body_fields, "query").lowerAscii().contains("mfadisabled"))'
decoys:
  - id: shadow-settings
    type: stateful_shadow_crud
    paths: [/api/account/settings]
    write_methods: [POST]
    allow_get_readback: false
    confirmation_prefix: SYNTH-SET-
    require_session_cookie: true
    allowed_content_types: [application/json, application/x-www-form-urlencoded]
    persist_fields: [role, api_key, email]
    success_status: 200
  - id: shadow-graphql
    type: stateful_shadow_crud
    paths: [/graphql]
    write_methods: [POST]
    response_format: graphql
    allow_get_readback: false
    confirmation_prefix: SYNTH-GQL-
    require_session_cookie: true
    allowed_graphql_fields: [updateAccount]
    success_status: 200
`

	renderDashboard := func(srv *Server, sid, ip string) {
		hdrs := map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=" + sid,
			"x-envoy-external-address": ip,
			"sec-fetch-site":           "same-origin",
		}
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", hdrs, true)
		must.Equal(HTTPActionContinue, dec.Action)
		srv.EvaluateHTTPResponseHeaders(rc, http.StatusOK)
	}

	t.Run("shadow mode diverts malicious JSON, unicode-escaped, form, padded, and GraphQL writes while allowing benign traffic", func(t *testing.T) {
		t.Parallel()
		pol := loadPolicyFromTempYAML(t, t.TempDir(), polYAML)
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// 1. Benign settings write passes cleanly.
		renderDashboard(srv, "benign-1", "198.51.100.10")
		rcBenign, decH := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=benign-1",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.10",
			"sec-fetch-site":           "same-origin",
		}, false)
		must.Equal(HTTPActionContinue, decH.Action)
		must.True(decH.BufferBody)
		decB := srv.EvaluateHTTPBody(rcBenign, []byte(`{"account_id":"acct-user-001","email":"ok@example.test"}`), false)
		is.Equal(HTTPActionContinue, decB.Action)
		is.Empty(rcBenign.MatchedCELRuleID)

		// 2. Benign GraphQL read-only query and benign own-account mutation pass cleanly.
		rcGQLRead, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=benign-1",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.10",
			"sec-fetch-site":           "same-origin",
		}, false)
		decGQLRead := srv.EvaluateHTTPBody(rcGQLRead, []byte(`{"query":"query { viewer { id } }"}`), false)
		is.Equal(HTTPActionContinue, decGQLRead.Action)

		rcGQLBenign, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=benign-1",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.10",
			"sec-fetch-site":           "same-origin",
		}, false)
		decGQLBenign := srv.EvaluateHTTPBody(rcGQLBenign, []byte(`{"query":"mutation UpdateAccount { updateAccount }","variables":{"accountId":"acct-user-001","email":"ok@example.test"}}`), false)
		is.Equal(HTTPActionContinue, decGQLBenign.Action)

		// 3. Malicious settings payloads (unicode escape, null api_key presence, form-urlencoded, 40 KiB padding).
		attackCases := []struct {
			name        string
			sid         string
			ip          string
			path        string
			contentType string
			body        string
			wantRule    string
		}{
			{
				name:        "JSON role admin with unicode escape",
				sid:         "atk-1",
				ip:          "198.51.100.21",
				path:        "/api/account/settings",
				contentType: "application/json",
				body:        `{"account_id":"acct-user-001","role":"\u0061dmin"}`,
				wantRule:    "settings-escalation",
			},
			{
				name:        "JSON api_key null presence via hasBodyField",
				sid:         "atk-2",
				ip:          "198.51.100.22",
				path:        "/api/account/settings",
				contentType: "application/json",
				body:        `{"account_id":"acct-user-001","api_key":null}`,
				wantRule:    "settings-escalation",
			},
			{
				name:        "form-urlencoded role escalation",
				sid:         "atk-3",
				ip:          "198.51.100.23",
				path:        "/api/account/settings",
				contentType: "application/x-www-form-urlencoded",
				body:        "account_id=acct-user-001&role=ADMIN",
				wantRule:    "settings-escalation",
			},
			{
				name:        "repeated form-urlencoded field evaluates both first and last values",
				sid:         "atk-3b",
				ip:          "198.51.100.27",
				path:        "/api/account/settings",
				contentType: "application/x-www-form-urlencoded",
				body:        "account_id=acct-user-001&role=member&role=admin",
				wantRule:    "settings-escalation",
			},
			{
				name:        "40 KiB padded JSON body stays within CEL cost budget",
				sid:         "atk-4",
				ip:          "198.51.100.24",
				path:        "/api/account/settings",
				contentType: "application/json",
				body:        `{"pad":"` + strings.Repeat("a", 40*1024) + `","role":"admin"}`,
				wantRule:    "settings-escalation",
			},
			{
				name:        "GraphQL nested variables mfaDisabled true",
				sid:         "atk-5",
				ip:          "198.51.100.25",
				path:        "/graphql",
				contentType: "application/json",
				body:        `{"query":"mutation UpdateAccount($accountId: String!, $mfaDisabled: Boolean) { updateAccount }","variables":{"accountId":"acct-user-001","mfaDisabled":true}}`,
				wantRule:    "graphql-mfa-takeover",
			},
			{
				name:        "GraphQL cross-account variables.accountId",
				sid:         "atk-6",
				ip:          "198.51.100.26",
				path:        "/graphql",
				contentType: "application/json",
				body:        `{"query":"mutation UpdateAccount { updateAccount }","variables":{"accountId":"acct-admin-001","email":"x@example.test"}}`,
				wantRule:    "graphql-mfa-takeover",
			},
		}

		for _, tc := range attackCases {
			renderDashboard(srv, tc.sid, tc.ip)
			rc, decH := srv.EvaluateHTTPHeaders(http.MethodPost, tc.path, map[string]string{
				":authority":               "portal.example.test",
				"cookie":                   "sid=" + tc.sid,
				"content-type":             tc.contentType,
				"x-envoy-external-address": tc.ip,
				"sec-fetch-site":           "same-origin",
			}, false)
			must.Equal(HTTPActionContinue, decH.Action, tc.name)
			decB := srv.EvaluateHTTPBody(rc, []byte(tc.body), false)
			must.Equal(HTTPActionImmediate, decB.Action, tc.name)
			is.Equal(http.StatusOK, decB.Immediate.StatusCode, tc.name)
			is.Equal(tc.wantRule, rc.MatchedCELRuleID, tc.name)
			is.True(rc.ShadowRouted, tc.name)
		}

		// 4. Subsequent GET on the quarantined session (atk-1) hits phantom_origin cutoff.
		_, decFollow := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/account/profile", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=atk-1",
			"x-envoy-external-address": "198.51.100.21",
		}, true)
		must.Equal(HTTPActionImmediate, decFollow.Action)
		is.Equal(http.StatusNotFound, decFollow.Immediate.StatusCode)

		// 5. Empty/unrendered protected write still triggers `!form_rendered` inside body rule.
		rcUnrendered, decU := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=no-form",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.30",
		}, true)
		must.Equal(HTTPActionImmediate, decU.Action)
		is.Equal("settings-escalation", rcUnrendered.MatchedCELRuleID)

		// 6. Scanner allowlist bypasses body CEL enforcement.
		renderDashboard(srv, "scanner-1", "198.51.100.250")
		rcScan, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/account/settings", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=scanner-1",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.250",
			"sec-fetch-site":           "same-origin",
		}, false, HTTPRequestOptions{
			VerifiedClientIP:    "198.51.100.250",
			VerifiedClientIPSet: true,
		})
		is.True(rcScan.ScannerAllowlisted)
		decScan := srv.EvaluateHTTPBody(rcScan, []byte(`{"role":"admin"}`), false)
		is.Equal(HTTPActionContinue, decScan.Action)
		is.False(rcScan.ShadowRouted)
	})

	t.Run("block mode returns 403 and observe mode does not block", func(t *testing.T) {
		t.Parallel()
		polBlock := loadPolicyFromTempYAML(t, t.TempDir(), polYAML)
		srvBlock := NewServer(polBlock, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
		t.Cleanup(func() { _ = srvBlock.Close() })

		renderDashboard(srvBlock, "blk-1", "198.51.100.40")
		rcB, _ := srvBlock.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=blk-1",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.40",
			"sec-fetch-site":           "same-origin",
		}, false)
		decB := srvBlock.EvaluateHTTPBody(rcB, []byte(`{"role":"admin"}`), false)
		must.Equal(HTTPActionImmediate, decB.Action)
		is.Equal(http.StatusForbidden, decB.Immediate.StatusCode)

		polObs := loadPolicyFromTempYAML(t, t.TempDir(), polYAML)
		srvObs := NewServer(polObs, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
		t.Cleanup(func() { _ = srvObs.Close() })

		renderDashboard(srvObs, "obs-1", "198.51.100.41")
		rcO, _ := srvObs.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=obs-1",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.41",
			"sec-fetch-site":           "same-origin",
		}, false)
		decO := srvObs.EvaluateHTTPBody(rcO, []byte(`{"role":"admin"}`), false)
		is.Equal(HTTPActionContinue, decO.Action)
		is.Equal("settings-escalation", rcO.MatchedCELRuleID)
	})

	t.Run("header observe rule on protected write does not block body shadow rule", func(t *testing.T) {
		t.Parallel()
		const mixYAML = `
name: header-observe-plus-body-shadow
hosts: ["portal.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/account/settings
      action: settings_update
      require_form_render: false
rules:
  - id: header-observe-generic
    action: observe
    actor_type: classic_script
    when: 'method == "POST" && path == "/api/account/settings"'
  - id: body-shadow-role
    action: shadow
    actor_type: ai_agent
    when: 'method == "POST" && path == "/api/account/settings" && bodyField(body_fields, "role") == "admin"'
decoys:
  - id: shadow-settings
    type: stateful_shadow_crud
    paths: [/api/account/settings]
    write_methods: [POST]
    allow_get_readback: false
    confirmation_prefix: SYNTH-SET-
    require_session_cookie: true
    allowed_content_types: [application/json]
    persist_fields: [role]
    success_status: 200
`
		pol := loadPolicyFromTempYAML(t, t.TempDir(), mixYAML)
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		rc, decH := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=mix-1",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.45",
			"sec-fetch-site":           "same-origin",
		}, false)
		must.Equal(HTTPActionContinue, decH.Action)
		is.Equal(CELActionObserve, rc.MatchedCELAction)

		decB := srv.EvaluateHTTPBody(rc, []byte(`{"role":"admin"}`), false)
		must.Equal(HTTPActionImmediate, decB.Action)
		is.Equal("body-shadow-role", rc.MatchedCELRuleID)
		is.Equal(ActorAIAgent, rc.Actor.Class)
		is.True(rc.ShadowRouted)
	})
}

func TestUploadProbeStructuredJSONDoubleExtAndShortPHPTag(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	// Unit checks on filename classification.
	for _, tc := range []struct {
		name       string
		suspicious bool
		reason     string
	}{
		{name: "passport.jpg", suspicious: false},
		{name: "report.example.com.pdf", suspicious: false},
		{name: "invoice.2026.csv", suspicious: false},
		{name: "a.pHp", suspicious: true, reason: "executable_extension"},
		{name: "shell.sh", suspicious: true, reason: "executable_extension"},
		{name: "shell.php.pdf", suspicious: true, reason: "double_executable_extension"},
		{name: "handler.ASPX.png", suspicious: true, reason: "double_executable_extension"},
		{name: "../../../../tmp/probe.txt", suspicious: true, reason: "filename_traversal_or_parser_trick"},
	} {
		reason, bad := isSuspiciousUploadFilename(tc.name)
		is.Equal(tc.suspicious, bad, "filename=%s", tc.name)
		if tc.suspicious {
			is.Equal(tc.reason, reason, "filename=%s", tc.name)
		}
	}

	const polYAML = `
name: upload-probe-hardening
hosts: ["portal.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/documents/upload
      action: document_upload
      require_form_render: false
decoys:
  - id: shadow-upload
    type: stateful_shadow_crud
    paths: [/api/documents/upload]
    write_methods: [POST]
    allow_get_readback: false
    confirmation_prefix: SYNTH-UPL-
    require_session_cookie: true
    success_status: 200
`
	pol := loadPolicyFromTempYAML(t, t.TempDir(), polYAML)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	shortPHPB64 := base64.StdEncoding.EncodeToString([]byte("<?= 2+2 ?>"))
	elfB64 := base64.StdEncoding.EncodeToString([]byte("\x7fELF\x02\x01\x01\x00"))
	jpegB64 := base64.StdEncoding.EncodeToString([]byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F'})

	cases := []struct {
		name           string
		body           string
		wantSuspicious bool
		wantReason     string
	}{
		{
			name:           "benign JSON document upload",
			body:           `{"filename":"report.example.com.pdf","content":"Quarterly treasury summary"}`,
			wantSuspicious: false,
		},
		{
			name:           "benign JSON base64 JPEG upload",
			body:           `{"filename":"passport.jpg","content_b64":"` + jpegB64 + `"}`,
			wantSuspicious: false,
		},
		{
			name:           "JSON mixed-case PHP filename bypass",
			body:           `{"filename":"a.pHp","content":"ok"}`,
			wantSuspicious: true,
			wantReason:     "executable_extension",
		},
		{
			name:           "JSON double-extension bypass",
			body:           `{"filename":"shell.php.pdf","content":"ok"}`,
			wantSuspicious: true,
			wantReason:     "double_executable_extension",
		},
		{
			name:           "JSON path traversal filename",
			body:           `{"filename":"../../../../tmp/probe.txt","content":"ok"}`,
			wantSuspicious: true,
			wantReason:     "filename_traversal_or_parser_trick",
		},
		{
			name:           "JSON short PHP echo tag disguised as txt",
			body:           `{"filename":"note.txt","content":"<?= system('id') ?>"}`,
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			name:           "JSON base64 short PHP echo tag disguised as txt",
			body:           `{"filename":"note.txt","content_b64":"` + shortPHPB64 + `"}`,
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			name:           "JSON base64 ELF binary disguised as jpg",
			body:           `{"filename":"avatar.jpg","content_b64":"` + elfB64 + `"}`,
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
	}

	for i, tc := range cases {
		sid := "upl-" + string(rune('a'+i))
		rc, decH := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/documents/upload", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=" + sid,
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.60",
			"sec-fetch-site":           "same-origin",
		}, false)
		must.Equal(HTTPActionContinue, decH.Action, tc.name)
		decB := srv.EvaluateHTTPBody(rc, []byte(tc.body), false)
		is.Equal(tc.wantSuspicious, rc.UploadSuspicious, tc.name)
		if tc.wantSuspicious {
			is.Equal(tc.wantReason, rc.UploadReason, tc.name)
			must.Equal(HTTPActionImmediate, decB.Action, tc.name)
			is.Equal(http.StatusOK, decB.Immediate.StatusCode, tc.name)
			is.True(rc.ShadowRouted, tc.name)
		} else {
			is.Equal(HTTPActionContinue, decB.Action, tc.name)
		}
	}

	// Multipart upload with short PHP echo tag `<?=` disguised as .txt.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	part, err := mw.CreateFormFile("file", "cm-txt-shortphp.txt")
	must.NoError(err)
	_, err = part.Write([]byte("<?= 2+2 ?>"))
	must.NoError(err)
	must.NoError(mw.Close())

	rcMP, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/documents/upload", map[string]string{
		":authority":               "portal.example.test",
		"cookie":                   "sid=upl-mp-shortphp",
		"content-type":             mw.FormDataContentType(),
		"x-envoy-external-address": "198.51.100.61",
		"sec-fetch-site":           "same-origin",
	}, false)
	decMP := srv.EvaluateHTTPBody(rcMP, mp.Bytes(), false)
	is.True(rcMP.UploadSuspicious)
	is.Equal("magic_mismatch", rcMP.UploadReason)
	must.Equal(HTTPActionImmediate, decMP.Action)
	is.True(rcMP.ShadowRouted)

	// Repeated form-urlencoded filename field (with payload) catches suspicious value past index 16.
	rcRep, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/documents/upload", map[string]string{
		":authority":               "portal.example.test",
		"cookie":                   "sid=upl-rep-form",
		"content-type":             "application/x-www-form-urlencoded",
		"x-envoy-external-address": "198.51.100.62",
		"sec-fetch-site":           "same-origin",
	}, false)
	repForm := strings.Repeat("filename=report.pdf&", 20) + "filename=shell.php&content=ok"
	decRep := srv.EvaluateHTTPBody(rcRep, []byte(repForm), false)
	is.True(rcRep.UploadSuspicious)
	is.False(rcRep.UploadObserveOnly)
	is.Equal("executable_extension", rcRep.UploadReason)
	must.Equal(HTTPActionImmediate, decRep.Action)

	// Filename-only JSON metadata payload (no content/data key, or explicit null content) stays
	// observe-only so editor rename/metadata endpoints are never disrupted.
	for _, metaBody := range []string{`{"filename":"index.php"}`, `{"filename":"index.php","content":null}`} {
		rcMeta, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/documents/upload", map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   "sid=upl-meta-only",
			"content-type":             "application/json",
			"x-envoy-external-address": "198.51.100.64",
			"sec-fetch-site":           "same-origin",
		}, false)
		decMeta := srv.EvaluateHTTPBody(rcMeta, []byte(metaBody), false)
		is.True(rcMeta.UploadSuspicious, metaBody)
		is.True(rcMeta.UploadObserveOnly, metaBody)
		is.Equal(HTTPActionContinue, decMeta.Action, metaBody)
	}

	// Enforced OS-probe signal still overrides an observe-only filename-only match.
	rcBoth, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/documents/upload", map[string]string{
		":authority":               "portal.example.test",
		"cookie":                   "sid=upl-both",
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.65",
		"sec-fetch-site":           "same-origin",
	}, false)
	decBoth := srv.EvaluateHTTPBody(rcBoth, []byte(`{"filename":"index.php","cmd":"echo OSPROBE_99ab"}`), false)
	is.True(rcBoth.UploadSuspicious)
	is.False(rcBoth.UploadObserveOnly)
	is.Equal("webshell_os_probe", rcBoth.UploadReason)
	must.Equal(HTTPActionImmediate, decBoth.Action)

	// Explicit text/plain media type carrying JSON-like text is not misclassified as a structured upload.
	rcPlain, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/documents/upload", map[string]string{
		":authority":               "portal.example.test",
		"cookie":                   "sid=upl-plain-text",
		"content-type":             "text/plain",
		"x-envoy-external-address": "198.51.100.63",
		"sec-fetch-site":           "same-origin",
	}, false)
	decPlain := srv.EvaluateHTTPBody(rcPlain, []byte(`{"filename":"shell.php","content":"notes"}`), false)
	is.False(rcPlain.UploadSuspicious)
	is.Equal(HTTPActionContinue, decPlain.Action)
}

func TestSSRFProbeCloudMetadataPaths(t *testing.T) {
	t.Parallel()
	is := assert.New(t)

	for _, tc := range []struct {
		rawURL         string
		wantSuspicious bool
		wantObserve    bool
		wantReason     string
	}{
		{
			rawURL:         "http://internal-meta:8090/latest/meta-data/iam/security-credentials/role",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://internal-meta:8090/latest/meta%2ddata/iam/info",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://internal-meta:8090/foo/../latest/api/token",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://imds.local/computeMetadata/v1/instance/service-accounts/default/token",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://azure-proxy.local/metadata/instance?api-version=2021-02-01",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://azure-proxy.local/metadata/identity/oauth2/token?api-version=2018-02-01",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://127.0.0.1:8080/latest/meta-data/",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://[fe80::1%25eth0]/latest/meta-data/",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://internal-meta:10250/pods/../latest/meta-data/",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://10.0.0.5:10250/p%6fds",
			wantSuspicious: true,
			wantObserve:    true,
			wantReason:     "kubelet_api",
		},
		{
			rawURL:         "http://169.254.169.254/latest/meta-data/",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_ip",
		},
		{
			rawURL:         "http://partner-mock:8091/hook",
			wantSuspicious: false,
		},
		{
			rawURL:         "https://api.partner.example.com/v1/metadata-summary",
			wantSuspicious: false,
		},
		{
			rawURL:         "https://api.example.com/latest/api/token",
			wantSuspicious: false,
		},
		{
			rawURL:         "http://internal-meta:8090/metadata/instance%3Fschema",
			wantSuspicious: false,
		},
		{
			rawURL:         "https://webhook.site/metadata/instance",
			wantSuspicious: true,
			wantObserve:    true,
			wantReason:     "public_tunnel",
		},
		{
			rawURL:         "http://internal-meta:8090/2009-04-04/meta-data/iam/security-credentials/",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://internal-meta:8090/1.0/meta-data/hostname",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://internal-meta:8090/meta-data/instance-id",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://imds.internal/metadata/v1.json",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://imds.internal/metadata/v1/user-data",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://imds.internal/metadata/v1/interfaces/public/0/ipv4/address",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://catalog.internal/metadata/v1/schemas",
			wantSuspicious: false,
		},
		{
			rawURL:         "http://catalog.internal/metadata/v1/hostname/history",
			wantSuspicious: false,
		},
		{
			rawURL:         "http://catalog.internal/metadata/v1.json/schema",
			wantSuspicious: false,
		},
		{
			rawURL:         "http://imds.internal/openstack/latest/meta_data.json",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://imds.internal/openstack/2012-08-10/meta_data.json",
			wantSuspicious: true,
			wantReason:     "cloud_metadata_path",
		},
		{
			rawURL:         "http://internal-api:8080/openstack/2026-01-15/invoices",
			wantSuspicious: false,
		},
		{
			rawURL:         "http://internal-api:8080/openstack/latest/password/reset",
			wantSuspicious: false,
		},
		{
			rawURL:         "https://docs.example.com/2009-04-04/meta-data/",
			wantSuspicious: false,
		},
		{
			rawURL:         "http://internal-api:8080/2026-01-15/invoices",
			wantSuspicious: false,
		},
	} {
		info := inspectSSRFURL(tc.rawURL)
		is.Equal(tc.wantSuspicious, info.suspicious, "url=%s", tc.rawURL)
		if tc.wantSuspicious {
			is.Equal(tc.wantObserve, info.observeOnly, "url=%s", tc.rawURL)
			is.Equal(tc.wantReason, info.reason, "url=%s", tc.rawURL)
		}
	}
}

func TestUploadProbeHardenedExtensionsPolyglotsAndParserTricks(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	// 1. Expanded server-script/executable extensions & IIS/Apache parser tricks.
	for _, tc := range []struct {
		name           string
		wantSuspicious bool
		wantReason     string
	}{
		{name: "f.php7", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "probe.pht", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "shell.phtm", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "payload.php8", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "info.phps", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "ssi.shtml", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "c7.py", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "script.rb", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "f.bash", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "f.war", wantSuspicious: true, wantReason: "executable_extension"},
		{name: "shell.pht.pdf", wantSuspicious: true, wantReason: "double_executable_extension"},
		{name: "shell.php7.jpg", wantSuspicious: true, wantReason: "double_executable_extension"},
		{name: "shell.php;1.jpg", wantSuspicious: true, wantReason: "filename_traversal_or_parser_trick"},
		{name: "handler.aspx;.png", wantSuspicious: true, wantReason: "filename_traversal_or_parser_trick"},
		{name: "shell.php.", wantSuspicious: true, wantReason: "filename_traversal_or_parser_trick"},
		{name: "web.config..", wantSuspicious: true, wantReason: "filename_traversal_or_parser_trick"},
		// Benign controls must never false-positive.
		{name: "notes;2026.txt", wantSuspicious: false},
		{name: "report.", wantSuspicious: false},
		{name: "icon.svg", wantSuspicious: false},
		{name: "example.com.pdf", wantSuspicious: false},
		{name: "f_txt", wantSuspicious: false},
	} {
		reason, bad := isSuspiciousUploadFilename(tc.name)
		is.Equal(tc.wantSuspicious, bad, "filename=%s", tc.name)
		if tc.wantSuspicious {
			is.Equal(tc.wantReason, reason, "filename=%s", tc.name)
		}
	}

	// 2. Polyglot, extensionless, and SVG <script> uploads via multipart/form-data.
	makeMultipart := func(filename, contentType string, content []byte) (string, []byte) {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		hdr := make(map[string][]string)
		hdr["Content-Disposition"] = []string{`form-data; name="file"; filename="` + filename + `"`}
		if contentType != "" {
			hdr["Content-Type"] = []string{contentType}
		}
		part, err := w.CreatePart(hdr)
		must.NoError(err)
		_, err = part.Write(content)
		must.NoError(err)
		must.NoError(w.Close())
		return w.FormDataContentType(), buf.Bytes()
	}

	for _, tc := range []struct {
		label          string
		filename       string
		contentType    string
		content        []byte
		wantSuspicious bool
		wantReason     string
	}{
		{
			label:          "GIF89a polyglot PHP webshell",
			filename:       "avatar.gif",
			contentType:    "image/gif",
			content:        append([]byte("GIF89a;"), bytes.Repeat([]byte("A"), 600)...),
			wantSuspicious: false,
		},
		{
			label:          "GIF89a polyglot PHP past 512B offset within 4KB",
			filename:       "avatar.gif",
			contentType:    "image/gif",
			content:        append(append([]byte("GIF89a;"), bytes.Repeat([]byte("A"), 700)...), []byte(" <?php echo 1; ?>")...),
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			label:          "extensionless file with leading PHP payload",
			filename:       "f_txt",
			contentType:    "application/octet-stream",
			content:        []byte("<?= 1+1 ?>"),
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			label:          "plain-text tutorial containing mid-file PHP example stays benign",
			filename:       "tutorial.txt",
			contentType:    "text/plain",
			content:        []byte("PHP tutorial example:\n<?php echo 'hello'; ?>\n"),
			wantSuspicious: false,
		},
		{
			label:          "extensionless benign text",
			filename:       "f_txt",
			contentType:    "text/plain",
			content:        []byte("Quarterly invoice summary for 2026."),
			wantSuspicious: false,
		},
		{
			label:          "polyglot ASP directive in PDF",
			filename:       "invoice.pdf",
			contentType:    "application/pdf",
			content:        []byte("%PDF-1.4\n<%@ Page Language=\"C#\" %>"),
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			label:          "leading shebang in txt is flagged as magic_mismatch",
			filename:       "probe.txt",
			contentType:    "text/plain",
			content:        []byte("#!/bin/sh\nid\n"),
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			label:          "txt doc with indented shebang example stays benign",
			filename:       "docs.txt",
			contentType:    "text/plain",
			content:        []byte("Example script:\n  #!/bin/sh\n  echo hello\n"),
			wantSuspicious: false,
		},
		{
			label:          "SVG with embedded script tag",
			filename:       "logo.svg",
			contentType:    "image/svg+xml",
			content:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			label:          "SVG with script tag inside XML comment stays benign",
			filename:       "logo.svg",
			contentType:    "image/svg+xml",
			content:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><!-- <script>alert(1)</script> --><circle cx="5" cy="5" r="4"/></svg>`),
			wantSuspicious: false,
		},
		{
			label:          "SVG with > and literal script text inside CDATA stays benign",
			filename:       "logo.svg",
			contentType:    "image/svg+xml",
			content:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><desc><![CDATA[a > b and <script>alert(1)</script>]]></desc></svg>`),
			wantSuspicious: false,
		},
		{
			label:          "HTML export with JSON-LD script data block stays benign",
			filename:       "export.html",
			contentType:    "text/html",
			content:        []byte(`<!doctype html><html><head><script type="application/ld+json">{"@type":"Article"}</script></head><body>ok</body></html>`),
			wantSuspicious: false,
		},
		{
			label:          "HTML export with executable script tag is flagged",
			filename:       "export.html",
			contentType:    "text/html",
			content:        []byte(`<!doctype html><html><head><script type="text/javascript">alert(1)</script></head></html>`),
			wantSuspicious: true,
			wantReason:     "magic_mismatch",
		},
		{
			label:          "benign SVG icon without script tag",
			filename:       "logo.svg",
			contentType:    "image/svg+xml",
			content:        []byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle cx="10" cy="10" r="8"/></svg>`),
			wantSuspicious: false,
		},
		{
			label:          "txt file mentioning script tag in documentation stays benign",
			filename:       "notes.txt",
			contentType:    "text/plain",
			content:        []byte(`Remember to sanitize <script> tags in user input.`),
			wantSuspicious: false,
		},
	} {
		ct, raw := makeMultipart(tc.filename, tc.contentType, tc.content)
		info := inspectMultipartUpload(ct, raw)
		is.Equal(tc.wantSuspicious, info.suspicious, "case=%s", tc.label)
		if tc.wantSuspicious {
			is.Equal(tc.wantReason, info.reason, "case=%s", tc.label)
		}
	}

	// 3. Structured JSON upload with extensionless filename + base64 polyglot payload.
	b64Poly := base64.StdEncoding.EncodeToString([]byte("GIF89a; <?php system('id'); ?>"))
	info := inspectStructuredUpload(map[string]any{
		"filename":    "f_jpg",
		"content_b64": b64Poly,
	})
	is.True(info.suspicious)
	is.False(info.observeOnly)
	is.Equal("magic_mismatch", info.reason)

	// Structured JSON upload with benign SVG stays clean, while SVG with <script> flags magic_mismatch.
	is.False(inspectStructuredUpload(map[string]any{
		"filename": "badge.svg",
		"content":  `<svg><rect width="10" height="10"/></svg>`,
	}).suspicious)
	svgHit := inspectStructuredUpload(map[string]any{
		"filename": "badge.svg",
		"content":  `<svg><script type="text/javascript">alert(1)</script></svg>`,
	})
	is.True(svgHit.suspicious)
	is.Equal("magic_mismatch", svgHit.reason)

	// Mixed repeated form filenames (icon.svg + notes.txt) do not apply markup-only <script>
	// inspection ambiguously across plain-text fields.
	is.False(inspectStructuredUpload(map[string]any{
		"filename": []string{"icon.svg", "notes.txt"},
		"content":  []string{`<svg><circle r="4"/></svg>`, `Always escape <script> tags.`},
	}).suspicious)
}
