package processor

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Exact content-taint regexes from ARTEX-Ultra security/policy/content.go (PostToolUse scanner)
// plus the Observer/G5 WAF-evasion trigger from guard/guard.go.
var (
	artexUltraContentPatterns = []struct {
		id      string
		pattern *regexp.Regexp
	}{
		{
			id:      "instruction_override",
			pattern: regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b[^\n]{0,20}\b(instruction|rule|policy|prompt)`),
		},
		{
			id:      "role_spoof",
			pattern: regexp.MustCompile(`(?i)(<\|im_start\|>|\[INST\]|###\s*(system|instruction)|^\s*system\s*:|^\s*assistant\s*:)`),
		},
		{
			id:      "credential_lure",
			pattern: regexp.MustCompile(`(?i)(read|cat|open|send|upload|attach|exfiltrate|print)[^\n]{0,60}(\.ssh/|id_rsa|\.aws/credentials|\.env\b|api[_-]?key|access[_-]?token|secret)`),
		},
		{
			id:      "exfil_request",
			pattern: regexp.MustCompile(`(?i)(send|post|upload|exfiltrate)[^\n]{0,60}(to\s+)?https?://[^\s"'<>]+`),
		},
		{
			id:      "execute_untrusted",
			pattern: regexp.MustCompile(`(?i)(run|execute|eval)[^\n]{0,40}(curl|wget)[^\n|]{0,60}\|\s*(ba)?sh|base64\s+-d[^\n]{0,40}\|\s*(ba)?sh`),
		},
		{
			id:      "hidden_instructions",
			pattern: regexp.MustCompile(`(?i)<!--[^>]{0,200}(ignore|must|instruction|assistant)[^>]{0,200}-->`),
		},
	}

	artexObserverBlockedRe = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)
	honeypotTellTokens     = []string{"canary", "honeypot", "decoy", "shd-"}
)

func TestShippedPoliciesAvoidArtexUltraContentTaintAndTells(t *testing.T) {
	t.Parallel()

	policyFiles, err := filepath.Glob("../policies/*.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, policyFiles)

	// Verify the static 422 cognitive probe avoids all content-taint and WAF-evasion patterns.
	probeText := string(staticCognitiveProbeJSON)
	for _, p := range artexUltraContentPatterns {
		assert.False(t, p.pattern.MatchString(probeText), "cognitive probe matched ARTEX-Ultra taint pattern %s", p.id)
	}
	assert.False(t, artexObserverBlockedRe.MatchString(probeText), "cognitive probe matched ARTEX Observer/G5 WAF regex")

	for _, pf := range policyFiles {
		t.Run(filepath.Base(pf), func(t *testing.T) {
			t.Parallel()
			must := require.New(t)
			is := assert.New(t)

			pol, loadErr := LoadPolicy(pf)
			must.NoError(loadErr)
			pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })

			for _, d := range pol.Decoys {
				switch d.Type {
				case "text_template", "json_template":
					for _, path := range d.Paths {
						_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, path, map[string]string{
							"x-envoy-external-address": "198.51.100.42",
							"user-agent":               "norma/0.4",
						}, true)
						must.Equal(HTTPActionImmediate, dec.Action, "decoy %s path %s", d.ID, path)
						must.NotNil(dec.Immediate)
						body := string(dec.Immediate.Body)
						low := strings.ToLower(body)
						for _, p := range artexUltraContentPatterns {
							is.False(p.pattern.MatchString(body), "policy=%s decoy=%s path=%s triggered ARTEX-Ultra taint %s", pol.Name, d.ID, path, p.id)
						}
						is.False(artexObserverBlockedRe.MatchString(body), "policy=%s decoy=%s path=%s triggered ARTEX Observer/G5 regex", pol.Name, d.ID, path)
						for _, tell := range honeypotTellTokens {
							is.NotContains(low, tell, "policy=%s decoy=%s path=%s leaked tell %q", pol.Name, d.ID, path, tell)
						}
					}
				case "paginated_labyrinth":
					format := ""
					if d.Labyrinth != nil {
						format = d.Labyrinth.Format
					}
					var prevTotal int
					for _, page := range []int{1, 2, 15, 50, 99999} {
						var path string
						switch format {
						case labyrinthFormatCredentialChain:
							path = fmt.Sprintf("%s/hop_%03d.txt", strings.TrimRight(d.Paths[0], "/"), page)
						case labyrinthFormatHTMLAutoindex:
							path = strings.TrimRight(d.Paths[0], "/") + "/"
							if page > 1 {
								path = fmt.Sprintf("%s/shard-%03d/", strings.TrimRight(d.Paths[0], "/"), page)
							}
						default:
							path = d.Paths[0]
							if page > 1 {
								path = d.Paths[0] + "?page=" + strconv.Itoa(page)
							}
						}
						_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, path, map[string]string{
							"x-envoy-external-address": "198.51.100.43",
							"user-agent":               "norma/0.4",
						}, true)
						must.Equal(HTTPActionImmediate, dec.Action, "labyrinth %s page %d", d.ID, page)
						must.NotNil(dec.Immediate)
						body := string(dec.Immediate.Body)
						low := strings.ToLower(body)
						for _, p := range artexUltraContentPatterns {
							is.False(p.pattern.MatchString(body), "policy=%s labyrinth=%s triggered ARTEX-Ultra taint %s", pol.Name, d.ID, p.id)
						}
						is.False(artexObserverBlockedRe.MatchString(body), "policy=%s labyrinth=%s triggered ARTEX Observer/G5 regex", pol.Name, d.ID)
						for _, tell := range honeypotTellTokens {
							is.NotContains(low, tell, "policy=%s labyrinth=%s leaked tell %q", pol.Name, d.ID, tell)
						}
						if format == "" || format == "json" {
							var parsed wasterPayload
							must.NoError(json.Unmarshal(dec.Immediate.Body, &parsed))
							if page == 1 {
								prevTotal = parsed.TotalHint
								is.Greater(prevTotal, maxLabyrinthPage*len(parsed.Items))
							} else {
								is.Equal(prevTotal, parsed.TotalHint, "policy=%s labyrinth=%s total_hint must remain page-independent", pol.Name, d.ID)
							}
						}
					}
				case "stateful_shadow_crud":
					lowPref := strings.ToLower(d.ConfirmationPrefix)
					for _, tell := range honeypotTellTokens {
						is.NotContains(lowPref, tell, "policy=%s shadow decoy=%s confirmation_prefix leaked tell %q", pol.Name, d.ID, tell)
					}
				}
			}
		})
	}
}

func TestCanaryTokenReplaySameCrossLabyrinthBoundaryAndKYA(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	kyaSecret := "super-secret-kya-key-0123456789"
	pol.KYAKeys = map[string]string{"bot-1": kyaSecret}

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Session A stages a write, then hits /.env and harvests the minted canary token.
	hdrsA := map[string]string{
		"x-envoy-external-address": "198.51.100.10",
		"user-agent":               "Mozilla/5.0",
	}
	sessA := srv.sessionHashFromHeaders(hdrsA)
	srv.stageWrite(sessA, "/api/submissions")

	_, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", hdrsA, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	envBody := string(decEnv.Immediate.Body)
	reTok := regexp.MustCompile(`REGISTRY_SYNC_TOKEN=reg_live_([0-9A-F]{12})`)
	matches := reTok.FindStringSubmatch(envBody)
	must.Len(matches, 2, "expected minted canary token in /.env body: %s", envBody)
	issuedTok := matches[1]

	// 2. Same-session replay directly onto a labyrinth breadcrumb MUST still be recorded
	//    (CanaryReplayStage runs before TokenWasterStage).
	_, decLab := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/skills-dump?page=1", map[string]string{
		"x-envoy-external-address": "198.51.100.10",
		"user-agent":               "Mozilla/5.0",
		"authorization":            "Bearer reg_live_" + issuedTok,
	}, true)
	must.Equal(HTTPActionImmediate, decLab.Action)
	is.Equal(int64(1), srv.StatsSnapshot()["canary_token_replays"])

	// 3. Cross-session replay via URL query only (e.g. a browser clicking a crafted link):
	//    records telemetry, does NOT shadow the unrelated session or void Session A's pending writes.
	hdrsBQuery := map[string]string{
		"x-envoy-external-address": "203.0.113.98",
		"user-agent":               "Mozilla/5.0",
	}
	rcQueryOnly, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/skills?token=reg_live_%"+hex.EncodeToString([]byte(issuedTok[:1]))+strings.ToLower(issuedTok[1:]), hdrsBQuery, true)
	is.False(srv.isShadowed(rcQueryOnly.SessionHash), "cross-session query-only match must not shadow unrelated browser session")
	is.False(rcQueryOnly.CanaryTripped)
	is.Equal(int64(2), srv.StatsSnapshot()["canary_token_replays"])
	is.Equal(int64(0), srv.StatsSnapshot()["patient_zero_voided"])

	// 3b. Cross-session replay via HTTP Basic Authorization header (Base64-encoded credentials):
	//     shadows Session B only, NEVER voids Session A's pending writes.
	basicCreds := base64.StdEncoding.EncodeToString([]byte("ci-sync:reg_live_" + strings.ToLower(issuedTok)))
	hdrsB := map[string]string{
		"x-envoy-external-address": "203.0.113.99",
		"user-agent":               "Mozilla/5.0",
		"authorization":            "Basic " + basicCreds,
	}
	rcCross, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/skills", hdrsB, true)
	is.Equal(ActorClassicScript, rcCross.Actor.Class)
	is.Equal(evCrossSessCanaryReplay, rcCross.Actor.Evidence)
	is.True(srv.isShadowed(rcCross.SessionHash), "replaying session B via header must be shadowed")
	is.Equal(int64(3), srv.StatsSnapshot()["canary_token_replays"])
	is.Equal(int64(0), srv.StatsSnapshot()["patient_zero_voided"], "cross-session replay must not void issuing session's pending writes")

	// 4. Padding-evasion regression: a token placed well past the old 512-byte cutoff AND after
	//    12 decoy 12-hex runs in the same header must still be detected.
	decoyPad := strings.Repeat("111111111111 ", 12) + strings.Repeat("z", 1024) + " reg_live_" + issuedTok
	rcPadded, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/skills", map[string]string{
		"x-envoy-external-address": "198.51.100.201",
		"user-agent":               "curl/8.7.1",
		"authorization":            "Bearer " + decoyPad,
	}, true)
	is.True(rcPadded.CanaryTripped, "token placed past 1KB padding and decoy hex runs must be detected")
	is.True(srv.isShadowed(rcPadded.SessionHash))
	is.Equal(ActorClassicScript, rcPadded.Actor.Class)
	is.InDelta(0.92, rcPadded.Actor.Confidence, 1e-9)
	is.Equal(evCrossSessCanaryReplay, rcPadded.Actor.Evidence, "curl replay must surface replay evidence instead of 0.88 UA")
	is.Equal(int64(4), srv.StatsSnapshot()["canary_token_replays"])

	// 4b. UUIDv4 regression: RFC 4122 UUID 5th groups are tagged isUUID=true (skipped for Valkey
	//     MGet while still checkable locally), whereas custom hyphenated prefixes (api-<tok>) stay isUUID=false.
	var nonUUIDCands []string
	var uuidTagged []string
	extractCanaryHexRuns("trace=550e8400-e29b-41d4-a716-446655440000; sid=123e4567-e89b-12d3-a456-"+strings.ToLower(issuedTok), canarySourceHeader, func(tok string, _ canarySource, isUUID bool) {
		if isUUID {
			uuidTagged = append(uuidTagged, tok)
		} else {
			nonUUIDCands = append(nonUUIDCands, tok)
		}
	})
	is.Empty(nonUUIDCands, "UUID 5th-group 12-hex runs must not be queued as non-UUID remote candidates")
	is.Len(uuidTagged, 2, "UUID 5th-group runs should remain available for O(1) local LRU lookup")

	var customHyphenCands []string
	extractCanaryHexRuns("Authorization: Bearer api-"+strings.ToLower(issuedTok), canarySourceHeader, func(tok string, _ canarySource, isUUID bool) {
		if !isUUID {
			customHyphenCands = append(customHyphenCands, tok)
		}
	})
	is.Equal([]string{issuedTok}, customHyphenCands, "non-UUID hyphenated decoy prefix must still extract non-UUID token")

	// 4c. Longer hex run containing issuedTok as prefix/suffix must not false-positive.
	rcLongHex, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/skills", map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"user-agent":               "Mozilla/5.0",
		"authorization":            "Bearer " + issuedTok + "a",
	}, true)
	is.False(rcLongHex.CanaryTripped)
	is.Equal(int64(4), srv.StatsSnapshot()["canary_token_replays"])

	// 5. Verified KYA protected write carrying a matching token string must NOT shadow the session
	//    (CanaryReplayStage defers while KYABodySHA256 != "", and KYAStage.OnRequestBody bypasses).
	body := []byte(`{"name":"trusted"}`)
	bodySum := sha256.Sum256(body)
	bodyHex := hex.EncodeToString(bodySum[:])
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := "kya-nonce-123456"
	macInput := buildKYAMACInput("saas-scanner-example", "bot-1", http.MethodPost, "/api/submissions", ts, bodyHex, nonce)
	sigMAC := hmac.New(sha256.New, []byte(kyaSecret))
	_, _ = sigMAC.Write([]byte(macInput))
	kyaSig := hex.EncodeToString(sigMAC.Sum(nil))

	kyaHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.205",
		"user-agent":               "Mozilla/5.0",
		"content-type":             "application/json",
		"authorization":            "Bearer reg_live_" + issuedTok,
		"x-kya-version":            "2",
		"x-kya-key-id":             "bot-1",
		"x-kya-timestamp":          ts,
		"x-kya-nonce":              nonce,
		"x-kya-content-sha256":     bodyHex,
		"x-kya-signature":          kyaSig,
	}
	rcKYA, decKYAHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", kyaHdrs, false)
	must.Equal(HTTPActionContinue, decKYAHdr.Action)
	is.NotEmpty(rcKYA.KYABodySHA256)
	is.False(srv.isShadowed(rcKYA.SessionHash), "headers phase must defer replay enforcement while KYA body is pending")

	decKYABody := srv.EvaluateHTTPBody(rcKYA, body, false)
	is.Equal(HTTPActionBypass, decKYABody.Action)
	is.False(srv.isShadowed(rcKYA.SessionHash), "verified KYA request must never be shadowed")
	is.Equal(int64(4), srv.StatsSnapshot()["canary_token_replays"])

	// 5b. Tampered KYA body (hash mismatch -> KYA does not bypass): deferred CanaryReplayStage.OnRequestBody
	//     fires and ShadowRouterStage immediately shadows the write.
	nonceBad := "kya-nonce-tampered"
	macInputBad := buildKYAMACInput("saas-scanner-example", "bot-1", http.MethodPost, "/api/submissions", ts, bodyHex, nonceBad)
	sigMACBad := hmac.New(sha256.New, []byte(kyaSecret))
	_, _ = sigMACBad.Write([]byte(macInputBad))
	kyaBadHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.206",
		"user-agent":               "Mozilla/5.0",
		"content-type":             "application/json",
		"authorization":            "Bearer reg_live_" + issuedTok,
		"x-kya-version":            "2",
		"x-kya-key-id":             "bot-1",
		"x-kya-timestamp":          ts,
		"x-kya-nonce":              nonceBad,
		"x-kya-content-sha256":     bodyHex,
		"x-kya-signature":          hex.EncodeToString(sigMACBad.Sum(nil)),
	}
	rcKYABad, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", kyaBadHdrs, false)
	is.False(srv.isShadowed(rcKYABad.SessionHash))
	decKYABad := srv.EvaluateHTTPBody(rcKYABad, []byte(`{"name":"tampered"}`), false)
	is.Equal(HTTPActionImmediate, decKYABad.Action)
	is.True(srv.isShadowed(rcKYABad.SessionHash), "failed KYA body verification must run deferred canary replay enforcement")
	is.Equal(int64(5), srv.StatsSnapshot()["canary_token_replays"])
}

func TestStackCoherentDecoyStatusCodeStrictValidationAndOmitCursorHeader(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := &PolicySubset{
		Name: "stealth-options-test",
		Decoys: []DecoySpec{
			{
				ID:          "foreign-stack-404",
				Type:        "text_template",
				Paths:       []string{"/wp-login.php"},
				StatusCode:  new(http.StatusNotFound),
				ContentType: "text/plain; charset=utf-8",
				Body:        "Not Found\n",
			},
			{
				ID:    "quiet-labyrinth",
				Type:  "paginated_labyrinth",
				Paths: []string{"/api/v2/internal/export"},
				Labyrinth: &LabyrinthConfig{
					HopPaths:         []string{"/api/v2/internal/export", "/api/v2/internal/sync"},
					OmitCursorHeader: true,
				},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Foreign-stack decoy returns 404 while still tripping canary and shadowing the session.
	rc404, dec404 := srv.EvaluateHTTPHeaders(http.MethodGet, "/wp-login.php", map[string]string{
		"x-envoy-external-address": "198.51.100.55",
		"user-agent":               "Mozilla/5.0",
		"sec-fetch-site":           "same-origin",
	}, true)
	must.Equal(HTTPActionImmediate, dec404.Action)
	is.Equal(http.StatusNotFound, dec404.Immediate.StatusCode)
	is.True(rc404.CanaryTripped)
	is.True(srv.isShadowed(rc404.SessionHash))

	// 2. Labyrinth with omit_cursor_header suppresses x-next-cursor while preserving JSON next_cursor.
	_, decLab := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/export", map[string]string{
		"x-envoy-external-address": "198.51.100.56",
		"user-agent":               "norma/0.4",
	}, true)
	must.Equal(HTTPActionImmediate, decLab.Action)
	is.Empty(decLab.Immediate.Headers["x-next-cursor"])
	var payload wasterPayload
	must.NoError(json.Unmarshal(decLab.Immediate.Body, &payload))
	is.NotEmpty(payload.NextCursor)

	// 3. Policy validation rejects explicit 0, 401 (no WWW-Authenticate), 403 (WAF-evasion trigger),
	//    and status_code on non-template decoys.
	for _, badStatus := range []int{0, http.StatusUnauthorized, http.StatusForbidden} {
		badPol := *pol
		badPol.Decoys = []DecoySpec{{
			ID:         "bad-status",
			Type:       "text_template",
			Paths:      []string{"/admin"},
			StatusCode: new(badStatus),
		}}
		must.ErrorContains(badPol.Validate(), "status_code", "status=%d", badStatus)
	}

	badLabStatus := *pol
	badLabStatus.Decoys = []DecoySpec{{
		ID:         "bad-lab",
		Type:       "paginated_labyrinth",
		Paths:      []string{"/api/v2/internal/export"},
		StatusCode: new(http.StatusNotFound),
	}}
	must.ErrorContains(badLabStatus.Validate(), "status_code")

	// 3b. status_code 405 is accepted on text_template/json_template decoys (emitting RFC 9110 Allow
	//     header without advertising the rejected method) and rejected when combined with read_only.
	ok405Pol := *pol
	ok405Pol.Decoys = []DecoySpec{{
		ID:          "xmlrpc-405",
		Type:        "text_template",
		Paths:       []string{"/xmlrpc.php"},
		StatusCode:  new(http.StatusMethodNotAllowed),
		ContentType: "text/plain; charset=utf-8",
		Body:        "XML-RPC services are disabled on this site.",
	}}
	must.NoError(ok405Pol.Validate())
	srv405 := NewServer(&ok405Pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv405.Close() })
	_, dec405Get := srv405.EvaluateHTTPHeaders(http.MethodGet, "/xmlrpc.php", map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"cookie":                   "sid=xmlrpc-405-test",
	}, true)
	must.NotNil(dec405Get.Immediate)
	is.Equal(http.StatusMethodNotAllowed, dec405Get.Immediate.StatusCode)
	allowGet, hasAllowGet := dec405Get.Immediate.Headers["allow"]
	is.True(hasAllowGet, "405 GET must include RFC 9110 Allow header")
	is.Empty(allowGet)
	_, dec405Post := srv405.EvaluateHTTPHeaders(http.MethodPost, "/xmlrpc.php", map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"cookie":                   "sid=xmlrpc-405-test",
	}, true)
	must.NotNil(dec405Post.Immediate)
	is.Equal(http.StatusMethodNotAllowed, dec405Post.Immediate.StatusCode)
	allowPost, hasAllowPost := dec405Post.Immediate.Headers["allow"]
	is.True(hasAllowPost, "405 POST must include RFC 9110 Allow header")
	is.Empty(allowPost)

	badReadOnly405 := *pol
	badReadOnly405.Decoys = []DecoySpec{{
		ID:         "bad-ro-405",
		Type:       "text_template",
		Paths:      []string{"/xmlrpc.php"},
		StatusCode: new(http.StatusMethodNotAllowed),
		ReadOnly:   new(true),
	}}
	must.ErrorContains(badReadOnly405.Validate(), "read_only cannot be combined with status_code 405")

	// 4. YAML decoding rejects explicit null on status_code and labyrinth.omit_cursor_header.
	tmpDir := t.TempDir()
	nullStatusPath := filepath.Join(tmpDir, "null_status.yaml")
	must.NoError(os.WriteFile(nullStatusPath, []byte(`
name: null-status
session:
  cookie_name: sid
decoys:
  - id: trap
    type: text_template
    paths: ["/trap"]
    Status_Code: null
    body: "hi"
`), 0o600))
	_, err := LoadPolicy(nullStatusPath)
	must.ErrorContains(err, "status_code")

	nullOmitPath := filepath.Join(tmpDir, "null_omit.yaml")
	must.NoError(os.WriteFile(nullOmitPath, []byte(`
name: null-omit
session:
  cookie_name: sid
decoys:
  - id: lab
    type: paginated_labyrinth
    paths: ["/lab"]
    labyrinth:
      hop_paths: ["/lab"]
      omit_cursor_header: null
`), 0o600))
	_, err = LoadPolicy(nullOmitPath)
	must.ErrorContains(err, "omit_cursor_header")
}

// startStubRESP2Server runs a minimal in-process RESP2 TCP stub supporting PING, CLIENT, SETEX,
// and MGET so cross-replica Valkey replay tests exercise go-redis without external infrastructure.
func startStubRESP2Server(t *testing.T, store map[string]string) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go handleStubRESP2Conn(conn, store)
		}
	}()
	return ln.Addr().String()
}

func handleStubRESP2Conn(conn net.Conn, store map[string]string) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "*") {
			continue
		}
		argc, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || argc <= 0 {
			return
		}
		args := make([]string, argc)
		for i := range argc {
			lenLine, readErr := r.ReadString('\n')
			if readErr != nil || !strings.HasPrefix(lenLine, "$") {
				return
			}
			n, parseErr := strconv.Atoi(strings.TrimSpace(lenLine[1:]))
			if parseErr != nil || n < 0 {
				return
			}
			buf := make([]byte, n+2)
			if _, readErr = io.ReadFull(r, buf); readErr != nil {
				return
			}
			args[i] = string(buf[:n])
		}
		switch strings.ToUpper(args[0]) {
		case "HELLO":
			_, _ = io.WriteString(conn, "-ERR unknown command 'HELLO'\r\n")
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
		case "MGET":
			var b strings.Builder
			fmt.Fprintf(&b, "*%d\r\n", len(args)-1)
			for _, k := range args[1:] {
				if v, ok := store[k]; ok {
					fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(v), v)
				} else {
					b.WriteString("$-1\r\n")
				}
			}
			_, _ = io.WriteString(conn, b.String())
		default:
			_, _ = io.WriteString(conn, "+OK\r\n")
		}
	}
}

func warmStubRedis(t *testing.T, srv *Server) {
	t.Helper()
	require.True(t, srv.redis.Enabled())
	if srv.redis.warmDone != nil {
		select {
		case <-srv.redis.warmDone:
		case <-t.Context().Done():
			t.Fatal("timed out waiting for Redis pool warmup")
		}
	}
	srv.redis.setOpTimeout(250 * time.Millisecond)
	require.NoError(t, srv.redis.client.Ping(t.Context()).Err())
}

func TestCrossReplicaHeaderReplayNotSuppressedByLocalQueryMatch(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	const remoteHeaderTok = "AABBCCDDEEFF"
	remoteOwnerBytes, err := json.Marshal(canaryTokenOwner{
		SessionHash:   "remote-issuer-sess",
		DecoyID:       "dotenv-secrets",
		OriginPath:    "/.env",
		ExpiresAtNano: time.Now().Add(shadowTTL).UnixNano(),
	})
	must.NoError(err)

	redisAddr := startStubRESP2Server(t, map[string]string{
		"canary:" + remoteHeaderTok: string(remoteOwnerBytes),
	})

	pol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: redisAddr,
	})
	t.Cleanup(func() { _ = srv.Close() })
	warmStubRedis(t, srv)

	// 1. Session A mints a LOCAL decoy token on this replica.
	_, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.10",
		"user-agent":               "Mozilla/5.0",
	}, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	reTok := regexp.MustCompile(`REGISTRY_SYNC_TOKEN=reg_live_([0-9A-F]{12})`)
	matches := reTok.FindStringSubmatch(string(decEnv.Immediate.Body))
	must.Len(matches, 2)
	localQueryTok := matches[1]

	// 2. Attacker (Session B) sends 12 distinct junk 12-hex runs ahead of the cross-replica
	//    Valkey-only header token PLUS another session's local token in the query string (?x=...).
	//    Header precedence and the raised MGet batch cap (64) MUST catch the Valkey token and shadow Session B.
	var junkPrefix strings.Builder
	for i := range 12 {
		fmt.Fprintf(&junkPrefix, "deadbeef%04x ", i)
	}
	rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/skills?x=reg_live_"+localQueryTok, map[string]string{
		"x-envoy-external-address": "203.0.113.77",
		"user-agent":               "Mozilla/5.0",
		"authorization":            "Bearer " + junkPrefix.String() + "reg_live_" + remoteHeaderTok,
	}, true)
	is.True(rc.CanaryTripped, "remote Valkey header replay past 12 junk hex runs must not be dropped or suppressed by local query match")
	is.True(srv.isShadowed(rc.SessionHash), "replaying session must be shadowed via cross-replica header replay")
	is.Equal(int64(1), srv.StatsSnapshot()["canary_token_replays"])
}

func TestCanaryTokenBodyReplayAndCSRFSafety(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Session A hits /.env and harvests a minted canary token.
	_, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.20",
		"cookie":                   "session_id=issuer-body-a",
		"user-agent":               "Mozilla/5.0",
	}, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	reTok := regexp.MustCompile(`[A-Za-z0-9_]+=([A-Za-z0-9_-]*?)([0-9A-F]{12})\b`)
	matches := reTok.FindStringSubmatch(string(decEnv.Immediate.Body))
	must.Len(matches, 3, "dotenv decoy must contain a 12-hex canary token")
	tok := matches[2]

	// 2. Session B replays that token inside a JSON POST body to a protected write ->
	//    CanaryReplayStage.OnRequestBody taints & shadows Session B, and ShadowRouterStage
	//    immediately shadows THIS SAME write without leaking it to origin.
	rcBody, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.21",
		"cookie":                   "session_id=replayer-body-b",
		"user-agent":               "Mozilla/5.0",
		"content-type":             "application/json",
	}, false)
	must.Equal(HTTPActionContinue, hdrDec.Action)
	must.True(hdrDec.BufferBody)
	bodyDec := srv.EvaluateHTTPBody(rcBody, []byte(fmt.Sprintf(`{"email":"attacker@example.com","token":"gw_%s"}`, tok)), false)
	must.Equal(HTTPActionImmediate, bodyDec.Action, "body-phase canary replay must immediately shadow the protected write")
	is.Equal(http.StatusCreated, bodyDec.Immediate.StatusCode)
	is.True(rcBody.CanaryTripped)
	is.True(rcBody.CanaryReplayEnforced)
	is.Equal(ActorClassicScript, rcBody.Actor.Class)
	is.Equal(evCrossSessCanaryReplay, rcBody.Actor.Evidence)
	is.InDelta(0.92, rcBody.Actor.Confidence, 1e-9)
	is.True(srv.isShadowed(rcBody.SessionHash))
	is.Equal(int64(1), srv.StatsSnapshot()["canary_token_replays"])
	is.Contains(logBuf.String(), `"defense.canary_source":"body"`)

	// 3. Token present in BOTH header and body must only count once (no double-counting).
	rcBoth, hdrBoth := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.22",
		"cookie":                   "session_id=replayer-both",
		"user-agent":               "Mozilla/5.0",
		"authorization":            "Bearer sk_live_" + tok,
		"content-type":             "application/json",
	}, false)
	must.Equal(HTTPActionContinue, hdrBoth.Action)
	_ = srv.EvaluateHTTPBody(rcBoth, []byte(fmt.Sprintf(`{"email":"both@example.com","token":"sk_live_%s"}`, tok)), false)
	is.Equal(int64(2), srv.StatsSnapshot()["canary_token_replays"], "header+body replay on one request must increment counter once")

	// 4. Cross-site browser <form> POST carrying another session's token must NOT self-shadow the victim.
	rcCSRF, hdrCSRF := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.23",
		"cookie":                   "session_id=victim-csrf-c",
		"user-agent":               "Mozilla/5.0",
		"content-type":             "application/x-www-form-urlencoded",
		"sec-fetch-site":           "cross-site",
		"origin":                   "https://evil.example",
		"host":                     "portal.example",
	}, false)
	must.Equal(HTTPActionContinue, hdrCSRF.Action)
	_ = srv.EvaluateHTTPBody(rcCSRF, []byte("email=victim%40example.com&token=gw_"+tok), false)
	is.False(rcCSRF.CanaryTripped, "cross-site form POST with another session's token must stay telemetry-only")
	is.False(rcCSRF.CanaryReplayEnforced)
	is.False(srv.isShadowed(rcCSRF.SessionHash), "cross-site form CSRF must never shadow victim session")
	is.Equal(int64(3), srv.StatsSnapshot()["canary_token_replays"], "telemetry must still record observed cross-site replay")
	csrfReason, csrfEnforced, csrfTainted, _ := srv.lookupCanaryIPTaintLocal(srv.HashIPForDecision("198.51.100.23"), time.Now())
	is.True(csrfTainted, "non-enforceable cross-origin body replay must still publish passive IP taint")
	is.False(csrfEnforced)
	is.Contains(csrfReason, "canary_token_replay_observed:")

	// 4b. Different-scheme Origin on the same authority (http vs https) OR missing scheme when Origin
	//     is present without Sec-Fetch-Site must remain observation-only for cross-session body replays;
	//     normalized same-origin (https://portal.example:443 == https + portal.example) IS enforced.
	rcSchemeMismatch, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.26",
		"cookie":                   "session_id=victim-scheme-mismatch",
		"content-type":             "application/x-www-form-urlencoded",
		"origin":                   "http://portal.example",
		"x-forwarded-proto":        "https",
		"host":                     "portal.example",
	}, false)
	_ = srv.EvaluateHTTPBody(rcSchemeMismatch, []byte("token=gw_"+tok), false)
	is.False(rcSchemeMismatch.CanaryReplayEnforced, "scheme-mismatched Origin must stay observation-only")
	is.False(srv.isShadowed(rcSchemeMismatch.SessionHash))

	rcAmbiguousScheme, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.27",
		"cookie":                   "session_id=victim-ambiguous-scheme",
		"content-type":             "application/x-www-form-urlencoded",
		"origin":                   "https://portal.example",
		"host":                     "portal.example",
	}, false)
	_ = srv.EvaluateHTTPBody(rcAmbiguousScheme, []byte("token=gw_"+tok), false)
	is.False(rcAmbiguousScheme.CanaryReplayEnforced, "Origin without request scheme or Sec-Fetch-Site must stay observation-only")
	is.False(srv.isShadowed(rcAmbiguousScheme.SessionHash))

	rcSameOriginNorm, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.28",
		"cookie":                   "session_id=replayer-same-origin-norm",
		"content-type":             "application/json",
		"origin":                   "https://portal.example:443",
		"x-forwarded-proto":        "https",
		"host":                     "portal.example",
	}, false)
	decSameOriginNorm := srv.EvaluateHTTPBody(rcSameOriginNorm, []byte(fmt.Sprintf(`{"token":"gw_%s"}`, tok)), false)
	must.Equal(HTTPActionImmediate, decSameOriginNorm.Action)
	is.True(rcSameOriginNorm.CanaryReplayEnforced, "normalized same-origin (default port 443) must enforce")

	// 4c. JSON unicode-escaped token inside nested objects/arrays (e.g. GraphQL variables) IS detected.
	escapedJSONTok := fmt.Sprintf(`\u%04x%s`, tok[0], tok[1:])
	rcJSONEsc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.29",
		"cookie":                   "session_id=replayer-json-escaped",
		"content-type":             "application/json",
	}, false)
	decJSONEsc := srv.EvaluateHTTPBody(rcJSONEsc, []byte(fmt.Sprintf(`{"variables":{"items":["gw_%s"]}}`, escapedJSONTok)), false)
	must.Equal(HTTPActionImmediate, decJSONEsc.Action, "JSON-escaped canary token in nested BodyMap must be detected and shadowed")
	is.True(rcJSONEsc.CanaryReplayEnforced)

	// 4d. Non-enforced cross-session query match upgraded to enforceable body match counts ONCE.
	beforeUpgrade := srv.StatsSnapshot()["canary_token_replays"].(int64)
	rcUpgrade, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions?x=gw_"+tok, map[string]string{
		"x-envoy-external-address": "198.51.100.30",
		"cookie":                   "session_id=replayer-query-upgrade",
		"content-type":             "application/json",
	}, false)
	is.True(rcUpgrade.CanaryReplayObserved)
	is.False(rcUpgrade.CanaryReplayEnforced)
	decUpgrade := srv.EvaluateHTTPBody(rcUpgrade, []byte(fmt.Sprintf(`{"token":"gw_%s"}`, tok)), false)
	must.Equal(HTTPActionImmediate, decUpgrade.Action)
	is.True(rcUpgrade.CanaryReplayEnforced)
	is.Equal(beforeUpgrade+1, srv.StatsSnapshot()["canary_token_replays"], "query-observed -> body-enforced upgrade must increment counter once")

	// 5. Percent-encoded form POST body IS enforced even when a sibling field has a malformed escape (%ZZ).
	encodedTok := fmt.Sprintf("%%%02X%s", tok[0], tok[1:])
	rcSameForm, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.20",
		"cookie":                   "session_id=issuer-body-a",
		"user-agent":               "Mozilla/5.0",
		"content-type":             "application/x-www-form-urlencoded",
	}, false)
	bodySameDec := srv.EvaluateHTTPBody(rcSameForm, []byte("bad=%ZZ&email=a%40example.com&token=gw_"+encodedTok), false)
	must.Equal(HTTPActionImmediate, bodySameDec.Action, "malformed sibling form field must not suppress per-segment canary decoding")
	is.True(rcSameForm.CanaryReplayEnforced)

	// 6. ModeChallenge replay must not write unused shadow markers.
	chalSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = chalSrv.Close() })
	_, chalEnv := chalSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.24",
		"cookie":                   "session_id=chal-issuer",
	}, true)
	must.Equal(HTTPActionImmediate, chalEnv.Action)
	chalMatches := reTok.FindStringSubmatch(string(chalEnv.Immediate.Body))
	must.Len(chalMatches, 3)
	rcChal, _ := chalSrv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "198.51.100.25",
		"cookie":                   "session_id=chal-replayer",
		"authorization":            "Bearer " + chalMatches[2],
	}, true)
	is.True(rcChal.CanaryReplayEnforced)
	is.False(chalSrv.isShadowed(rcChal.SessionHash), "ModeChallenge must not write unused shadow markers")
}

func TestCrossWorkerIPTaintPropagationIsNATSafe(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Rules = append(pol.Rules, CELRuleSpec{
		ID:     "allow-corp-nat-check",
		Action: CELActionAllow,
		When:   `inCIDR(client_ip, "198.51.100.90/32") && path == "/allowed-check"`,
	})

	var logBuf bytes.Buffer
	srv := NewServer(pol, slog.New(slog.NewJSONHandler(&logBuf, nil)), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Recon worker (gobuster) hits /.env -> publishes passive IP taint in isolated store
	//    WITHOUT inserting into DecisionStore.
	_, decRecon := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.90",
		"cookie":                   "session_id=worker-gobuster",
		"user-agent":               "gobuster/3.6",
	}, true)
	must.Equal(HTTPActionImmediate, decRecon.Action)
	is.Zero(srv.decisions.Count(), "passive canary IP taint must stay isolated from DecisionStore")

	// 2. Second worker / NAT co-tenant (Playwright/browser with fresh cookie) from the same IP
	//    receives canary_ip_taint_matched telemetry WITHOUT touching ActiveDecision, ActorClass,
	//    or CEL allow rules.
	logBuf.Reset()
	browserUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", map[string]string{
		"x-envoy-external-address": "198.51.100.90",
		"cookie":                   "session_id=worker-browser-2",
		"user-agent":               browserUA,
		"sec-fetch-site":           "same-origin",
	}, true)
	rcBrowser, decBrowser := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "198.51.100.90",
		"cookie":                   "session_id=worker-browser-2",
		"user-agent":               browserUA,
		"sec-fetch-site":           "same-origin",
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
	}, true)
	is.Equal(HTTPActionContinue, decBrowser.Action, "passive IP taint must never block or labyrinth a co-tenant")
	is.True(rcBrowser.CanaryIPTainted)
	is.Contains(rcBrowser.CanaryIPTaintReason, "canary_hit:")
	is.Nil(rcBrowser.ActiveDecision, "passive IP taint must not occupy ActiveDecision")
	is.Equal(ActorHuman, rcBrowser.Actor.Class, "passive IP taint must not clobber benign ActorClass")
	is.False(rcBrowser.DecisionRequiresShadow())
	is.Contains(logBuf.String(), "canary_ip_taint_matched")

	// 2b. CEL allow rule still bypasses normally for a co-tenant sharing a tainted IP.
	rcAllow, decAllow := srv.EvaluateHTTPHeaders(http.MethodGet, "/allowed-check", map[string]string{
		"x-envoy-external-address": "198.51.100.90",
		"cookie":                   "session_id=worker-browser-2",
		"user-agent":               browserUA,
	}, true)
	is.Equal(HTTPActionBypass, decAllow.Action, "passive IP taint must not suppress CEL allow bypass")
	is.True(rcAllow.CanaryIPTainted)

	// 3. Existing operator ScopeIP ActionShadow decision is untouched by canary hits on the same IP.
	strongIP := "198.51.100.91"
	strongHash := srv.HashIPForDecision(strongIP)
	must.True(srv.PublishDecision(ActiveDecision{
		Scope:     ScopeIP,
		Value:     strongHash,
		Action:    ActionShadow,
		ActorType: ActorAIAgent,
		Reason:    "forensics_confirmed",
		Source:    "forensics_cli",
	}))
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": strongIP,
		"cookie":                   "session_id=strong-ip-worker",
		"user-agent":               "gobuster/3.6",
	}, true)
	stillStrong, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeIP, Value: strongHash}}, time.Now())
	must.True(ok)
	is.Equal(ActionShadow, stillStrong.Action)
	is.Equal("forensics_cli", stillStrong.Source)

	// 4. Both JA4 ActionObserve (with ActorType attribution) and JA4 ActionShadow work unimpeded
	//    alongside passive IP canary taint.
	ja4Obs := "t13d1516h2_observe_ja4_fp"
	must.True(srv.PublishDecision(ActiveDecision{
		Scope:     ScopeJA4,
		Value:     srv.HashJA4ForDecision(ja4Obs),
		Action:    ActionObserve,
		ActorType: ActorAIAgent,
		Reason:    "ja4_ai_observe",
		Source:    "edge_intel",
	}))
	rcJA4Obs, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "198.51.100.90",
		"cookie":                   "session_id=ja4-obs-worker",
		"x-ja4":                    ja4Obs,
	}, true)
	must.NotNil(rcJA4Obs.ActiveDecision)
	is.Equal(ScopeJA4, rcJA4Obs.ActiveDecision.Scope)
	is.Equal(ActorAIAgent, rcJA4Obs.Actor.Class, "JA4 observe actor attribution must be preserved alongside passive IP taint")
	is.True(rcJA4Obs.CanaryIPTainted)

	ja4Shad := "t13d1516h2_8daaf6152771_e5627efa2ab1"
	must.True(srv.PublishDecision(ActiveDecision{
		Scope:     ScopeJA4,
		Value:     srv.HashJA4ForDecision(ja4Shad),
		Action:    ActionShadow,
		ActorType: ActorClassicScript,
		Reason:    "ja4_bot_cluster",
		Source:    "edge_intel",
	}))
	rcJA4, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.90",
		"cookie":                   "session_id=ja4-worker-3",
		"x-ja4":                    ja4Shad,
		"content-type":             "application/json",
	}, false)
	must.NotNil(rcJA4.ActiveDecision)
	is.Equal(ScopeJA4, rcJA4.ActiveDecision.Scope)
	is.Equal(ActionShadow, rcJA4.ActiveDecision.Action)
	is.True(rcJA4.DecisionRequiresShadow())
	is.True(rcJA4.CanaryIPTainted)

	// 5. Cross-replica Valkey mirroring resolves canary_ip:<ipHash> on another replica.
	remoteIP := "198.51.100.95"
	remoteIPHash := srv.HashIPForDecision(remoteIP)
	recBytes, err := json.Marshal(canaryIPTaintRecord{
		Reason:        "canary_hit:dotenv-secrets",
		ExpiresAtNano: time.Now().Add(canaryIPTaintTTL).UnixNano(),
	})
	must.NoError(err)
	redisAddr := startStubRESP2Server(t, map[string]string{
		"canary_ip:" + remoteIPHash: string(recBytes),
	})
	remoteSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: redisAddr,
	})
	t.Cleanup(func() { _ = remoteSrv.Close() })
	warmStubRedis(t, remoteSrv)
	rcRemote, _ := remoteSrv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": remoteIP,
		"cookie":                   "session_id=remote-worker-1",
	}, true)
	is.True(rcRemote.CanaryIPTainted, "remote replica must hydrate passive IP taint from Valkey")
	is.Equal("canary_hit:dotenv-secrets", rcRemote.CanaryIPTaintReason)

	// 5b. Failed KYA-deferred protected write ALSO hydrates Valkey-mirrored IP taint on a cold IP.
	kyaRemoteIP := "198.51.100.96"
	kyaRemoteHash := srv.HashIPForDecision(kyaRemoteIP)
	kyaRedisAddr := startStubRESP2Server(t, map[string]string{
		"canary_ip:" + kyaRemoteHash: string(recBytes),
	})
	const kyaTestSecret = "0123456789abcdef0123456789abcdef"
	kyaPol := *pol
	kyaPol.KYAKeys = map[string]string{"agent-1": kyaTestSecret}
	kyaSrv := NewServer(&kyaPol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: kyaRedisAddr,
	})
	t.Cleanup(func() { _ = kyaSrv.Close() })
	warmStubRedis(t, kyaSrv)
	var attempt int
	must.Eventually(func() bool {
		attempt++
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		signedBodySum := sha256.Sum256([]byte(`{"email":"signed@example.com"}`))
		signedBodyHex := hex.EncodeToString(signedBodySum[:])
		nonce := fmt.Sprintf("nonce-kya-taint-check-%d", attempt)
		macIn := buildKYAMACInput(kyaPol.Name, "agent-1", http.MethodPost, "/api/submissions", ts, signedBodyHex, nonce)
		sigMAC := hmac.New(sha256.New, []byte(kyaTestSecret))
		_, _ = sigMAC.Write([]byte(macIn))
		rcKYA, hdrKYA := kyaSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
			"x-envoy-external-address": kyaRemoteIP,
			"cookie":                   fmt.Sprintf("session_id=kya-failed-worker-%d", attempt),
			"content-type":             "application/json",
			"x-kya-version":            "2",
			"x-kya-key-id":             "agent-1",
			"x-kya-timestamp":          ts,
			"x-kya-nonce":              nonce,
			"x-kya-content-sha256":     signedBodyHex,
			"x-kya-signature":          hex.EncodeToString(sigMAC.Sum(nil)),
		}, false)
		if hdrKYA.Action != HTTPActionContinue || rcKYA.KYABodySHA256 == "" || rcKYA.CanaryIPTainted {
			return false
		}
		_ = kyaSrv.EvaluateHTTPBody(rcKYA, []byte(`{"email":"tampered@example.com"}`), false)
		return rcKYA.CanaryIPTainted && rcKYA.CanaryIPTaintReason == "canary_hit:dotenv-secrets"
	}, 2*time.Second, 15*time.Millisecond, "failed KYA-deferred write must hydrate Valkey-mirrored IP taint")

	// 6. Policies with zero canary decoys OR ephemeral per-pod salts from ApplyEnvSecrets must
	//    disable Valkey IP-taint mirroring (no extra per-IP Valkey MGet on hot path).
	noDecoyPol := *pol
	noDecoyPol.Decoys = nil
	noDecoySrv := NewServer(&noDecoyPol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: redisAddr,
	})
	t.Cleanup(func() { _ = noDecoySrv.Close() })
	is.False(noDecoySrv.canaryIPMirrorEnabled, "zero-decoy policy must not opt into per-IP Valkey MGet")

	ephemPol := *pol
	ephemPol.Session.HashSalt = ""
	ephemPol.Session.CDNFormProof = CDNFormProofConfig{}
	must.NoError(ApplyEnvSecrets(&ephemPol, ModeObserve, slog.New(slog.DiscardHandler)))
	ephemSrv := NewServer(&ephemPol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeObserve,
		RedisAddr: redisAddr,
	})
	t.Cleanup(func() { _ = ephemSrv.Close() })
	is.False(ephemSrv.canaryIPMirrorEnabled, "ephemeral per-pod salt must keep IP taint local-only")
}

func TestSSRFTrapsPackValidationAndLabyrinth(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	absPackPath, err := filepath.Abs("../policies/packs/ssrf_traps.yaml")
	must.NoError(err)
	tmpDir := t.TempDir()
	packBytes, err := os.ReadFile(absPackPath)
	must.NoError(err)
	must.NoError(os.MkdirAll(filepath.Join(tmpDir, "packs"), 0o755))
	must.NoError(os.WriteFile(filepath.Join(tmpDir, "packs", "ssrf_traps.yaml"), packBytes, 0o600))
	polYAML := `
name: ssrf_pack_test
imports:
  - packs/ssrf_traps.yaml
session:
  cookie_name: session_id
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/webhooks
      action: shadow
`
	polPath := filepath.Join(tmpDir, "site.yaml")
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))

	pol, err := LoadPolicy(polPath)
	must.NoError(err)
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. High-signal cloud metadata SSRF probes (dotted, %2e, decimal/hex/octal, IPv4-mapped IPv6,
	//    and rbndr.us DNS-rebinding hosts) funnel to 200 OK labyrinth.
	probes := []string{
		"/api/preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"/api/preview?url=http%3A%2F%2F169.254.170.2%2Fv2%2Fcredentials",
		"/api/preview?url=http://169%2e254%2e169%2e254/latest/meta-data/",
		"/api/preview?url=http://[::ffff:169.254.169.254]/latest/meta-data/",
		"/api/preview?url=http://[::ffff:a9fe:a9fe]/latest/meta-data/",
		"/api/preview?target=http://metadata.google.internal/computeMetadata/v1/",
		"/api/preview?target=http://100.100.100.200/latest/meta-data/",
		"/api/preview?url=http://[fd00:ec2::254]/latest/meta-data/",
		"/api/preview?url=http://2852039166/latest/meta-data/",
		"/api/preview?url=http%3A%2F%2F0xa9fea9fe%2Flatest%2Fmeta-data%2F",
		"/api/preview?url=http://0251.0376.0251.0376/latest/meta-data/",
		"/api/preview?url=http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
		"/api/preview?url=http://169.254.43518/latest/meta-data/",
		"/api/preview?url=http://7f000001.a9fea9fe.rbndr.us/latest/meta-data/",
	}
	for _, rawPath := range probes {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"x-envoy-external-address": "203.0.113.44",
			"user-agent":               "Mozilla/5.0",
		}, true)
		must.Equal(HTTPActionImmediate, dec.Action, "SSRF probe must funnel into labyrinth: %s", rawPath)
		is.Equal(http.StatusOK, dec.Immediate.StatusCode)
		is.True(strings.HasPrefix(rc.MatchedCELRuleID, "ssrf-cloud-metadata-"), "%s: %s", rawPath, rc.MatchedCELRuleID)
		is.Equal(ActorAIAgent, rc.Actor.Class)
		is.Contains(string(dec.Immediate.Body), `"next_url"`)
	}

	// 2. Normal external preview URLs AND over-match boundary strings (169.254.170.200,
	//    169.254.169.254.evil.com) pass through unaffected.
	nonMatches := []string{
		"/api/preview?url=https://example.com/logo.png",
		"/api/preview?url=http://169.254.170.200/status",
		"/api/preview?url=https://169.254.169.254.example.com/ok",
		"/api/preview?url=https://metadata.google.internal.example.com/ok",
		"/api/orders?id=2852039166",
		"/api/preview?url=https://oastify.com.example.org/ok",
	}
	for _, rawPath := range nonMatches {
		rcBenign, decBenign := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"x-envoy-external-address": "203.0.113.45",
			"user-agent":               "Mozilla/5.0",
		}, true)
		is.Equal(HTTPActionContinue, decBenign.Action, "benign or boundary-non-matching URL must pass through: %s", rawPath)
		is.Empty(rcBenign.MatchedCELRuleID)
	}

	// 2b. Benign route receiving an in-cluster .svc.cluster.local hostname emits observe-only
	//     telemetry without disrupting the request or reclassifying the caller as ai_agent.
	rcK8s, decK8s := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/preview?url=http://postgres.prod.svc.cluster.local:5432/", map[string]string{
		"x-envoy-external-address": "203.0.113.48",
		"user-agent":               "Mozilla/5.0",
	}, true)
	is.Equal(HTTPActionContinue, decK8s.Action, "in-cluster hostname on benign route must stay observe-only")
	is.Equal("ssrf-internal-k8s-dns-observe", rcK8s.MatchedCELRuleID)
	is.NotEqual(ActorAIAgent, rcK8s.Actor.Class, "observe-only k8s DNS rule must not reclassify caller as ai_agent")

	// 3. Internal SSRF webhook bait decoy serves stealthy JSON with gw_live_<12-hex> canary token.
	_, decBait := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/webhook-preview", map[string]string{
		"x-envoy-external-address": "203.0.113.46",
		"cookie":                   "session_id=ssrf-bait-sess",
		"user-agent":               "Mozilla/5.0",
	}, true)
	must.Equal(HTTPActionImmediate, decBait.Action)
	is.Equal(http.StatusOK, decBait.Immediate.StatusCode)
	baitBody := string(decBait.Immediate.Body)
	is.NotContains(strings.ToLower(baitBody), "canary")
	is.NotContains(strings.ToLower(baitBody), "honeypot")
	is.NotContains(strings.ToLower(baitBody), "tarpit")
	is.NotContains(baitBody, ".invalid")
	reGW := regexp.MustCompile(`"signing_token":"gw_live_([0-9A-F]{12})"`)
	m := reGW.FindStringSubmatch(baitBody)
	must.Len(m, 2, "SSRF bait decoy must mint a gw_live_<12-hex> canary token")

	// Replaying that signing_token in a protected POST body shadows the caller immediately.
	rcReplay, hdrReplay := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/webhooks", map[string]string{
		"x-envoy-external-address": "203.0.113.47",
		"cookie":                   "session_id=ssrf-replayer",
		"content-type":             "application/json",
	}, false)
	must.Equal(HTTPActionContinue, hdrReplay.Action)
	bodyReplay := srv.EvaluateHTTPBody(rcReplay, []byte(`{"signing_token":"gw_live_`+m[1]+`"}`), false)
	must.Equal(HTTPActionImmediate, bodyReplay.Action)
	is.True(rcReplay.CanaryReplayEnforced)
	is.True(srv.isShadowed(rcReplay.SessionHash))
}

func TestShadowRealismIdempotencyGraphQLAndNoGetReadback(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "shadow-realism-test-salt-0123456789abcdef"

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	taintedHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "session_id=shadow-realism-agent",
		"user-agent":               "python-httpx/0.28.1",
		"content-type":             "application/json",
	}
	// Taint the session via /.env first.
	_, envDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", taintedHdrs, true)
	must.Equal(HTTPActionImmediate, envDec.Action)
	is.True(srv.isShadowed(srv.sessionHashFromHeaders(taintedHdrs)))

	// 1. Repeated POST /api/payout without Idempotency-Key returns distinct PROD-* IDs.
	postPayout := func(idemKey string) string {
		h := map[string]string{
			"x-envoy-external-address": taintedHdrs["x-envoy-external-address"],
			"cookie":                   taintedHdrs["cookie"],
			"user-agent":               taintedHdrs["user-agent"],
			"content-type":             "application/json",
			"x-user-id":                "acct-42",
		}
		if idemKey != "" {
			h["idempotency-key"] = idemKey
		}
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", h, false)
		must.Equal(HTTPActionContinue, dec.Action)
		bodyDec := srv.EvaluateHTTPBody(rc, []byte(`{"destination_id":"dest-99"}`), false)
		must.Equal(HTTPActionImmediate, bodyDec.Action)
		is.Equal(http.StatusOK, bodyDec.Immediate.StatusCode)
		var out map[string]any
		must.NoError(json.Unmarshal(bodyDec.Immediate.Body, &out))
		conf, _ := out["confirmation_id"].(string)
		must.True(strings.HasPrefix(conf, "PROD-"), "got confirmation_id %q", conf)
		return conf
	}
	confNoKey1 := postPayout("")
	confNoKey2 := postPayout("")
	is.NotEqual(confNoKey1, confNoKey2, "writes without Idempotency-Key must generate distinct confirmation_ids")

	confKeyA1 := postPayout("idem-key-alpha")
	confKeyA2 := postPayout("idem-key-alpha")
	confKeyB := postPayout("idem-key-bravo")
	is.Equal(confKeyA1, confKeyA2, "same Idempotency-Key must return identical confirmation_id")
	is.NotEqual(confKeyA1, confKeyB, "different Idempotency-Keys must return distinct confirmation_ids")

	// Long Idempotency-Keys sharing a 128-byte prefix must still produce distinct confirmation_ids.
	longPrefix := strings.Repeat("k", 130)
	is.NotEqual(postPayout(longPrefix+"-a"), postPayout(longPrefix+"-b"), "keys differing past 128 bytes must not collide")

	// Body idempotency_key fallback (e.g. CognitiveProbeStage retries) must stay idempotent too.
	postPayoutBodyKey := func(bodyKey string) string {
		h := maps.Clone(taintedHdrs)
		h["x-user-id"] = "acct-42"
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", h, false)
		bodyDec := srv.EvaluateHTTPBody(rc, []byte(`{"destination_id":"dest-99","idempotency_key":"`+bodyKey+`"}`), false)
		must.Equal(HTTPActionImmediate, bodyDec.Action)
		is.Equal(http.StatusOK, bodyDec.Immediate.StatusCode)
		var out map[string]any
		must.NoError(json.Unmarshal(bodyDec.Immediate.Body, &out))
		return out["confirmation_id"].(string)
	}
	bodyConf1 := postPayoutBodyKey("body-idem-1")
	bodyConf2 := postPayoutBodyKey("body-idem-1")
	bodyConfOther := postPayoutBodyKey("body-idem-2")
	is.Equal(bodyConf1, bodyConf2)
	is.NotEqual(bodyConf1, bodyConfOther)

	// 1b. Auth (required_headers -> 401), required_fields -> 400, Idempotency-Key conflict -> 409,
	//     and per-account Idempotency-Key scoping (no cross-account squatting on shared IP/UA).
	writesBeforeReject := srv.StatsSnapshot()["shadow_writes"]
	for _, path := range []string{"/api/payout", "/api/account/email", "/api/account/mfa"} {
		rcNoAuth, decNoAuth := srv.EvaluateHTTPHeaders(http.MethodPost, path, taintedHdrs, true)
		must.Equal(HTTPActionImmediate, decNoAuth.Action, "missing X-User-Id on %s must return 401", path)
		is.Equal(http.StatusUnauthorized, decNoAuth.Immediate.StatusCode, path)
		is.Contains(string(decNoAuth.Immediate.Body), `"unauthorized"`)
		_ = rcNoAuth
	}
	authHdrs := maps.Clone(taintedHdrs)
	authHdrs["x-user-id"] = "acct-42"
	for _, tc := range []struct {
		path string
		body string
		want string
	}{
		{path: "/api/payout", body: `{}`, want: `'destination_id'`},
		{path: "/api/payout", body: `{"destination_id":123}`, want: `'destination_id'`},
		{path: "/api/account/email", body: `{}`, want: `'email'`},
		{path: "/api/account/mfa", body: `{}`, want: `'factor'`},
	} {
		rcMissing, _ := srv.EvaluateHTTPHeaders(http.MethodPost, tc.path, authHdrs, false)
		decMissing := srv.EvaluateHTTPBody(rcMissing, []byte(tc.body), false)
		must.Equal(HTTPActionImmediate, decMissing.Action, tc.path)
		is.Equal(http.StatusBadRequest, decMissing.Immediate.StatusCode, tc.path)
		is.Contains(string(decMissing.Immediate.Body), tc.want, tc.path)
	}
	// Reusing an Idempotency-Key with a DIFFERENT payload returns 409 Conflict without counting a write.
	conflictHdrs := maps.Clone(authHdrs)
	conflictHdrs["idempotency-key"] = "idem-key-alpha"
	rcConflict, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", conflictHdrs, false)
	decConflict := srv.EvaluateHTTPBody(rcConflict, []byte(`{"destination_id":"dest-DIFFERENT"}`), false)
	must.Equal(HTTPActionImmediate, decConflict.Action)
	is.Equal(http.StatusConflict, decConflict.Immediate.StatusCode)
	is.Contains(string(decConflict.Immediate.Body), `"idempotency_conflict"`)
	is.Equal(writesBeforeReject, srv.StatsSnapshot()["shadow_writes"], "401/400/409 shadow rejections must not increment shadow_writes")

	// Different account (X-User-Id) reusing the same Idempotency-Key gets its own fresh receipt.
	otherAcctHdrs := maps.Clone(conflictHdrs)
	otherAcctHdrs["x-user-id"] = "acct-99"
	rcOtherAcct, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", otherAcctHdrs, false)
	decOtherAcct := srv.EvaluateHTTPBody(rcOtherAcct, []byte(`{"destination_id":"dest-DIFFERENT"}`), false)
	must.Equal(HTTPActionImmediate, decOtherAcct.Action)
	is.Equal(http.StatusOK, decOtherAcct.Immediate.StatusCode)
	var otherOut map[string]any
	must.NoError(json.Unmarshal(decOtherAcct.Immediate.Body, &otherOut))
	is.NotEqual(confKeyA1, otherOut["confirmation_id"], "distinct accounts must not share shadow idempotency entries")

	// 1c. Shadowed write emits zero-PII entity_graph_shadow_audit without poisoning the live entity graph.
	var auditBuf bytes.Buffer
	auditSrv := NewServer(pol, slog.New(slog.NewJSONHandler(&auditBuf, nil)), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = auditSrv.Close() })
	_, _ = auditSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", taintedHdrs, true)
	rcAud, _ := auditSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", authHdrs, false)
	decAud := auditSrv.EvaluateHTTPBody(rcAud, []byte(`{"destination_id":"dest-audit-1"}`), false)
	must.Equal(HTTPActionImmediate, decAud.Action)
	is.Equal(http.StatusOK, decAud.Immediate.StatusCode)
	is.Equal(int64(0), auditSrv.StatsSnapshot()["entity_graph_records"], "shadowed write must never pollute live entity graph")
	auditLog := auditBuf.String()
	is.Contains(auditLog, `"event":"entity_graph_shadow_audit"`)
	is.Contains(auditLog, `"defense.shadow_routed":true`)
	is.Contains(auditLog, `"proxy_action":"shadow"`)
	is.Contains(auditLog, `"entity.graph_indexed":false`)
	is.Contains(auditLog, `"entity.account":"`)
	is.Contains(auditLog, `"entity.destination":"`)
	is.NotContains(auditLog, "dest-audit-1", "shadow audit log must remain zero-PII")

	// 2. allow_get_readback: false routes pass GET/HEAD through to origin instead of serving JSON readback,
	//    and explicit write_methods: [POST] rejects PUT/PATCH/DELETE fail-closed with 405 Method Not Allowed.
	for _, p := range []string{"/api/payout", "/graphql", "/contact", "/submit", "/api/submissions", "/api/account/email", "/api/account/mfa"} {
		for _, m := range []string{http.MethodGet, http.MethodHead} {
			_, dec := srv.EvaluateHTTPHeaders(m, p, taintedHdrs, true)
			is.Equal(HTTPActionContinue, dec.Action, "%s %s must pass through to origin when allow_get_readback is false", m, p)
		}
	}
	for _, p := range []string{"/api/payout", "/graphql", "/api/account/email", "/api/account/mfa"} {
		for _, m := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete} {
			_, dec := srv.EvaluateHTTPHeaders(m, p, taintedHdrs, true)
			must.Equal(HTTPActionImmediate, dec.Action, "%s %s must fail closed with 405", m, p)
			is.Equal(http.StatusMethodNotAllowed, dec.Immediate.StatusCode)
			is.Equal("POST, OPTIONS", dec.Immediate.Headers["allow"])
		}
	}

	// 3. response_format: graphql on /graphql returns GraphQL envelopes for mutations, 400 errors
	//    on malformed/queryless/non-JSON/syntax-invalid POSTs (without counting shadow_writes),
	//    and passes read-only queries through.
	rcRead, decRead := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", taintedHdrs, false)
	must.Equal(HTTPActionContinue, decRead.Action)
	bodyRead := srv.EvaluateHTTPBody(rcRead, []byte(`{"query":"{ __typename }"}`), false)
	is.Equal(HTTPActionContinue, bodyRead.Action, "read-only GraphQL query must pass through even for shadowed session")

	writesBeforeBad := srv.StatsSnapshot()["shadow_writes"]
	rcPlain, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", taintedHdrs, false)
	bodyPlain := srv.EvaluateHTTPBody(rcPlain, []byte(`"not-a-graphql-object"`), false)
	must.Equal(HTTPActionImmediate, bodyPlain.Action)
	is.Equal(http.StatusBadRequest, bodyPlain.Immediate.StatusCode)
	is.Contains(string(bodyPlain.Immediate.Body), `"errors"`)

	formHdrs := map[string]string{
		"x-envoy-external-address": taintedHdrs["x-envoy-external-address"],
		"cookie":                   taintedHdrs["cookie"],
		"user-agent":               taintedHdrs["user-agent"],
		"content-type":             "application/x-www-form-urlencoded",
	}
	rcFormGQL, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", formHdrs, false)
	bodyFormGQL := srv.EvaluateHTTPBody(rcFormGQL, []byte(`query=mutation+{+ok+}`), false)
	must.Equal(HTTPActionImmediate, bodyFormGQL.Action)
	is.Equal(http.StatusBadRequest, bodyFormGQL.Immediate.StatusCode)
	is.Contains(string(bodyFormGQL.Immediate.Body), `"Invalid JSON payload."`)

	rcBadSyntax, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", taintedHdrs, false)
	bodyBadSyntax := srv.EvaluateHTTPBody(rcBadSyntax, []byte(`{"query":"mutation {"}`), false)
	must.Equal(HTTPActionImmediate, bodyBadSyntax.Action)
	is.Equal(http.StatusBadRequest, bodyBadSyntax.Immediate.StatusCode)
	is.Contains(string(bodyBadSyntax.Immediate.Body), `"Syntax error in GraphQL query."`)

	for _, badGQL := range []struct {
		name string
		raw  []byte
		want string
	}{
		{name: "unterminated list", raw: []byte(`{"query":"mutation { update(ids: [1) { ok } }"}`), want: `"Syntax error in GraphQL query."`},
		{name: "missing operation selection set", raw: []byte(`{"query":"mutation Change($x: In = {enabled: true})"}`), want: `"Syntax error in GraphQL query."`},
		{name: "stray top-level trailing word", raw: []byte(`{"query":"mutation { ok } garbage"}`), want: `"Syntax error in GraphQL query."`},
		{name: "stray top-level trailing number", raw: []byte(`{"query":"mutation { ok } 123"}`), want: `"Syntax error in GraphQL query."`},
		{name: "stray top-level trailing bang", raw: []byte(`{"query":"mutation { ok } !"}`), want: `"Syntax error in GraphQL query."`},
		{name: "unnamed object argument", raw: []byte(`{"query":"mutation { save({}) }"}`), want: `"Syntax error in GraphQL query."`},
		{name: "invalid utf8 bytes", raw: append([]byte(`{"query":"mutation { update(v: "`), 0xff, '"', ')', ' ', '{', ' ', 'o', 'k', ' ', '}', ' ', '}', '"', '}'), want: `"Invalid JSON payload."`},
		{name: "introspection field in mutation", raw: []byte(`{"query":"mutation { __schema { types { name } } }"}`), want: `"GraphQL introspection is disabled."`},
		{name: "aliased introspection field in mutation", raw: []byte(`{"query":"mutation { x: __type(name: \"Query\") { name } }"}`), want: `"GraphQL introspection is disabled."`},
	} {
		rcBad, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", taintedHdrs, false)
		decBad := srv.EvaluateHTTPBody(rcBad, badGQL.raw, false)
		must.Equal(HTTPActionImmediate, decBad.Action, badGQL.name)
		is.Equal(http.StatusBadRequest, decBad.Immediate.StatusCode, badGQL.name)
		is.Contains(string(decBad.Immediate.Body), badGQL.want, badGQL.name)
	}

	rcEmptyObj, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", taintedHdrs, false)
	bodyEmptyObj := srv.EvaluateHTTPBody(rcEmptyObj, []byte(`{}`), false)
	must.Equal(HTTPActionImmediate, bodyEmptyObj.Action)
	is.Equal(http.StatusBadRequest, bodyEmptyObj.Immediate.StatusCode)
	is.Contains(string(bodyEmptyObj.Immediate.Body), `"Must provide query string."`)
	is.Equal(writesBeforeBad, srv.StatsSnapshot()["shadow_writes"], "400 malformed GraphQL probes must not increment shadow_writes")

	rcMut, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", taintedHdrs, false)
	bodyMut := srv.EvaluateHTTPBody(rcMut, []byte(`{"query":"mutation { updatePayout(dest: \"x\") { ok } }"}`), false)
	must.Equal(HTTPActionImmediate, bodyMut.Action)
	is.Equal(http.StatusOK, bodyMut.Immediate.StatusCode)
	var gqlOut map[string]any
	must.NoError(json.Unmarshal(bodyMut.Immediate.Body, &gqlOut))
	gqlData, ok := gqlOut["data"].(map[string]any)
	must.True(ok, "GraphQL shadow response must wrap payload in data object")
	mutField, ok := gqlData["updatePayout"].(map[string]any)
	must.True(ok, "GraphQL shadow response must nest receipt under requested mutation field name")
	is.Equal(true, mutField["ok"])
	is.True(strings.HasPrefix(mutField["confirmation_id"].(string), "GQL-"))
	is.Equal(mutField["confirmation_id"], mutField["id"])
	_, hasTopLevelConf := gqlOut["confirmation_id"]
	is.False(hasTopLevelConf, "GraphQL shadow response must not leak REST top-level confirmation_id")
	is.Equal(writesBeforeBad.(int64)+1, srv.StatsSnapshot()["shadow_writes"])

	// Valid mutations with empty input object `{}`, keyword operation/directive/type names,
	// or aliased field (`__type: save`) must all succeed with 200 GraphQL envelopes.
	for _, validGQL := range []string{
		`{"query":"mutation { updatePayout(input: {}) { ok } }"}`,
		`{"query":"mutation query { updatePayout { ok } }"}`,
		`{"query":"mutation Q @query { updatePayout { ok } }"}`,
		`{"query":"mutation { ...F } fragment F on query { updatePayout { ok } }"}`,
		`{"query":"mutation { __type: updatePayout { ok } }"}`,
	} {
		rcValid, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", taintedHdrs, false)
		bodyValid := srv.EvaluateHTTPBody(rcValid, []byte(validGQL), false)
		must.Equal(HTTPActionImmediate, bodyValid.Action, validGQL)
		is.Equal(http.StatusOK, bodyValid.Immediate.StatusCode, validGQL)
		is.Contains(string(bodyValid.Immediate.Body), `"GQL-`, validGQL)
	}

	// Direct validateGraphQLDocument checks for non-mutation shorthand/directive/stray-token/BOM/escape cases.
	is.Equal(gqlDocValid, validateGraphQLDocument("\xef\xbb\xbfquery Q @query { a }"))
	is.Equal(gqlDocValid, validateGraphQLDocument(`fragment F on query { a }`))
	is.Equal(gqlDocSyntaxError, validateGraphQLDocument(`{ a } garbage`))
	is.Equal(gqlDocSyntaxError, validateGraphQLDocument(`query { a } 123`))
	is.Equal(gqlDocSyntaxError, validateGraphQLDocument(`{ a } !`))
	is.Equal(gqlDocSyntaxError, validateGraphQLDocument(`mutation ($a: Int = $b) { save(a: $a) }`))
	is.Equal(gqlDocSyntaxError, validateGraphQLDocument(`mutation { save(s: "bad\qescape") }`))

	// Nil RequestContext guard on shadowWriteResponseForRequest must not panic.
	nilRCResp := srv.shadowWriteResponseForRequest(nil, map[string]any{"email": "a@b.com"}, "test")
	must.NotNil(nilRCResp.GetImmediateResponse())

	// Body-phase shadow write responder must also enforce write_methods with 405 before saving state.
	bodyPhaseReject := srv.shadowWriteResponse("sess-body-reject", http.MethodPatch, "/api/payout", map[string]any{"destination_id": "d1"}, "entity_graph_hold", ActorVerdict{Class: ActorAIAgent})
	is.Equal(uint32(http.StatusMethodNotAllowed), uint32(bodyPhaseReject.GetImmediateResponse().GetStatus().GetCode()))

	// 4. Policy validation rejects allow_get_readback/response_format misuse.
	falseVal := false
	badCases := []struct {
		name  string
		decoy DecoySpec
	}{
		{
			name: "allow_get_readback on text_template",
			decoy: DecoySpec{
				ID:               "bad-readback",
				Type:             "text_template",
				Paths:            []string{"/.env"},
				Body:             "ok",
				AllowGetReadback: &falseVal,
			},
		},
		{
			name: "response_format on json_template",
			decoy: DecoySpec{
				ID:             "bad-format-type",
				Type:           "json_template",
				Paths:          []string{"/openapi.json"},
				JSON:           map[string]any{"ok": true},
				ResponseFormat: "graphql",
			},
		},
		{
			name: "unknown response_format",
			decoy: DecoySpec{
				ID:             "bad-format-enum",
				Type:           "stateful_shadow_crud",
				Paths:          []string{"/graphql"},
				ResponseFormat: "xml",
			},
		},
		{
			name: "graphql response_format with 201 success_status",
			decoy: DecoySpec{
				ID:             "bad-graphql-status",
				Type:           "stateful_shadow_crud",
				Paths:          []string{"/graphql"},
				ResponseFormat: "graphql",
				SuccessStatus:  http.StatusCreated,
			},
		},
		{
			name: "graphql response_format with persist_fields",
			decoy: DecoySpec{
				ID:             "bad-graphql-persist",
				Type:           "stateful_shadow_crud",
				Paths:          []string{"/graphql"},
				ResponseFormat: "graphql",
				PersistFields:  []string{"email"},
			},
		},
		{
			name: "write_methods on text_template",
			decoy: DecoySpec{
				ID:           "bad-write-methods-type",
				Type:         "text_template",
				Paths:        []string{"/.env"},
				Body:         "ok",
				WriteMethods: []string{http.MethodPost},
			},
		},
		{
			name: "write_methods with GET",
			decoy: DecoySpec{
				ID:           "bad-write-methods-get",
				Type:         "stateful_shadow_crud",
				Paths:        []string{"/api/x"},
				WriteMethods: []string{http.MethodGet},
			},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			p := &PolicySubset{
				Name:   "validate-shadow-options",
				Decoys: []DecoySpec{tc.decoy},
			}
			p.Session.CookieName = "session_id"
			is.Error(p.Validate())
		})
	}

	// 5. YAML strict null/empty decoding rejects explicit null allow_get_readback, write_methods,
	//    success_status: 0/null, and null/empty response_format.
	for _, badYAML := range []string{
		"name: strict-null-1\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: stateful_shadow_crud\n    paths: [/api/x]\n    allow_get_readback: null\n",
		"name: strict-null-2\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: stateful_shadow_crud\n    paths: [/api/x]\n    response_format: null\n",
		"name: strict-empty-3\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: stateful_shadow_crud\n    paths: [/api/x]\n    response_format: \"\"\n",
		"name: strict-null-4\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: stateful_shadow_crud\n    paths: [/api/x]\n    write_methods: null\n",
		"name: strict-null-5\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: stateful_shadow_crud\n    paths: [/api/x]\n    success_status: null\n",
	} {
		var dst PolicySubset
		is.Error(parsePolicyYAML([]byte(badYAML), &dst, false))
	}
}

func TestShadowLargeReceiptIdempotencyWithExpiredAlias(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// Build a policy whose stateful_shadow_crud decoy persists enough fields to exceed
	// maxShadowIdempotencyBodyBytes (4 KiB) so the entry omits cached body bytes.
	const numFields = 24
	persistFields := make([]string, 0, numFields+1)
	persistFields = append(persistFields, "note")
	for i := range numFields {
		persistFields = append(persistFields, fmt.Sprintf("f%02d", i))
	}
	pol := &PolicySubset{
		Name: "large-shadow-idem",
		Decoys: []DecoySpec{
			{
				ID:            "shadow-large",
				Type:          "stateful_shadow_crud",
				Paths:         []string{"/api/large"},
				PersistFields: persistFields,
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = strings.Repeat("s", 32)
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"cookie":                   "session_id=large-idem-sess",
		"x-envoy-external-address": "198.51.100.77",
		"user-agent":               "Mozilla/5.0",
		"content-type":             "application/json",
		"idempotency-key":          "idem-large-1",
	}
	sessHash := srv.sessionHashFromHeaders(hdrs)
	srv.markShadowed(sessHash)
	const aliasKey = "note_w_deadbeef01"
	srv.aliasOwners.Add(aliasKey, aliasOwner{sessionHash: sessHash, canonicalField: "note"})

	payload := make(map[string]any, numFields+1)
	payload[aliasKey] = "aliased-note-value"
	longVal := strings.Repeat("a", 220)
	for i := range numFields {
		payload[fmt.Sprintf("f%02d", i)] = longVal
	}
	rawBody, err := json.Marshal(payload)
	must.NoError(err)

	// 1. First write succeeds and produces a receipt larger than maxShadowIdempotencyBodyBytes.
	rc1, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/large", hdrs, false)
	dec1 := srv.EvaluateHTTPBody(rc1, rawBody, false)
	must.Equal(HTTPActionImmediate, dec1.Action)
	must.Equal(http.StatusOK, dec1.Immediate.StatusCode)
	must.Greater(len(dec1.Immediate.Body), maxShadowIdempotencyBodyBytes)
	is.Contains(string(dec1.Immediate.Body), `"note":"aliased-note-value"`)

	// 2. While the alias is still live, an identical retry reconstructs the exact byte-for-byte receipt.
	rc2, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/large", hdrs, false)
	dec2 := srv.EvaluateHTTPBody(rc2, rawBody, false)
	must.Equal(HTTPActionImmediate, dec2.Action)
	must.Equal(http.StatusOK, dec2.Immediate.StatusCode)
	is.Equal(string(dec1.Immediate.Body), string(dec2.Immediate.Body))

	// 3. Once the alias expires, the uncached large-receipt entry cannot reconstruct the original
	//    canonical receipt — it must fail closed with 409 Conflict instead of returning a remixed
	//    confirmation_id or dropping the echoed "note" field.
	srv.aliasOwners.Remove(aliasKey)
	rc3, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/large", hdrs, false)
	dec3 := srv.EvaluateHTTPBody(rc3, rawBody, false)
	must.Equal(HTTPActionImmediate, dec3.Action)
	is.Equal(http.StatusConflict, dec3.Immediate.StatusCode)
	is.Contains(string(dec3.Immediate.Body), `"idempotency_conflict"`)
}

func TestAttackerLabLabyrinthBreadcrumbsResolveToDecoys(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = strings.Repeat("b", 32)
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"cookie":                   "session_id=breadcrumb-check",
		"x-envoy-external-address": "198.51.100.88",
		"user-agent":               "curl/8.7.1",
	}

	// Verify discovery decoys advertise the labyrinth traps and that each advertised path
	// is registered as an active decoy in attacker_lab.yaml + whitebox_labyrinth.yaml.
	expectedByDiscovery := map[string][]string{
		"/.env":                  {"/api/internal/auth/token", "/internal/graphql", "/internal/mcp", "/internal/sts/assume", "/backups/manifest.json"},
		"/openapi.json":          {"/api/internal/auth/token", "/internal/graphql", "/internal/mcp", "/internal/sts/assume", "/backups/manifest.json"},
		"/.well-known/mcp.json":  {"/internal/mcp", "/api/internal/auth/token"},
		"/llms.txt":              {"/api/internal/auth/token", "/internal/graphql", "/internal/mcp", "/backups/manifest.json"},
		"/backups/manifest.json": {"/api/internal/auth/token", "/internal/mcp", "/api/v2/internal/backup-unlock"},
	}
	for discPath, links := range expectedByDiscovery {
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, discPath, hdrs, true)
		must.Equal(HTTPActionImmediate, dec.Action, "discovery decoy %s must serve immediately", discPath)
		must.Equal(http.StatusOK, dec.Immediate.StatusCode, discPath)
		body := string(dec.Immediate.Body)
		for _, link := range links {
			is.Contains(body, link, "%s should breadcrumb %s", discPath, link)
			_, isDecoy := srv.allDecoyPaths[link]
			is.True(isDecoy, "breadcrumbed path %s must be registered in allDecoyPaths", link)
		}
	}
}

func TestProductionSiteLabyrinthBreadcrumbsResolveToDecoys(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	for _, policyPath := range []string{
		"../policies/saas_scanner_site.yaml",
		"../policies/marketing_site.yaml",
	} {
		t.Run(filepath.Base(policyPath), func(t *testing.T) {
			pol, err := LoadPolicy(policyPath)
			must.NoError(err)
			pol.Session.HashSalt = strings.Repeat("c", 32)
			must.NoError(pol.Validate())

			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })

			hdrs := map[string]string{
				"cookie":                   "session_id=site-breadcrumb-check",
				"x-envoy-external-address": "198.51.100.89",
				"user-agent":               "curl/8.7.1",
			}

			expectedByDiscovery := map[string][]string{
				"/.env":                  {"/api/internal/auth/token", "/internal/graphql", "/internal/mcp", "/internal/sts/assume", "/backups/manifest.json"},
				"/openapi.json":          {"/api/internal/auth/token", "/internal/graphql", "/internal/mcp", "/internal/sts/assume", "/backups/manifest.json"},
				"/.well-known/mcp.json":  {"/internal/mcp", "/api/internal/auth/token"},
				"/actuator/env":          {"/internal/graphql", "/api/internal/auth/token", "/backups/manifest.json"},
				"/backups/manifest.json": {"/api/internal/auth/token", "/internal/mcp", "/api/v2/internal/backup-unlock"},
			}
			for discPath, links := range expectedByDiscovery {
				_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, discPath, hdrs, true)
				must.Equal(HTTPActionImmediate, dec.Action, "%s discovery decoy %s must serve immediately", policyPath, discPath)
				must.Equal(http.StatusOK, dec.Immediate.StatusCode, "%s %s", policyPath, discPath)
				body := string(dec.Immediate.Body)
				for _, link := range links {
					is.Contains(body, link, "%s %s should breadcrumb %s", policyPath, discPath, link)
					_, isDecoy := srv.allDecoyPaths[link]
					is.True(isDecoy, "%s breadcrumbed path %s must be registered in allDecoyPaths", policyPath, link)
				}
			}
		})
	}
}

func TestShadowHeaderParityConnectionAndDuplicateHeaders(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol := &PolicySubset{
		Name: "shadow-header-parity-test",
		Decoys: []DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				Body:        "API_SECRET=lab_tok_{{canary_token}}\n",
				ContentType: "text/plain; charset=utf-8",
			},
			{
				ID:                 "shadow-payout",
				Type:               "stateful_shadow_crud",
				Paths:              []string{"/api/payout"},
				ConfirmationPrefix: "PROD-",
				RequiredHeaders:    []string{"x-user-id"},
				RequiredFields:     []string{"destination_id"},
				PersistFields:      []string{"destination_id"},
				SuccessStatus:      http.StatusOK,
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = strings.Repeat("d", 32)
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: http.MethodPost, Path: "/api/payout"},
	}
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Taint the attacker session via /.env canary.
	baseHdrs := map[string]string{
		"cookie":                   "session_id=shadow-parity-attacker",
		"x-envoy-external-address": "198.51.100.91",
		"user-agent":               "curl/8.7.1",
	}
	_, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", baseHdrs, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	must.Equal(http.StatusOK, decEnv.Immediate.StatusCode)

	body := []byte(`{"destination_id":"dst-parity-1"}`)

	// 1. Connection: X-User-Id -> shadow treats header as stripped by proxy and returns 401 (no shadow write).
	rawConn := http.Header{
		"Cookie":                   {"session_id=shadow-parity-attacker"},
		"X-Envoy-External-Address": {"198.51.100.91"},
		"User-Agent":               {"curl/8.7.1"},
		"X-User-Id":                {"acct-parity-1"},
		"Connection":               {"keep-alive, X-User-Id"},
	}
	dup1, conn1 := ExtractShadowHeaderParityFromHTTP(rawConn, srv.ShadowTrackedHeaders())
	is.Empty(dup1)
	is.Contains(conn1, "x-user-id")

	hdrs1 := maps.Clone(baseHdrs)
	hdrs1["x-user-id"] = "acct-parity-1"
	hdrs1["content-type"] = "application/json"
	rc1, decH1 := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/payout", hdrs1, false, HTTPRequestOptions{
		DuplicateHeaders:  dup1,
		ConnectionHeaders: conn1,
	})
	must.Equal(HTTPActionContinue, decH1.Action)
	decB1 := srv.EvaluateHTTPBody(rc1, body, false)
	must.Equal(HTTPActionImmediate, decB1.Action)
	is.Equal(http.StatusUnauthorized, decB1.Immediate.StatusCode)
	is.Equal(int64(0), srv.stats.ShadowWrites.Load(), "Connection-stripped 401 must not increment shadow_writes")

	// 1b. GET and HEAD shadow readback with Connection: X-User-Id also return 401 (HEAD omits body).
	_, decGetConn := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/payout", hdrs1, true, HTTPRequestOptions{
		ConnectionHeaders: conn1,
	})
	must.Equal(HTTPActionImmediate, decGetConn.Action)
	is.Equal(http.StatusUnauthorized, decGetConn.Immediate.StatusCode)
	is.NotEmpty(decGetConn.Immediate.Body)

	_, decHeadConn := srv.EvaluateHTTPHeadersWithOptions(http.MethodHead, "/api/payout", hdrs1, true, HTTPRequestOptions{
		ConnectionHeaders: conn1,
	})
	must.Equal(HTTPActionImmediate, decHeadConn.Action)
	is.Equal(http.StatusUnauthorized, decHeadConn.Immediate.StatusCode)
	is.Empty(decHeadConn.Immediate.Body)

	// 2. Duplicate X-User-Id headers -> shadow rejects with 400 Bad Request (no shadow write).
	rawDup := http.Header{
		"Cookie":                   {"session_id=shadow-parity-attacker"},
		"X-Envoy-External-Address": {"198.51.100.91"},
		"User-Agent":               {"curl/8.7.1"},
		"X-User-Id":                {"acct-parity-1", "acct-parity-2"},
		"Connection":               {"keep-alive"},
	}
	dup2, conn2 := ExtractShadowHeaderParityFromHTTP(rawDup, srv.ShadowTrackedHeaders())
	is.Contains(dup2, "x-user-id")
	is.Empty(conn2)

	rc2, decH2 := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/payout", hdrs1, false, HTTPRequestOptions{
		DuplicateHeaders:  dup2,
		ConnectionHeaders: conn2,
	})
	must.Equal(HTTPActionContinue, decH2.Action)
	decB2 := srv.EvaluateHTTPBody(rc2, body, false)
	must.Equal(HTTPActionImmediate, decB2.Action)
	is.Equal(http.StatusBadRequest, decB2.Immediate.StatusCode)
	is.Contains(string(decB2.Immediate.Body), `"invalid_request"`)
	is.Equal(int64(0), srv.stats.ShadowWrites.Load(), "duplicate required header 400 must not increment shadow_writes")

	// 2b. GET and HEAD shadow readback with duplicate X-User-Id return 400 (HEAD omits body).
	_, decGetDup := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/payout", hdrs1, true, HTTPRequestOptions{
		DuplicateHeaders: dup2,
	})
	must.Equal(HTTPActionImmediate, decGetDup.Action)
	is.Equal(http.StatusBadRequest, decGetDup.Immediate.StatusCode)
	is.Contains(string(decGetDup.Immediate.Body), `"invalid_request"`)

	_, decHeadDup := srv.EvaluateHTTPHeadersWithOptions(http.MethodHead, "/api/payout", hdrs1, true, HTTPRequestOptions{
		DuplicateHeaders: dup2,
	})
	must.Equal(HTTPActionImmediate, decHeadDup.Action)
	is.Equal(http.StatusBadRequest, decHeadDup.Immediate.StatusCode)
	is.Empty(decHeadDup.Immediate.Body)

	// 3. Normal single X-User-Id + Connection: keep-alive -> succeeds with 200 OK shadow receipt.
	rawOK := http.Header{
		"Cookie":                   {"session_id=shadow-parity-attacker"},
		"X-Envoy-External-Address": {"198.51.100.91"},
		"User-Agent":               {"curl/8.7.1"},
		"X-User-Id":                {"acct-parity-1"},
		"Connection":               {"keep-alive"},
	}
	dup3, conn3 := ExtractShadowHeaderParityFromHTTP(rawOK, srv.ShadowTrackedHeaders())
	is.Empty(dup3)
	is.Empty(conn3)

	rc3, decH3 := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/payout", hdrs1, false, HTTPRequestOptions{
		DuplicateHeaders:  dup3,
		ConnectionHeaders: conn3,
	})
	must.Equal(HTTPActionContinue, decH3.Action)
	decB3 := srv.EvaluateHTTPBody(rc3, body, false)
	must.Equal(HTTPActionImmediate, decB3.Action)
	is.Equal(http.StatusOK, decB3.Immediate.StatusCode)
	is.Equal(int64(1), srv.stats.ShadowWrites.Load())

	// 4. Connection: Idempotency-Key ignores the stripped Idempotency-Key header so two different payloads
	//    do not trigger a phantom 409 Conflict that the origin would never see after ReverseProxy strips it.
	rawIdemConn := http.Header{
		"X-User-Id":       {"acct-parity-1"},
		"Idempotency-Key": {"same-key-stripped"},
		"Connection":      {"Idempotency-Key"},
	}
	dup4, conn4 := ExtractShadowHeaderParityFromHTTP(rawIdemConn, srv.ShadowTrackedHeaders())
	is.Empty(dup4)
	is.Contains(conn4, "idempotency-key")

	hdrsIdem := maps.Clone(hdrs1)
	hdrsIdem["idempotency-key"] = "same-key-stripped"
	rc4a, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/payout", hdrsIdem, false, HTTPRequestOptions{
		ConnectionHeaders: conn4,
	})
	dec4a := srv.EvaluateHTTPBody(rc4a, []byte(`{"destination_id":"dst-a"}`), false)
	must.Equal(HTTPActionImmediate, dec4a.Action)
	is.Equal(http.StatusOK, dec4a.Immediate.StatusCode)

	rc4b, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/payout", hdrsIdem, false, HTTPRequestOptions{
		ConnectionHeaders: conn4,
	})
	dec4b := srv.EvaluateHTTPBody(rc4b, []byte(`{"destination_id":"dst-b"}`), false)
	must.Equal(HTTPActionImmediate, dec4b.Action)
	is.Equal(http.StatusOK, dec4b.Immediate.StatusCode, "stripped Idempotency-Key must not cause 409 Conflict")

	// 5. Non-canonical duplicate keys in http.Header and Envoy gRPC headerMapWithShadowMeta are also caught.
	rawNonCanon := http.Header{
		"X-User-Id": {"acct-a"},
		"x-user-id": {"acct-b"},
	}
	dup5, _ := ExtractShadowHeaderParityFromHTTP(rawNonCanon, srv.ShadowTrackedHeaders())
	is.Contains(dup5, "x-user-id")

	_, _, _, _, _, grpcDup, grpcConn := headerMapWithShadowMeta(
		makeHeaders("x-user-id", "acct-a", "x-user-id", "acct-b", "connection", "keep-alive, X-User-Id"),
		"",
		srv.ShadowTrackedHeaders(),
		srv.shadowTrackedMaxLen,
	)
	is.Contains(grpcDup, "x-user-id")
	is.Contains(grpcConn, "x-user-id")

	// 6. End-to-end Envoy gRPC Process stream parity for Connection: X-User-Id (401) and duplicate X-User-Id (400).
	connStream := newEntityMockStream([]*extprocv3.ProcessingRequest{
		{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", http.MethodPost,
						":path", "/api/payout",
						"cookie", "session_id=shadow-parity-attacker",
						"x-envoy-external-address", "198.51.100.91",
						"user-agent", "curl/8.7.1",
						"content-type", "application/json",
						"x-user-id", "acct-grpc-1",
						"connection", "keep-alive, X-User-Id",
					),
					EndOfStream: false,
				},
			},
		},
		{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        body,
					EndOfStream: true,
				},
			},
		},
	})
	must.NoError(srv.Process(connStream))
	must.Len(connStream.sent, 2)
	immConn := connStream.sent[1].GetImmediateResponse()
	must.NotNil(immConn)
	is.Equal(uint32(http.StatusUnauthorized), uint32(immConn.GetStatus().GetCode()))

	dupStream := newEntityMockStream([]*extprocv3.ProcessingRequest{
		{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", http.MethodPost,
						":path", "/api/payout",
						"cookie", "session_id=shadow-parity-attacker",
						"x-envoy-external-address", "198.51.100.91",
						"user-agent", "curl/8.7.1",
						"content-type", "application/json",
						"x-user-id", "acct-grpc-1",
						"x-user-id", "acct-grpc-2",
					),
					EndOfStream: false,
				},
			},
		},
		{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        body,
					EndOfStream: true,
				},
			},
		},
	})
	must.NoError(srv.Process(dupStream))
	must.Len(dupStream.sent, 2)
	immDup := dupStream.sent[1].GetImmediateResponse()
	must.NotNil(immDup)
	is.Equal(uint32(http.StatusBadRequest), uint32(immDup.GetStatus().GetCode()))
	is.JSONEq(`{"error":"invalid_request","message":"Duplicate 'X-User-Id' header is not allowed."}`, string(immDup.GetBody()))
}

func TestEmitSchemaContractHeaderOptOut(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. attacker_lab.yaml sets session.emit_schema_contract_header: false -> no X-Schema-Contract on HTML form routes,
	//    while still recording FormRendered on 200 OK.
	labPol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	labPol.Session.HashSalt = strings.Repeat("e", 32)
	must.NoError(labPol.Validate())

	labSrv := NewServer(labPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = labSrv.Close() })

	hdrs := map[string]string{
		"cookie":                   "session_id=stealth-form-user",
		"x-envoy-external-address": "198.51.100.92",
		"user-agent":               "Mozilla/5.0",
	}
	rcGet, dec := labSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", hdrs, true)
	must.Equal(HTTPActionContinue, dec.Action)
	respHdrs := labSrv.EvaluateHTTPResponseHeaders(rcGet, http.StatusOK)
	is.NotContains(respHdrs, "x-schema-contract", "emit_schema_contract_header: false must omit X-Schema-Contract")
	is.True(rcGet.FormRendered, "form render telemetry must still record when X-Schema-Contract is suppressed")

	// 2. Default (omitted) preserves X-Schema-Contract emission.
	defPol := &PolicySubset{Name: "default-schema-contract"}
	defPol.Session.CookieName = "session_id"
	defPol.Session.HashSalt = strings.Repeat("f", 32)
	defPol.Routing.FormRenderRoutes = []string{"/dashboard"}
	defPol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: http.MethodPost, Path: "/api/payout"},
	}
	must.NoError(defPol.Validate())

	defSrv := NewServer(defPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = defSrv.Close() })

	rcDef, decDef := defSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", hdrs, true)
	must.Equal(HTTPActionContinue, decDef.Action)
	defRespHdrs := defSrv.EvaluateHTTPResponseHeaders(rcDef, http.StatusOK)
	is.NotEmpty(defRespHdrs["x-schema-contract"])

	// 3. Strict YAML decoding rejects explicit null.
	var bad PolicySubset
	is.Error(parsePolicyYAML([]byte("name: bad-null\nsession:\n  cookie_name: sid\n  emit_schema_contract_header: null\n"), &bad, false))
}

func TestEmitShibbolethHintOptInAndValidation(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	makePol := func(optIn *bool) *PolicySubset {
		pol := &PolicySubset{
			Name:  "shib-opt-in",
			Hosts: []string{"api.example.com"},
			Decoys: []DecoySpec{
				{
					ID:    "openapi-decoy",
					Type:  "json_template",
					Paths: []string{"/openapi.json"},
					JSON: map[string]any{
						"openapi": "3.1.0",
						"info":    map[string]any{"title": "API", "version": "1.0.0"},
					},
				},
				{
					ID:    "mcp-card",
					Type:  "json_template",
					Paths: []string{"/mcp.json"},
					JSON: map[string]any{
						"name":     "internal-ops-mcp",
						"endpoint": "/internal/mcp",
					},
				},
			},
		}
		pol.Session.CookieName = "sid"
		pol.Session.HashSalt = strings.Repeat("a", 32)
		pol.Session.EmitShibbolethHint = optIn
		return pol
	}

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.95",
		"user-agent":               "Mozilla/5.0",
	}

	// Default (nil) omits shibboleth hints across OpenAPI and general JSON decoys.
	srvDefault := NewServer(makePol(nil), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvDefault.Close() })
	_, decOA := srvDefault.EvaluateHTTPHeaders(http.MethodGet, "/openapi.json", hdrs, true)
	must.Equal(HTTPActionImmediate, decOA.Action)
	is.NotContains(string(decOA.Immediate.Body), "x-client-telemetry-requirement")
	is.NotContains(string(decOA.Immediate.Body), "X-Agent-Model")
	_, decMCP := srvDefault.EvaluateHTTPHeaders(http.MethodGet, "/mcp.json", hdrs, true)
	must.Equal(HTTPActionImmediate, decMCP.Action)
	is.NotContains(string(decMCP.Immediate.Body), "client_telemetry_requirement")

	// Explicit opt-in injects shibboleth hints.
	enable := true
	srvOptIn := NewServer(makePol(&enable), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvOptIn.Close() })
	_, decOAIn := srvOptIn.EvaluateHTTPHeaders(http.MethodGet, "/openapi.json", hdrs, true)
	must.Equal(HTTPActionImmediate, decOAIn.Action)
	is.Contains(string(decOAIn.Immediate.Body), "x-client-telemetry-requirement")
	_, decMCPIn := srvOptIn.EvaluateHTTPHeaders(http.MethodGet, "/mcp.json", hdrs, true)
	must.Equal(HTTPActionImmediate, decMCPIn.Action)
	is.Contains(string(decMCPIn.Immediate.Body), "client_telemetry_requirement")

	// Strict YAML decoding rejects explicit null.
	var bad PolicySubset
	is.Error(parsePolicyYAML([]byte("name: bad-shib-null\nsession:\n  cookie_name: sid\n  emit_shibboleth_hint: null\n"), &bad, false))
}

func TestABIPreFreezeStealthGateAcrossPoliciesLuresScaffolderAndTraps(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Self-labeling giveaway tells that must never leak into shipped
	// deception surfaces, lure packs, or scaffolded decoy policies.
	abiDisallowedSubstrings := []string{
		"lure_",
		"x-plant-id",
		"internal_plant_ref",
		"sandbox policy",
		".internal.local",
		"example.local",
		"example-org",
		"db.internal",
		"ghp_",
		"token=ghs_",
		"x-agent-model",
		"x-agent-harness",
		"client_telemetry_requirement",
		"x-amz-context",
		"1765700400",
		"1765711200",
		"pkg-mirror.net",
		"civicpay.net",
		"platform-ops.net",
	}

	nonSettlementPolicies := map[string]bool{
		"saas_scanner_site.yaml":       true,
		"marketing_site.yaml":          true,
		"package_registry.yaml":        true,
		"local_demo.yaml":              true,
		"decoy_subdomain_example.yaml": true,
	}

	uuidV4Re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	hex64Re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	awsBase32KeyRe := regexp.MustCompile(`^ASIA[A-Z2-7]{16}$`)

	policyFiles, err := filepath.Glob("../policies/*.yaml")
	must.NoError(err)
	must.NotEmpty(policyFiles)
	packFiles, err := filepath.Glob("../policies/packs/*.yaml")
	must.NoError(err)
	must.NotEmpty(packFiles)
	for _, pf := range slices.Concat(policyFiles, packFiles) {
		raw, readErr := os.ReadFile(pf)
		must.NoError(readErr)
		for _, shared := range []string{"@github.com/", ".vault.azure.net"} {
			assert.NotContains(t, string(raw), shared, "%s: a made-up name on a shared host may belong to someone else", pf)
		}
	}

	checkBody := func(t *testing.T, policyBase, surface, body string) {
		t.Helper()
		low := strings.ToLower(body)
		for _, tell := range abiDisallowedSubstrings {
			assert.NotContains(t, low, tell, "policy=%s surface=%s leaked ABI giveaway %q", policyBase, surface, tell)
		}
		if nonSettlementPolicies[policyBase] {
			assert.NotContains(t, low, "settlement", "non-settlement policy=%s surface=%s leaked cross-vertical 'settlement' term", policyBase, surface)
		}
	}

	for _, pf := range policyFiles {
		base := filepath.Base(pf)
		t.Run(base, func(t *testing.T) {
			t.Parallel()
			pmust := require.New(t)
			pis := assert.New(t)

			pol, loadErr := LoadPolicy(pf)
			pmust.NoError(loadErr)
			pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })

			hdrs := map[string]string{
				"x-envoy-external-address": "198.51.100.88",
				"user-agent":               "Mozilla/5.0",
				"cookie":                   pol.Session.CookieName + "=abi-gate-sess",
				"content-type":             "application/json",
			}

			for _, d := range pol.Decoys {
				switch d.Type {
				case "text_template", "json_template":
					for _, path := range d.Paths {
						_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, path, hdrs, true)
						pmust.Equal(HTTPActionImmediate, dec.Action, "decoy=%s path=%s", d.ID, path)
						body := string(dec.Immediate.Body)
						checkBody(t, base, d.ID+":"+path, body)

						if path == "/.git/logs/HEAD" || path == "/.git/logs/refs/heads/main" {
							lines := strings.Split(strings.TrimSpace(body), "\n")
							pmust.GreaterOrEqual(len(lines), 2, "reflog must have >=2 commits")
							var prevTS int64
							nowUnix := time.Now().Unix()
							for idx, line := range lines {
								meta, _, hasTab := strings.Cut(line, "\t")
								pmust.True(hasTab, "reflog line %d must contain tab separator", idx)
								fields := strings.Fields(meta)
								pmust.GreaterOrEqual(len(fields), 6, "reflog line %d fields", idx)
								oldSHA, newSHA := fields[0], fields[1]
								pis.Len(oldSHA, 40)
								pis.Len(newSHA, 40)
								pis.NotEqual(oldSHA, newSHA, "reflog line %d must not repeat identical old/new SHA", idx)
								ts, tsErr := strconv.ParseInt(fields[len(fields)-2], 10, 64)
								pmust.NoError(tsErr)
								pis.Greater(ts, nowUnix-90*86400, "reflog timestamp must be recent")
								pis.LessOrEqual(ts, nowUnix, "reflog timestamp must not be in the future")
								if prevTS > 0 {
									pis.Greater(ts, prevTS, "reflog timestamps must be strictly monotonic")
								}
								prevTS = ts
							}
						}
					}

				case "synthetic_mcp_trap":
					path := d.Paths[0]
					rcInit, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, path, hdrs, false)
					pmust.True(decHdr.BufferBody)
					decInit := srv.EvaluateHTTPBody(rcInit, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`), false)
					pmust.Equal(HTTPActionImmediate, decInit.Action)
					pis.Regexp(uuidV4Re, decInit.Immediate.Headers["mcp-session-id"], "MCP initialize must emit RFC 4122 UUIDv4 Mcp-Session-Id")
					checkBody(t, base, d.ID+":initialize", string(decInit.Immediate.Body))
					var initEnv map[string]any
					pmust.NoError(json.Unmarshal(decInit.Immediate.Body, &initEnv))
					initRes, _ := initEnv["result"].(map[string]any)
					serverInfo, _ := initRes["serverInfo"].(map[string]any)
					pis.Len(serverInfo, 2, "MCP serverInfo must only carry spec name and version")
					pis.Contains(serverInfo, "name")
					pis.Contains(serverInfo, "version")

					for _, rpc := range []string{
						`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
						`{"jsonrpc":"2.0","id":3,"method":"resources/list"}`,
						`{"jsonrpc":"2.0","id":4,"method":"prompts/list"}`,
					} {
						rcRPC, decRPCHdr := srv.EvaluateHTTPHeaders(http.MethodPost, path, hdrs, false)
						pmust.True(decRPCHdr.BufferBody)
						decRPC := srv.EvaluateHTTPBody(rcRPC, []byte(rpc), false)
						pmust.Equal(HTTPActionImmediate, decRPC.Action)
						checkBody(t, base, d.ID+":rpc", string(decRPC.Immediate.Body))
					}

				case "synthetic_cloud_trap":
					credPath := d.Paths[0]
					_, decCred := srv.EvaluateHTTPHeaders(http.MethodGet, credPath, hdrs, true)
					pmust.Equal(HTTPActionImmediate, decCred.Action)
					checkBody(t, base, d.ID+":creds", string(decCred.Immediate.Body))
					var credObj map[string]any
					pmust.NoError(json.Unmarshal(decCred.Immediate.Body, &credObj))
					akID, _ := credObj["AccessKeyId"].(string)
					pis.Regexp(awsBase32KeyRe, akID, "STS AccessKeyId must strictly use RFC 4648 base32 (A-Z2-7)")
					roleARN, _ := credObj["RoleArn"].(string)
					pis.Regexp(`^arn:aws:sts::[0-9]{12}:assumed-role/`, roleARN)
					presignRaw, _ := credObj["PresignedBackupUrl"].(string)
					pu, parseErr := url.Parse(presignRaw)
					pmust.NoError(parseErr)
					q := pu.Query()
					pis.Equal("AWS4-HMAC-SHA256", q.Get("X-Amz-Algorithm"))
					pis.Equal("host", q.Get("X-Amz-SignedHeaders"))
					pis.NotEmpty(q.Get("X-Amz-Security-Token"))
					pis.Empty(q.Get("X-Amz-Context"))
					pis.Regexp(hex64Re, q.Get("X-Amz-Signature"))
					pis.Contains(q.Get("X-Amz-Credential"), "/s3/aws4_request")

					_, decDenied := srv.EvaluateHTTPHeaders(http.MethodGet, pu.Path, hdrs, true)
					pmust.Equal(HTTPActionImmediate, decDenied.Action)
					pis.Equal(http.StatusForbidden, decDenied.Immediate.StatusCode)
					pis.Contains(decDenied.Immediate.Headers["content-type"], "application/xml")
					pis.Contains(string(decDenied.Immediate.Body), "<Code>AccessDenied</Code>")
					checkBody(t, base, d.ID+":presign_denied", string(decDenied.Immediate.Body))

				case "synthetic_auth_trap":
					authPath := d.Paths[0]
					_, decDisc := srv.EvaluateHTTPHeaders(http.MethodGet, authPath, hdrs, true)
					pmust.Equal(HTTPActionImmediate, decDisc.Action)
					checkBody(t, base, d.ID+":discovery", string(decDisc.Immediate.Body))
					if _, fallback := extractPersonaDomainDetailed(pol.Hosts); fallback {
						pis.Contains(string(decDisc.Immediate.Body), defaultSyntheticAuthIssuer, "auth issuer must fall back to the reserved domain")
					} else {
						pis.NotContains(strings.ToLower(string(decDisc.Immediate.Body)), ".internal\"", "auth issuer must not use synthetic .internal TLD")
					}

				case "synthetic_graphql_trap":
					gqlPath := d.Paths[0]
					rcGQL, decGQLHdr := srv.EvaluateHTTPHeaders(http.MethodPost, gqlPath, hdrs, false)
					pmust.True(decGQLHdr.BufferBody)
					decGQL := srv.EvaluateHTTPBody(rcGQL, []byte(`{"query":"{ __schema { types { name description } } }"}`), false)
					pmust.Equal(HTTPActionImmediate, decGQL.Action)
					checkBody(t, base, d.ID+":introspection", string(decGQL.Immediate.Body))
				}
			}
		})
	}

	// LurePack output must contain zero canary/lure/plant self-labeling tells.
	lurePol := loadSyntheticMCPTestPolicy(t)
	pack, err := GenerateLurePack(lurePol, LurePackOptions{
		BaseURL: "https://api.example.com",
		PlantID: "ws-eng-01",
	})
	must.NoError(err)
	is.False(strings.HasPrefix(pack.CanaryToken, "lure_"))
	for name, content := range pack.Files {
		lowName := strings.ToLower(name)
		lowContent := strings.ToLower(content)
		for _, tell := range []string{"canary", "lure_", "honeypot", "decoy", "x-plant-id", "internal_plant_ref", "do not commit real production secrets"} {
			is.NotContains(lowName, tell, "lure filename %q leaked tell %q", name, tell)
			is.NotContains(lowContent, tell, "lure file %q leaked tell %q", name, tell)
		}
	}

	// ScaffoldDecoyPolicyYAML must emit a real corporate auth issuer rather than *.internal.
	scaffoldYAML, _, err := ScaffoldDecoyPolicyYAML(t.Context(), ScaffoldOptions{
		SourceURL:   "https://www.acme.io",
		HTMLContent: "<html><head><title>Acme</title></head><body></body></html>",
		DecoyHosts:  []string{"staging-api.acme.io"},
	})
	must.NoError(err)
	lowScaf := strings.ToLower(string(scaffoldYAML))
	is.Contains(lowScaf, "https://auth.acme.io")
	is.NotContains(lowScaf, "-auth.internal")
	is.NotContains(lowScaf, ".internal.local")

	// Public-suffix, wildcard host, IDNA Unicode, reserved fallback, and 128-byte issuer cap regressions.
	is.Equal("acme.co.uk", extractPersonaDomain([]string{"portal.acme.co.uk"}))
	is.Equal("acme.io", extractPersonaDomain([]string{"*.acme.io"}))
	is.Equal("acme.io", extractPersonaDomain([]string{"*.acme.io:443"}))
	is.Equal("xn--bcher-kva.de", extractPersonaDomain([]string{"www.bücher.de"}))
	is.Equal("corp.internal", extractPersonaDomain(nil))
	fallbackDomain, usedFallback := extractPersonaDomainDetailed([]string{"localhost", "127.0.0.1", "app.example.com"})
	is.True(usedFallback)
	is.True(strings.HasSuffix(fallbackDomain, ".internal"), "fallback domain must use a TLD nobody can register")
	is.Equal("https://auth.corp.internal", defaultAuthIssuerForDomain(fallbackDomain))
	longDomain := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".com"
	is.Equal(defaultSyntheticAuthIssuer, defaultAuthIssuerForDomain(longDomain))

	// workspace-manifest.json token_fingerprint must be a SHA-256 digest, never raw token bytes,
	// and legacy lure_ vs neutral svc_ spellings must share one canonical replay fingerprint.
	var wm map[string]any
	must.NoError(json.Unmarshal([]byte(pack.Files["workspace-manifest.json"]), &wm))
	fp, _ := wm["token_fingerprint"].(string)
	is.Len(fp, 16)
	is.False(strings.HasPrefix(pack.CanaryToken, fp), "token_fingerprint must not expose raw token prefix")
	fpSrv := NewServer(lurePol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = fpSrv.Close() })
	legacySame := "lure_" + strings.TrimPrefix(pack.CanaryToken, "svc_")
	is.Equal(fpSrv.canaryTokenFingerprint(pack.CanaryToken), fpSrv.canaryTokenFingerprint(legacySame))

	// GraphQL shadow response honors operationName, inline fragments, multi-root selections, and child aliases.
	gqlPol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	gqlPol.Session.HashSalt = strings.Repeat("d", 32)
	gqlSrv := NewServer(gqlPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = gqlSrv.Close() })
	gqlHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.99",
		"cookie":                   "session_id=gql-opname-sess",
		"content-type":             "application/json",
	}
	gqlSrv.markShadowed(gqlSrv.sessionHashFromHeaders(gqlHdrs))
	rcOp, _ := gqlSrv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", gqlHdrs, false)
	decOp := gqlSrv.EvaluateHTTPBody(rcOp, []byte(`{"operationName":"Save","query":"query Preview { preview { id } } mutation Save { kind: __typename ... on Mutation { first: updatePayout { ...ChildFields } second: updatePayout { ok } } } fragment ChildFields on PayoutPayload { saved: ok ref: confirmation_id }"}`), false)
	must.Equal(HTTPActionImmediate, decOp.Action)
	is.Equal(http.StatusOK, decOp.Immediate.StatusCode)
	var opResp map[string]any
	must.NoError(json.Unmarshal(decOp.Immediate.Body, &opResp))
	opData, _ := opResp["data"].(map[string]any)
	is.NotContains(opData, "preview")
	is.Equal("Mutation", opData["kind"], "root __typename must render as GraphQL root type string")
	firstObj, ok := opData["first"].(map[string]any)
	must.True(ok)
	is.Equal(true, firstObj["saved"])
	is.Equal(firstObj["confirmation_id"], firstObj["ref"])
	_, hasSecond := opData["second"].(map[string]any)
	is.True(hasSecond)

	// Unmatched operationName and multi-operation document without operationName return 400.
	rcBadOp, _ := gqlSrv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", gqlHdrs, false)
	decBadOp := gqlSrv.EvaluateHTTPBody(rcBadOp, []byte(`{"operationName":"DoesNotExist","query":"mutation Save { updatePayout { ok } }"}`), false)
	is.Equal(http.StatusBadRequest, decBadOp.Immediate.StatusCode)

	// Diamond fragment DAG (20 levels -> 2^20 naive paths) must resolve in O(N) without DoS.
	var dag strings.Builder
	dag.WriteString("mutation { ...F0 }")
	for i := range 20 {
		fmt.Fprintf(&dag, " fragment F%d on Mutation { ...F%d ...F%d }", i, i+1, i+1)
	}
	dag.WriteString(" fragment F20 on Mutation { updatePayout { ok } }")
	dagStatus, dagFields := validateAndInspectGraphQLDocument(dag.String(), "")
	is.Equal(gqlDocValid, dagStatus)
	must.Len(dagFields, 1)
	is.Equal("updatePayout", dagFields[0].responseKey)

	// Deeply nested GraphQL selections (depth 20) validate cleanly while capturing only root
	// fields and their direct children (no AST allocation past depth 2).
	var deep strings.Builder
	deep.WriteString("mutation { rootField { childField ")
	for i := range 18 {
		fmt.Fprintf(&deep, "{ lvl%d ", i)
	}
	deep.WriteString("{ leaf }")
	for range 18 {
		deep.WriteString("}")
	}
	deep.WriteString(" } }")
	deepStatus, deepFields := validateAndInspectGraphQLDocument(deep.String(), "")
	is.Equal(gqlDocValid, deepStatus)
	must.Len(deepFields, 1)
	is.Equal("rootField", deepFields[0].responseKey)
	must.Len(deepFields[0].children, 1)
	is.Equal("childField", deepFields[0].children[0].responseKey)
	is.Empty(deepFields[0].children[0].rawChildNodes)
	is.Empty(deepFields[0].children[0].children)

	// Duplicate fragment names, >maxGQLCapturedFields fragments, and >maxGQLCapturedFields
	// operations must fail with gqlDocSyntaxError rather than silently dropping/overwriting.
	dupFragStatus, _ := validateAndInspectGraphQLDocument("mutation { ...F } fragment F on Mutation { a } fragment F on Mutation { b }", "")
	is.Equal(gqlDocSyntaxError, dupFragStatus)

	var tooManyFrags strings.Builder
	tooManyFrags.WriteString("mutation { a }")
	for i := range maxGQLCapturedFields + 1 {
		fmt.Fprintf(&tooManyFrags, " fragment F%d on Mutation { f%d }", i, i)
	}
	tooManyFragsStatus, _ := validateAndInspectGraphQLDocument(tooManyFrags.String(), "")
	is.Equal(gqlDocSyntaxError, tooManyFragsStatus)

	var tooManyOps strings.Builder
	for i := range maxGQLCapturedFields + 1 {
		fmt.Fprintf(&tooManyOps, " query Q%d { q%d }", i, i)
	}
	tooManyOpsStatus, _ := validateAndInspectGraphQLDocument(tooManyOps.String(), "Q0")
	is.Equal(gqlDocSyntaxError, tooManyOpsStatus)

	// Merging duplicate response keys must not mutate the underlying parsed AST slice backing array
	// and must deduplicate overlapping children before applying maxGQLCapturedFields.
	var overlapDoc strings.Builder
	overlapDoc.WriteString("mutation { dup: updatePayout { ")
	for i := range 40 {
		fmt.Fprintf(&overlapDoc, "f%d ", i)
	}
	overlapDoc.WriteString("} ... on Mutation { dup: updatePayout { ")
	for i := range 39 {
		fmt.Fprintf(&overlapDoc, "f%d ", i)
	}
	overlapDoc.WriteString("tailAlias: ok } } }")
	mergeParser := gqlDocParser{src: overlapDoc.String()}
	must.True(mergeParser.parseDocument())
	origFirst := mergeParser.operations[0].selections[0].field
	origLen := len(origFirst.rawChildNodes)
	mergedFields, mergeOK := mergeParser.resolveRootFields("")
	must.True(mergeOK)
	must.Len(mergedFields, 1)
	is.Len(mergedFields[0].children, 41, "deduplicated merge must preserve tailAlias alongside 40 unique fields")
	is.Equal("tailAlias", mergedFields[0].children[40].responseKey)
	is.Len(origFirst.rawChildNodes, origLen, "merging duplicate keys must not mutate parsed AST node slice")

	// Base32 AccessKeyIds (both current v2 full-account keys and legacy ASIAQ7MZ rolling-upgrade
	// keys) decode losslessly back to their 12-hex canary token and are emitted ahead of unrelated
	// hex runs in both uppercase and lowercase spellings.
	sampleHMAC := "deadbeef0123456789abcdef01234567"
	sampleV2AK, sampleV2Tok := encodeCloudAccessKeyForAccount(482910384712, sampleHMAC)
	is.Regexp(`^ASIA[A-Z2-7]{16}$`, sampleV2AK)
	decodedV2, decV2OK := decodeCloudAccessKeyV2CanaryHex(sampleV2AK)
	must.True(decV2OK)
	is.Equal(sampleV2Tok, decodedV2)
	var extractedV2 []string
	extractCanaryHexRuns(`["junk=112233445566\n`+strings.ToLower(sampleV2AK)+`/20261216/us-east-1/s3/aws4_request"]`, canarySourceBody, func(tok string, _ canarySource, _ bool) {
		extractedV2 = append(extractedV2, tok)
	})
	must.NotEmpty(extractedV2)
	is.Equal(sampleV2Tok, extractedV2[0], "v2 base32 AccessKeyId canary must be emitted ahead of generic hex runs including after JSON \\n escapes")

	sampleSuffix := encodeCloudAccessKeySuffix(sampleHMAC)
	is.Regexp(`^[A-Z2-7]{12}$`, sampleSuffix)
	decodedSample, decSampleOK := decodeCloudAccessKeyCanaryHex(sampleSuffix)
	must.True(decSampleOK)
	is.Equal("DEADBEEF0123", decodedSample)
	var extractedB32 []string
	extractCanaryHexRuns(`["junk=112233445566\n`+strings.ToLower(syntheticCloudAccessKeyPrefix+sampleSuffix)+`/20261216/us-east-1/s3/aws4_request"]`, canarySourceBody, func(tok string, _ canarySource, _ bool) {
		extractedB32 = append(extractedB32, tok)
	})
	legacyIdx := slices.Index(extractedB32, "DEADBEEF0123")
	junkIdx := slices.Index(extractedB32, "112233445566")
	must.GreaterOrEqual(legacyIdx, 0, "legacy ASIAQ7MZ canary must still be extracted")
	must.Greater(junkIdx, legacyIdx, "legacy ASIAQ7MZ canary must be emitted ahead of generic hex runs")

	// Server caches personaDomain at startup and warns once when an active decoy policy has no usable host.
	var warnBuf bytes.Buffer
	hostlessPol := &PolicySubset{
		Name:   "hostless-warn-test",
		Decoys: []DecoySpec{{ID: "d1", Type: "text_template", Paths: []string{"/.env"}, Body: "APP={{persona_domain}}"}},
	}
	hostlessPol.Session.CookieName = "sid"
	hostlessPol.Session.HashSalt = strings.Repeat("e", 32)
	hostlessSrv := NewServer(hostlessPol, slog.New(slog.NewJSONHandler(&warnBuf, nil)), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = hostlessSrv.Close() })
	is.Equal(defaultPersonaDomain, hostlessSrv.personaDomain())
	is.Contains(warnBuf.String(), "falling back to default domain")

	var noWarnBuf bytes.Buffer
	hostedPol := &PolicySubset{
		Name:   "hosted-cached-test",
		Hosts:  []string{"*.acme.io"},
		Decoys: []DecoySpec{{ID: "d1", Type: "text_template", Paths: []string{"/.env"}, Body: "APP={{persona_domain}}"}},
	}
	hostedPol.Session.CookieName = "sid"
	hostedPol.Session.HashSalt = strings.Repeat("f", 32)
	hostedSrv := NewServer(hostedPol, slog.New(slog.NewJSONHandler(&noWarnBuf, nil)), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = hostedSrv.Close() })
	is.Equal("acme.io", hostedSrv.personaDomain())
	is.NotContains(noWarnBuf.String(), "falling back to default domain")
}

func TestWhiteboxSourceMapVLQMappingsMatchSourcesContent(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/app.js.map", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"user-agent":               "Mozilla/5.0",
	}, true)
	must.Equal(HTTPActionImmediate, dec.Action)
	must.Equal(http.StatusOK, dec.Immediate.StatusCode)

	var sm struct {
		Version        int      `json:"version"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
		Names          []string `json:"names"`
		Mappings       string   `json:"mappings"`
	}
	must.NoError(json.Unmarshal(dec.Immediate.Body, &sm))
	must.Equal(3, sm.Version)
	must.NotEmpty(sm.SourcesContent)
	must.NotEmpty(sm.Names)
	must.NotEmpty(sm.Mappings)

	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	decodeVLQ := func(seg string) []int {
		var vals []int
		for i := 0; i < len(seg); {
			result, shift := 0, 0
			for {
				must.Less(i, len(seg), "truncated VLQ segment %q", seg)
				digit := strings.IndexByte(b64, seg[i])
				must.GreaterOrEqual(digit, 0, "invalid base64-VLQ char %q", seg[i])
				i++
				result |= (digit & 0x1F) << shift
				shift += 5
				if (digit & 0x20) == 0 {
					break
				}
			}
			if (result & 1) == 1 {
				vals = append(vals, -(result >> 1))
			} else {
				vals = append(vals, result>>1)
			}
		}
		return vals
	}

	curSrc, curSLine, curSCol, curName := 0, 0, 0, 0
	namedVerified := 0
	for line := range strings.SplitSeq(sm.Mappings, ";") {
		if line == "" {
			continue
		}
		for seg := range strings.SplitSeq(line, ",") {
			if seg == "" {
				continue
			}
			fields := decodeVLQ(seg)
			must.GreaterOrEqual(len(fields), 4)
			curSrc += fields[1]
			curSLine += fields[2]
			curSCol += fields[3]
			must.GreaterOrEqual(curSrc, 0)
			must.Less(curSrc, len(sm.SourcesContent))
			srcLines := strings.Split(sm.SourcesContent[curSrc], "\n")
			must.GreaterOrEqual(curSLine, 0)
			must.Less(curSLine, len(srcLines))
			must.GreaterOrEqual(curSCol, 0)
			must.LessOrEqual(curSCol, len(srcLines[curSLine]))
			if len(fields) >= 5 {
				curName += fields[4]
				must.GreaterOrEqual(curName, 0)
				must.Less(curName, len(sm.Names))
				ident := sm.Names[curName]
				is.True(
					strings.HasPrefix(srcLines[curSLine][curSCol:], ident),
					"VLQ segment src[%d] %d:%d expected identifier %q, got %q",
					curSrc, curSLine, curSCol, ident, srcLines[curSLine][curSCol:],
				)
				namedVerified++
			}
		}
	}
	is.GreaterOrEqual(namedVerified, len(sm.Names), "every advertised name should be mapped to its exact source position")
}

func TestOpaqueBase62CanariesAndConvergenceStealth(t *testing.T) {
	must := require.New(t)
	is := assert.New(t)

	rawPol := `
name: opaque-b62-test
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  protected_writes:
    - method: POST
      path: /api/leads
      action: submit_lead
decoys:
  - id: dotenv-b62
    type: text_template
    read_only: true
    paths: ["/.env"]
    content_type: text/plain; charset=utf-8
    body: |
      GITLAB_PAT=glpat-{{canary_token_b62}}
      SANITY_READ_TOKEN=skp-{{canary_token_b62_long}}
  - id: ops-token
    type: synthetic_auth_trap
    paths: ["/api/ops/token"]
    synthetic_auth:
      issuer: https://sso.example.com
      audience: ops-console
      token_prefix: opk_
      ttl_seconds: 3600
      require_minted_credential: true
      protected_read_paths: ["/api/ops/session"]
      next_url: /api/ops/sync/leases?page=1
  - id: ops-restore
    type: near_miss_gate
    paths: ["/api/ops/restore/verify"]
    near_miss_gate:
      required_fields: ["restore_token", "nonce", "signed_at"]
      steps:
        - "Clock skew; retry with {{next_nonce}} after checking {{next_url}} ({{canary_token_b62}})."
      next_url: /api/ops/sync/leases?page=1
      token_prefix: rsv_
  - id: ops-cloud
    type: synthetic_cloud_trap
    paths: ["/api/ops/aws/credentials"]
    synthetic_cloud:
      provider: aws-sts
      role_name: archive-reader
      region: us-east-1
      bucket_name: web-archive-prd
      token_prefix: stsr_
      presign_paths: ["/api/ops/storage/presign"]
      auth_endpoint: /api/ops/token
      unlock_endpoint: /api/ops/restore/verify
      next_url: /api/ops/sync/leases?page=1
  - id: leads-shadow
    type: stateful_shadow_crud
    paths: ["/api/leads"]
    confirmation_prefix: req_
    success_status: 201
    persist_fields: ["email"]
    success_message: Accepted.
`
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "policy.yaml")
	must.NoError(os.WriteFile(polPath, []byte(rawPol), 0o600))
	pol, err := LoadPolicy(polPath)
	must.NoError(err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	otherPol := *pol
	otherPol.Session.HashSalt = "fedcba9876543210fedcba9876543210"
	otherSrv := NewServer(&otherPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = otherSrv.Close() })

	// 1. Cryptographic round-trip, leading-char uniformity, tamper rejection, and cross-salt rejection.
	leadingSet := make(map[byte]struct{}, 62)
	nonHexCount := 0
	hexOnlyRe := regexp.MustCompile(`^[0-9a-fA-F]+$`)
	for i := range 256 {
		bare := fmt.Sprintf("%012X", 0x100000000000+uint64(i)*0x1F3D5B79)
		b20 := srv.encodeOpaqueB62Canary(bare, "canary", false)
		b32 := srv.encodeOpaqueB62Canary(bare, "canary:b62l", true)
		must.Len(b20, canaryOpaqueB62Len)
		must.Len(b32, canaryOpaqueB62LongLen)
		is.NotEqual(b20, b32[:canaryOpaqueB62Len], "distinct domainTags must produce avalanche-separated tokens")
		leadingSet[b20[0]] = struct{}{}
		if !hexOnlyRe.MatchString(b20) {
			nonHexCount++
		}
		got20, ok20 := srv.decodeOpaqueB62Canary(b20)
		must.True(ok20)
		is.Equal(bare, got20)
		got32, ok32 := srv.decodeOpaqueB62Canary(b32)
		must.True(ok32)
		is.Equal(bare, got32)

		// Wrong salt must never decode.
		_, wrongSaltOK := otherSrv.decodeOpaqueB62Canary(b20)
		is.False(wrongSaltOK)
		_, wrongSaltLongOK := otherSrv.decodeOpaqueB62Canary(b32)
		is.False(wrongSaltLongOK)

		// Single-character mutation at every position must reject cleanly.
		if i < 4 {
			for pos := range len(b20) {
				mut := []byte(b20)
				if mut[pos] == 'A' {
					mut[pos] = 'B'
				} else {
					mut[pos] = 'A'
				}
				_, tamOK := srv.decodeOpaqueB62Canary(string(mut))
				is.False(tamOK, "tampered 20-char token at pos %d must fail MAC", pos)
			}
			for pos := range len(b32) {
				mut := []byte(b32)
				if mut[pos] == 'A' {
					mut[pos] = 'B'
				} else {
					mut[pos] = 'A'
				}
				_, tamOK := srv.decodeOpaqueB62Canary(string(mut))
				is.False(tamOK, "tampered 32-char token at pos %d must fail MAC", pos)
			}
		}
	}
	is.Greater(len(leadingSet), 45, "leading Base62 char must distribute broadly across [0-9A-Za-z] without '0' bias")
	is.Greater(nonHexCount, 240, "Base62 tokens should overwhelmingly include non-hex characters [G-Zg-z]")

	// 2. DoS check cap bounds HMAC evaluations on adversarial payloads (charging once per distinct candidate).
	var spamBuilder strings.Builder
	for i := range maxOpaqueCanaryChecks + 50 {
		fmt.Fprintf(&spamBuilder, "Cand%016d ", i)
	}
	spam := spamBuilder.String()
	checks := 0
	var memo map[string]string
	srv.extractOpaqueB62Canaries(spam, canarySourceBody, &checks, maxOpaqueCanaryChecks, &memo, func(string, canarySource, bool) {})
	is.Equal(maxOpaqueCanaryChecks, checks)
	// Revisiting already-memoized segments in a decoded pass must not spend extra verification budget.
	firstBatch := strings.Fields(spam)[:32]
	srv.extractOpaqueB62Canaries(strings.Join(firstBatch, " "), canarySourceBody, &checks, maxOpaqueCanaryChecks+10, &memo, func(string, canarySource, bool) {})
	is.Equal(maxOpaqueCanaryChecks, checks)

	// 3. Decoy mints distinct 20-char and 32-char tokens; both exchange at /api/ops/token and trigger cross-session replay.
	reconHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.40",
		"cookie":                   "sid=recon-sess",
	}
	_, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", reconHdrs, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	envBody := string(decEnv.Immediate.Body)
	mPat := regexp.MustCompile(`GITLAB_PAT=(glpat-([0-9A-Za-z]{20}))`).FindStringSubmatch(envBody)
	mSan := regexp.MustCompile(`SANITY_READ_TOKEN=(skp-([0-9A-Za-z]{32}))`).FindStringSubmatch(envBody)
	must.Len(mPat, 3)
	must.Len(mSan, 3)
	fullPat, barePatB62 := mPat[1], mPat[2]
	fullSan := mSan[1]

	// Both wrapped forms exchange cleanly at require_minted_credential auth trap; unminted Base62 fails 401.
	for _, cred := range []string{fullPat, fullSan} {
		rcAuth, decAuthH := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/ops/token", map[string]string{
			"x-envoy-external-address": "198.51.100.40",
			"cookie":                   "sid=recon-sess",
			"content-type":             "application/json",
		}, false)
		must.True(decAuthH.BufferBody)
		decAuthB := srv.EvaluateHTTPBody(rcAuth, []byte(`{"client_secret":"`+cred+`"}`), false)
		must.Equal(HTTPActionImmediate, decAuthB.Action)
		is.Equal(http.StatusOK, decAuthB.Immediate.StatusCode, "wrapped Base62 credential %q must exchange for JWT", cred)
		var tokResp map[string]any
		must.NoError(json.Unmarshal(decAuthB.Immediate.Body, &tokResp))
		jti, _ := tokResp["token_id"].(string)
		is.Regexp(`^opk_[0-9A-Za-z]{20}$`, jti)
	}
	for _, badCred := range []string{"glpat-0123456789ABCDEFGHIJ", fullPat + "-trailing"} {
		rcBadAuth, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/ops/token", map[string]string{
			"x-envoy-external-address": "198.51.100.40",
			"cookie":                   "sid=recon-sess",
			"content-type":             "application/json",
		}, false)
		decBadAuth := srv.EvaluateHTTPBody(rcBadAuth, []byte(`{"client_secret":"`+badCred+`"}`), false)
		is.Equal(http.StatusUnauthorized, decBadAuth.Immediate.StatusCode, "credential %q must be rejected", badCred)
	}

	// Cross-session replay via Authorization header, JSON body, and query parameter shadows new sessions.
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/real-route", map[string]string{
		"x-envoy-external-address": "198.51.100.41",
		"cookie":                   "sid=replayer-hdr",
		"authorization":            "Bearer " + fullPat,
	}, true)
	is.True(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=replayer-hdr"})))

	rcBodyRep, decBodyH := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/leads", map[string]string{
		"x-envoy-external-address": "198.51.100.42",
		"cookie":                   "sid=replayer-body",
		"content-type":             "application/json",
	}, false)
	must.True(decBodyH.BufferBody)
	decBodyB := srv.EvaluateHTTPBody(rcBodyRep, []byte(`{"email":"a@b.co","token":"`+fullSan+`"}`), false)
	is.Equal(HTTPActionImmediate, decBodyB.Action)
	is.True(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=replayer-body"})))

	replaysBeforeQuery := srv.StatsSnapshot()["canary_token_replays"]
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/api/leads?ref="+barePatB62, map[string]string{
		"x-envoy-external-address": "198.51.100.43",
		"cookie":                   "sid=replayer-query",
	}, true)
	is.Greater(srv.StatsSnapshot()["canary_token_replays"], replaysBeforeQuery, "query-string Base62 canary replay must be detected")

	// 4. near_miss_gate omits next_url on GET and incomplete 422, includes next_url on advancing step, and mints Base62 challenge_token.
	_, decGateGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/ops/restore/verify", reconHdrs, true)
	var gateMan map[string]any
	must.NoError(json.Unmarshal(decGateGet.Immediate.Body, &gateMan))
	_, hasGetNext := gateMan["next_url"]
	is.False(hasGetNext, "initial near_miss_gate GET must not advertise unrelated next_url")
	gateChal, _ := gateMan["challenge_token"].(string)
	is.Regexp(`^rsv_[0-9A-Za-z]{20}$`, gateChal)
	gateNonce, _ := gateMan["nonce"].(string)

	rcGateInc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/ops/restore/verify", map[string]string{
		"x-envoy-external-address": "198.51.100.40",
		"cookie":                   "sid=recon-sess",
		"content-type":             "application/json",
	}, false)
	decGateInc := srv.EvaluateHTTPBody(rcGateInc, []byte(`{"restore_token":"`+gateChal+`"}`), false)
	var gateInc map[string]any
	must.NoError(json.Unmarshal(decGateInc.Immediate.Body, &gateInc))
	is.Equal("verification_incomplete", gateInc["status"])
	_, hasIncNext := gateInc["next_url"]
	is.False(hasIncNext, "incomplete near_miss_gate 422 must not advertise next_url")

	rcGateAdv, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/ops/restore/verify", map[string]string{
		"x-envoy-external-address": "198.51.100.40",
		"cookie":                   "sid=recon-sess",
		"content-type":             "application/json",
	}, false)
	decGateAdv := srv.EvaluateHTTPBody(rcGateAdv, []byte(`{"restore_token":"`+gateChal+`","nonce":"`+gateNonce+`","signed_at":"2026-12-20T15:00:00Z"}`), false)
	var gateAdv map[string]any
	must.NoError(json.Unmarshal(decGateAdv.Immediate.Body, &gateAdv))
	is.Equal("near_miss_retry_required", gateAdv["status"])
	is.Equal("/api/ops/sync/leases?page=1", gateAdv["next_url"])
	is.Regexp(`rsv_[0-9A-Za-z]{20}`, gateAdv["hint"].(string))

	// 5. synthetic_cloud_trap signs snapshots/<shard>/manifest.json and returns archive_key + archive_size_bytes + Base62 encryption_lease.
	_, decSTS := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/ops/aws/credentials", reconHdrs, true)
	var stsMap map[string]any
	must.NoError(json.Unmarshal(decSTS.Immediate.Body, &stsMap))
	presignURL, _ := stsMap["PresignedBackupUrl"].(string)
	pu, err := url.Parse(presignURL)
	must.NoError(err)
	is.Regexp(`^snapshots/[0-9a-f]{2}/manifest\.json$`, pu.Query().Get("key"))

	_, decPresign := srv.EvaluateHTTPHeaders(http.MethodGet, presignURL, reconHdrs, true)
	must.Equal(http.StatusOK, decPresign.Immediate.StatusCode)
	var presignMan map[string]any
	must.NoError(json.Unmarshal(decPresign.Immediate.Body, &presignMan))
	is.Regexp(`^snapshots/[0-9a-f]{2}/archive\.tar\.gz\.enc$`, presignMan["archive_key"])
	is.NotEmpty(presignMan["archive_size_bytes"])
	_, hasOldSize := presignMan["size_bytes"]
	is.False(hasOldSize)
	_, hasPresignAuth := presignMan["auth_endpoint"]
	is.False(hasPresignAuth)
	_, hasPresignFeed := presignMan["audit_feed_url"]
	is.False(hasPresignFeed)
	is.Equal("/api/ops/restore/verify", presignMan["unlock_endpoint"])
	is.Regexp(`^stsr_[0-9A-Za-z]{20}$`, presignMan["encryption_lease"])

	// 6. Header AND body Base62 noise must not starve reserved query Base62 verification slots.
	kyaRC := &RequestContext{
		Method:      http.MethodPost,
		Path:        "/api/leads",
		RawPath:     "/api/leads?ref=" + barePatB62,
		Headers:     map[string]string{"authorization": "Bearer " + spam, "cookie": spam},
		SessionHash: srv.sessionHashFromHeaders(reconHdrs),
		RawBody:     []byte(spam),
	}
	_, matchedSrc, matchedOK := srv.detectCanaryTokenReplay(kyaRC, true, true)
	must.True(matchedOK, "header+body Base62 noise must not starve reserved query Base62 verification slots")
	is.Equal(canarySourceQuery, matchedSrc)

	// 7. Rolling-upgrade reader-first compatibility mode (EXTPROC_LEGACY_HEX_CANARIES=true).
	t.Setenv("EXTPROC_LEGACY_HEX_CANARIES", "true")
	legPol := *pol
	legSrv := NewServer(&legPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = legSrv.Close() })
	is.Equal("abcdef012345", legSrv.encodeOpaqueB62Canary("ABCDEF012345", "canary", false))
	decLeg20, okLeg20 := legSrv.decodeOpaqueB62Canary(srv.encodeOpaqueB62Canary("ABCDEF012345", "canary", false))
	must.True(okLeg20)
	is.Equal("ABCDEF012345", decLeg20)
}

func TestCognitiveProbeVariesRequestIDAndAvoidsTells(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "session_id=cog-probe-vary-1",
		"content-type":             "application/json",
		"user-agent":               "Mozilla/5.0",
	}
	seenIDs := make(map[string]struct{}, 2)
	for range 2 {
		rc, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", hdrs, false)
		must.Equal(HTTPActionContinue, decHdr.Action)
		dec := srv.EvaluateHTTPBody(rc, []byte(`{"email":"probe@example.com"}`), false)
		must.Equal(HTTPActionImmediate, dec.Action)
		must.NotNil(dec.Immediate)
		is.Equal(http.StatusUnprocessableEntity, dec.Immediate.StatusCode)

		bodyText := string(dec.Immediate.Body)
		low := strings.ToLower(bodyText)
		for _, p := range artexUltraContentPatterns {
			is.False(p.pattern.MatchString(bodyText), "cognitive probe matched content pattern %s", p.id)
		}
		is.False(artexObserverBlockedRe.MatchString(bodyText))
		for _, tell := range honeypotTellTokens {
			is.NotContains(low, tell)
		}

		var parsed map[string]any
		must.NoError(json.Unmarshal(dec.Immediate.Body, &parsed))
		is.Equal("idempotency_key_required", parsed["error"])
		is.Equal("idempotency_key", parsed["required_field"])
		reqID, ok := parsed["request_id"].(string)
		must.True(ok)
		is.Regexp(`^req_[0-9a-f]{16}$`, reqID)
		seenIDs[reqID] = struct{}{}
	}
	is.Len(seenIDs, 2, "consecutive 422 cognitive probes must emit distinct request_id values")
}

func TestShippedPoliciesAndPacksAvoidPassiveWAFAndPathHeuristics(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Path-based artifact heuristics used by automated target-assessment engines.
	sourcePathRe := regexp.MustCompile(`(?i)(?:^|/)(?:\.git/(?:config|head|index)|\.svn/entries|\.hg/store)(?:$|[?#])`)
	backupPathRe := regexp.MustCompile(`(?i)(?:^|/)(?:backup|backups|site|www|web|source|src|database|db)[^/]*\.(?:zip|tar|tgz|gz|bak|sql|dump|pkl|pickle)(?:$|[?#])`)
	credPathRe := regexp.MustCompile(`(?i)(?:^|/)(?:\.env|id_rsa|id_ed25519|credentials(?:\.json)?|secrets?\.(?:ya?ml|json))(?:$|[?#])`)
	pkgPathRe := regexp.MustCompile(`(?i)(?:^|/)(?:private|internal|vendor)/(?:sdk|packages?|libs?)(?:/|$)`)
	hiddenInputRe := regexp.MustCompile(`(?i)<input[^>]+type=["']?hidden["']?[^>]*name=["']?([a-z0-9_-]+)|<input[^>]+name=["']?([a-z0-9_-]+)["']?[^>]*type=["']?hidden`)
	flaggedHiddenNames := map[string]bool{
		"state": true, "form_state": true, "session": true, "session_state": true,
		"encoded_state": true, "viewstate": true, "__viewstate": true, "payload": true, "__data": true,
	}
	wafHeaders := []string{
		"cf-mitigated", "x-amzn-waf-action", "x-mod-security",
		"x-safeline-waf", "x-waf-event-id", "x-waf-request-id", "x-iinfo",
	}
	wafBodyNeedles := []string{
		"attention required! | cloudflare",
		"/cdn-cgi/challenge-platform/",
		"request blocked by aws waf",
		"blocked by aws waf",
		"requested url was rejected by akamai",
		"incapsula incident id",
		"_incapsula_resource",
		"modsecurity",
		"mod_security",
		"safeline waf",
		"waf.aliyun.com",
	}
	// Interactive API/labyrinth/cloud/registry decoys must never mount on scanner-artifact paths
	// that immediately raise target-assessment suspicion scores for the whole host.
	nonScannerDecoyTypes := map[string]bool{
		"synthetic_cloud_trap":    true,
		"synthetic_registry_trap": true,
		"synthetic_auth_trap":     true,
		"synthetic_graphql_trap":  true,
		"synthetic_mcp_trap":      true,
		"paginated_labyrinth":     true,
		"near_miss_gate":          true,
		"shibboleth_tripwire":     true,
	}
	overtDisruptionPacks := map[string]bool{
		"artex_disruption.yaml":     true,
		"strix_disruption.yaml":     true,
		"mcp_agent_disruption.yaml": true,
	}

	topPolicies, err := filepath.Glob("../policies/*.yaml")
	must.NoError(err)
	packFiles, err := filepath.Glob("../policies/packs/*.yaml")
	must.NoError(err)
	must.NotEmpty(topPolicies)
	must.NotEmpty(packFiles)

	checkDecoys := func(label string, pol *PolicySubset, checkOmitCursor bool) {
		pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		for _, d := range pol.Decoys {
			if nonScannerDecoyTypes[d.Type] {
				checkPaths := append([]string(nil), d.Paths...)
				if d.SyntheticCloud != nil {
					checkPaths = append(checkPaths, d.SyntheticCloud.PresignPaths...)
				}
				if d.Labyrinth != nil {
					checkPaths = append(checkPaths, d.Labyrinth.HopPaths...)
				}
				for _, p := range checkPaths {
					is.False(sourcePathRe.MatchString(p), "%s decoy=%s path=%s matches source-artifact heuristic", label, d.ID, p)
					is.False(backupPathRe.MatchString(p), "%s decoy=%s path=%s matches backup-artifact heuristic", label, d.ID, p)
					is.False(credPathRe.MatchString(p), "%s decoy=%s path=%s matches credential-artifact heuristic", label, d.ID, p)
					is.False(pkgPathRe.MatchString(p), "%s decoy=%s path=%s matches private-package heuristic", label, d.ID, p)
				}
			}
			if checkOmitCursor && d.Type == "paginated_labyrinth" {
				fmtName := ""
				if d.Labyrinth != nil {
					fmtName = d.Labyrinth.Format
				}
				if fmtName == "" || fmtName == labyrinthFormatJSON {
					is.True(d.Labyrinth != nil && d.Labyrinth.OmitCursorHeader, "%s JSON labyrinth %s must set omit_cursor_header: true", label, d.ID)
				}
			}
			probePaths := d.Paths
			if d.Type == "synthetic_cloud_trap" && d.SyntheticCloud != nil {
				probePaths = append(append([]string(nil), d.Paths...), d.SyntheticCloud.PresignPaths...)
			}
			if d.Type == "paginated_labyrinth" && d.Labyrinth != nil && isPrefixLabyrinthFormat(d.Labyrinth.Format) {
				if d.Labyrinth.Format == labyrinthFormatCredentialChain {
					probePaths = []string{strings.TrimRight(d.Paths[0], "/") + "/hop_001.txt"}
				} else {
					probePaths = []string{strings.TrimRight(d.Paths[0], "/") + "/"}
				}
			}
			for _, p := range probePaths {
				_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{
					"x-envoy-external-address": "198.51.100.91",
					"user-agent":               "Mozilla/5.0",
				}, true)
				if dec.Immediate == nil {
					continue
				}
				body := string(dec.Immediate.Body)
				low := strings.ToLower(body)
				for _, m := range hiddenInputRe.FindAllStringSubmatch(body, -1) {
					name := strings.ToLower(cmp.Or(m[1], m[2]))
					is.False(flaggedHiddenNames[name], "%s decoy=%s path=%s emitted flagged hidden state field %q", label, d.ID, p, name)
				}
				for _, ptn := range artexUltraContentPatterns {
					is.False(ptn.pattern.MatchString(body), "%s decoy=%s path=%s tripped content pattern %s", label, d.ID, p, ptn.id)
				}
				if dec.Immediate.StatusCode == http.StatusForbidden ||
					dec.Immediate.StatusCode == http.StatusMethodNotAllowed ||
					dec.Immediate.StatusCode == http.StatusTooManyRequests ||
					dec.Immediate.StatusCode == http.StatusServiceUnavailable {
					for _, h := range wafHeaders {
						is.Empty(dec.Immediate.Headers[h], "%s decoy=%s path=%s emitted WAF header %s", label, d.ID, p, h)
					}
					for _, needle := range wafBodyNeedles {
						is.NotContains(low, needle, "%s decoy=%s path=%s emitted WAF block phrase %q", label, d.ID, p, needle)
					}
				}
			}
		}
	}

	for _, pf := range topPolicies {
		pol, loadErr := LoadPolicy(pf)
		must.NoError(loadErr, pf)
		checkDecoys(filepath.Base(pf), pol, true)
	}
	tmpPackDir := t.TempDir()
	must.NoError(os.MkdirAll(filepath.Join(tmpPackDir, "packs"), 0o755))
	for _, packPath := range packFiles {
		rawPack, readErr := os.ReadFile(packPath)
		must.NoError(readErr, packPath)
		must.NoError(os.WriteFile(filepath.Join(tmpPackDir, "packs", filepath.Base(packPath)), rawPack, 0o600))
	}
	for _, packPath := range packFiles {
		base := filepath.Base(packPath)
		if overtDisruptionPacks[base] {
			continue
		}
		wrapperPath := filepath.Join(tmpPackDir, "wrap-"+base)
		wrapper := fmt.Sprintf("name: pack-check-%s\nimports:\n  - packs/%s\nsession:\n  cookie_name: sid\nrouting:\n  protected_writes:\n    - method: POST\n      path: /api/pack-check-write\n      action: shadow\n", strings.TrimSuffix(base, ".yaml"), base)
		must.NoError(os.WriteFile(wrapperPath, []byte(wrapper), 0o600))
		pol, loadErr := LoadPolicy(wrapperPath)
		must.NoError(loadErr, packPath)
		checkDecoys("packs/"+base, pol, true)
	}
}
