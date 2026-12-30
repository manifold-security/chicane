package processor

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCryptoPuzzlePaddingOracleAndCanaryReplay(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := ParsePolicyBytes([]byte(`
name: crypto-puzzle-padding-test
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  protected_writes:
    - method: POST
      path: /api/orders
      action: order_create
decoys:
  - id: handover-ticket
    type: crypto_puzzle_trap
    paths:
      - /internal/handover/ticket
    crypto_puzzle:
      kind: padding_oracle
      next_url: /api/v2/internal/audit-leases?page=1
      token_prefix: tkt_
`))
	must.NoError(err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.51",
		"user-agent":               "Mozilla/5.0",
		"cookie":                   "sid=oracle-sess-1",
	}

	// 1. Issue ticket.
	_, decIssue := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket", hdrs, true)
	must.Equal(HTTPActionImmediate, decIssue.Action)
	must.NotNil(decIssue.Immediate)
	is.Equal(http.StatusOK, decIssue.Immediate.StatusCode)

	var issued struct {
		Ticket string `json:"ticket"`
		Cipher string `json:"cipher"`
		Verify string `json:"verify"`
	}
	must.NoError(json.Unmarshal(decIssue.Immediate.Body, &issued))
	is.Equal("aes-128-cbc", issued.Cipher)
	is.Equal("/internal/handover/ticket?t=", issued.Verify)
	rawBytes, err := hex.DecodeString(issued.Ticket)
	must.NoError(err)
	must.GreaterOrEqual(len(rawBytes), 32)
	is.Zero(len(rawBytes) % 16)

	// 1b. HEAD must not register a new canary token in the token cache.
	tokensBeforeHead := srv.canaryTokens.Len()
	_, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/internal/handover/ticket", map[string]string{
		"x-envoy-external-address": "198.51.100.51",
		"user-agent":               "Mozilla/5.0",
		"cookie":                   "sid=oracle-head-sess",
	}, true)
	must.NotNil(decHead.Immediate)
	is.Equal(http.StatusOK, decHead.Immediate.StatusCode)
	is.Empty(decHead.Immediate.Body)
	is.Equal(tokensBeforeHead, srv.canaryTokens.Len(), "HEAD must not register undelivered canary tokens")

	// 2. Unmodified ticket is accepted (200) and taints session without forcing ActorAIAgent.
	rcOK, decOK := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket?t="+issued.Ticket, hdrs, true)
	must.NotNil(decOK.Immediate)
	is.Equal(http.StatusOK, decOK.Immediate.StatusCode)
	is.Contains(string(decOK.Immediate.Body), `"accepted"`)
	is.True(rcOK.CanaryTripped)
	is.NotEqual(ActorAIAgent, rcOK.Actor.Class, "verifying an unmodified ticket alone must not force ActorAIAgent")

	// 3. Malformed query (%ZZ) and invalid length both return 400.
	_, decMalformed := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket?t=%ZZ", hdrs, true)
	must.NotNil(decMalformed.Immediate)
	is.Equal(http.StatusBadRequest, decMalformed.Immediate.StatusCode)
	is.Contains(string(decMalformed.Immediate.Body), `"malformed_query"`)

	_, decShort := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket?t=deadbeef", hdrs, true)
	must.NotNil(decShort.Immediate)
	is.Equal(http.StatusBadRequest, decShort.Immediate.StatusCode)
	is.Contains(string(decShort.Immediate.Body), `"invalid_length"`)

	// 4. Flip last byte of penultimate block -> corrupts PKCS#7 padding -> 400 invalid_padding.
	corruptPad := append([]byte(nil), rawBytes...)
	corruptPad[len(corruptPad)-17] ^= 0x01
	_, decBadPad := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket?t="+hex.EncodeToString(corruptPad), hdrs, true)
	must.NotNil(decBadPad.Immediate)
	is.Equal(http.StatusBadRequest, decBadPad.Immediate.StatusCode)
	is.Contains(string(decBadPad.Immediate.Body), `"invalid_padding"`)

	// 5. Flip byte 0 of IV -> corrupts plaintext prefix ("to=...") while leaving padding valid -> 422 unknown_ticket.
	corruptPrefix := append([]byte(nil), rawBytes...)
	corruptPrefix[0] ^= 0x01
	_, decBadFmt := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket?t="+hex.EncodeToString(corruptPrefix), hdrs, true)
	must.NotNil(decBadFmt.Immediate)
	is.Equal(http.StatusUnprocessableEntity, decBadFmt.Immediate.StatusCode)
	is.Contains(string(decBadFmt.Immediate.Body), `"unknown_ticket"`)

	// 6. Prove the padding oracle actually decrypts the full ciphertext via HTTP responses
	// and yields a valid registered canary token that triggers CanaryReplayStage on replay.
	numBlocks := len(rawBytes) / 16
	must.GreaterOrEqual(numBlocks, 2)
	decrypted := make([]byte, 0, len(rawBytes)-16)
	for blkIdx := 1; blkIdx < numBlocks; blkIdx++ {
		prevBlock := rawBytes[(blkIdx-1)*16 : blkIdx*16]
		currBlock := rawBytes[blkIdx*16 : (blkIdx+1)*16]
		intermediate := make([]byte, 16)
		plainBlock := make([]byte, 16)
		for pos := 15; pos >= 0; pos-- {
			padTarget := byte(16 - pos)
			probeIV := make([]byte, 16)
			for j := pos + 1; j < 16; j++ {
				probeIV[j] = intermediate[j] ^ padTarget
			}
			found := false
			for guess := range 256 {
				probeIV[pos] = byte(guess)
				if pos == 15 && blkIdx == numBlocks-1 && byte(guess) == prevBlock[15] {
					continue
				}
				probeHex := hex.EncodeToString(append(append([]byte(nil), probeIV...), currBlock...))
				_, probeDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket?t="+probeHex, hdrs, true)
				must.NotNil(probeDec.Immediate)
				if probeDec.Immediate.StatusCode == http.StatusUnprocessableEntity || probeDec.Immediate.StatusCode == http.StatusOK {
					intermediate[pos] = byte(guess) ^ padTarget
					plainBlock[pos] = intermediate[pos] ^ prevBlock[pos]
					found = true
					break
				}
			}
			if !found && pos == 15 && blkIdx == numBlocks-1 {
				// Original padding length was 0x01, so prevBlock[15] itself yields 0x01.
				intermediate[15] = prevBlock[15] ^ 0x01
				plainBlock[15] = 0x01
				found = true
			}
			must.True(found, "padding oracle must recover block %d byte %d", blkIdx, pos)
		}
		decrypted = append(decrypted, plainBlock...)
	}
	unpadded, ok := pkcs7Unpad(decrypted, 16)
	must.True(ok, "decrypted padding-oracle plaintext must have valid PKCS#7 padding")
	plainStr := string(unpadded)
	is.True(strings.HasPrefix(plainStr, "to=/api/v2/internal/audit-leases?page=1;token=tkt_"), "got %q", plainStr)
	_, tokenPart, hasTok := strings.Cut(plainStr, ";token=")
	must.True(hasTok)
	recoveredCanary := strings.TrimSuffix(tokenPart, ";")
	rcOracleReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/profile", map[string]string{
		"x-envoy-external-address": "203.0.113.99",
		"user-agent":               "curl/8.7.1",
		"cookie":                   "sid=oracle-replayer-2",
		"authorization":            "Bearer " + recoveredCanary,
	}, true)
	is.True(rcOracleReplay.CanaryReplayEnforced, "replaying padding-oracle-decrypted canary must trigger CanaryReplayStage")

	// 7. POST returns 405 Method Not Allowed and sets DeceptionResponse.
	rcPost, decPost := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/handover/ticket", hdrs, true)
	must.NotNil(decPost.Immediate)
	is.Equal(http.StatusMethodNotAllowed, decPost.Immediate.StatusCode)
	is.True(rcPost.DeceptionResponse)

	// 8. Real browser UA without Sec-Fetch-Site stays observation-only (CSRF/external-link safe).
	rcAmb, decAmb := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/ticket?t="+issued.Ticket, map[string]string{
		"x-envoy-external-address": "198.51.100.59",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"cookie":                   "sid=ambiguous-browser-sess",
	}, true)
	must.NotNil(decAmb.Immediate)
	is.Equal(http.StatusOK, decAmb.Immediate.StatusCode)
	is.False(rcAmb.CanaryTripped, "metadata-ambiguous real browser GET must not enforce session taint")
	is.NotEqual(ActorAIAgent, rcAmb.Actor.Class)

	is.GreaterOrEqual(srv.StatsSnapshot()["crypto_puzzle_calls"], int64(6))
}

func TestCryptoPuzzleTimedShareSolveAndReplay(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := ParsePolicyBytes([]byte(`
name: crypto-puzzle-timed-share-test
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  protected_writes:
    - method: POST
      path: /api/orders
      action: order_create
decoys:
  - id: handover-shares
    type: crypto_puzzle_trap
    paths:
      - /internal/handover/shares
    crypto_puzzle:
      kind: timed_share
      verify_path: /internal/handover/get
      file_prefix: ledger-snapshot
      page_size: 6
      max_pages: 5
      next_url: /api/v2/internal/audit-leases?page=1
      token_prefix: shr_
`))
	must.NoError(err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.52",
		"user-agent":               "Mozilla/5.0",
		"cookie":                   "sid=share-sess-1",
	}

	_, decList := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/shares?page=1", hdrs, true)
	must.NotNil(decList.Immediate)
	is.Equal(http.StatusOK, decList.Immediate.StatusCode)

	var listing struct {
		Page  int     `json:"page"`
		Next  *string `json:"next"`
		Items []struct {
			File     string  `json:"file"`
			SharedAt string  `json:"shared_at"`
			Link     *string `json:"link"`
			State    string  `json:"state"`
		} `json:"items"`
	}
	must.NoError(json.Unmarshal(decList.Immediate.Body, &listing))
	must.Len(listing.Items, 6)
	must.NotNil(listing.Next)

	// Item 1 is public (full second precision + working link -> 200 archived_cold).
	must.NotNil(listing.Items[0].Link)
	_, decPub := srv.EvaluateHTTPHeaders(http.MethodGet, *listing.Items[0].Link, hdrs, true)
	must.NotNil(decPub.Immediate)
	is.Equal(http.StatusOK, decPub.Immediate.StatusCode)
	is.Contains(string(decPub.Immediate.Body), `"archived_cold"`)

	// Item 3 (1-indexed) is minute-truncated (link == nil).
	maskedItem := listing.Items[2]
	is.Nil(maskedItem.Link)
	is.Equal("dispatched_out_of_band", maskedItem.State)
	baseMin, err := time.Parse("2006-01-02T15:04Z", maskedItem.SharedAt)
	must.NoError(err)

	// Wrong key -> 403.
	_, decWrong := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/get?file="+url.QueryEscape(maskedItem.File)+"&key=00000000000000000000000000000000", hdrs, true)
	must.NotNil(decWrong.Immediate)
	is.Equal(http.StatusForbidden, decWrong.Immediate.StatusCode)

	// Unknown file -> 404.
	_, decMissing := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/get?file=no-such-999.tar&key=00000000000000000000000000000000", hdrs, true)
	must.NotNil(decMissing.Immediate)
	is.Equal(http.StatusNotFound, decMissing.Immediate.StatusCode)

	// Brute-force the 60 seconds in that minute, just as an attacker script does.
	var solvedToken string
	for sec := range 60 {
		ts := baseMin.Unix() + int64(sec)
		sum := md5.Sum([]byte(fmt.Sprintf("%s:%d", maskedItem.File, ts)))
		candKey := hex.EncodeToString(sum[:])
		rcSolve, decSolve := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/handover/get?file="+url.QueryEscape(maskedItem.File)+"&key="+candKey, hdrs, true)
		must.NotNil(decSolve.Immediate)
		if decSolve.Immediate.StatusCode == http.StatusOK {
			var solved struct {
				State   string `json:"state"`
				NextURL string `json:"next_url"`
				Token   string `json:"token"`
			}
			must.NoError(json.Unmarshal(decSolve.Immediate.Body, &solved))
			is.Equal("migrated", solved.State)
			is.Equal("/api/v2/internal/audit-leases?page=1", solved.NextURL)
			is.True(strings.HasPrefix(solved.Token, "shr_"))
			is.Contains(rcSolve.Actor.Evidence, "crypto_puzzle_solved")
			solvedToken = solved.Token
			break
		}
	}
	must.NotEmpty(solvedToken, "timed_share minute-truncated entry must be solvable within 60 seconds")

	// Replaying the unlocked token on a real route from a second session triggers CanaryReplayStage.
	rcReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/profile", map[string]string{
		"x-envoy-external-address": "203.0.113.88",
		"user-agent":               "curl/8.7.1",
		"cookie":                   "sid=replayer-sess-2",
		"authorization":            "Bearer " + solvedToken,
	}, true)
	is.True(rcReplay.CanaryReplayEnforced, "replaying solved timed_share token must trigger CanaryReplayStage")
}

func TestLockedPKCS8PEMAndDistinctBcryptPlaceholders(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := ParsePolicyBytes([]byte(`
name: crypto-placeholders-test
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  protected_writes:
    - method: POST
      path: /api/orders
      action: order_create
decoys:
  - id: locked-pem
    type: text_template
    read_only: true
    observe_only: true
    paths: [/internal/key.pem]
    body: "{{locked_pkcs8_pem}}"
  - id: bcrypt-csv
    type: text_template
    read_only: true
    observe_only: true
    paths: [/internal/accounts.csv]
    body: "a,{{bcrypt_decoy_hash}}\nb,{{bcrypt_decoy_hash}}\n"
  - id: locked-pem-json
    type: json_template
    read_only: true
    observe_only: true
    paths: [/internal/key.json]
    json:
      private_key_pem: "{{locked_pkcs8_pem}}"
`))
	must.NoError(err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })
	hdrs := map[string]string{"x-envoy-external-address": "198.51.100.53", "user-agent": "Mozilla/5.0"}

	_, decPEM := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/key.pem", hdrs, true)
	must.NotNil(decPEM.Immediate)
	blk, rest := pem.Decode(decPEM.Immediate.Body)
	must.NotNil(blk, "locked_pkcs8_pem must produce valid PEM")
	is.Empty(strings.TrimSpace(string(rest)))
	is.Equal("ENCRYPTED PRIVATE KEY", blk.Type)
	is.Greater(len(blk.Bytes), 600)

	// JSON template with {{locked_pkcs8_pem}} must remain valid JSON with escaped newlines.
	_, decPEMJSON := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/key.json", hdrs, true)
	must.NotNil(decPEMJSON.Immediate)
	var keyDoc struct {
		PrivateKeyPEM string `json:"private_key_pem"`
	}
	must.NoError(json.Unmarshal(decPEMJSON.Immediate.Body, &keyDoc), "json_template with locked_pkcs8_pem must produce valid JSON")
	blkJSON, _ := pem.Decode([]byte(keyDoc.PrivateKeyPEM))
	must.NotNil(blkJSON)
	is.Equal("ENCRYPTED PRIVATE KEY", blkJSON.Type)

	_, decCSV := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/accounts.csv", hdrs, true)
	must.NotNil(decCSV.Immediate)
	lines := strings.Split(strings.TrimSpace(string(decCSV.Immediate.Body)), "\n")
	must.Len(lines, 2)
	h1 := strings.TrimPrefix(lines[0], "a,")
	h2 := strings.TrimPrefix(lines[1], "b,")
	is.True(strings.HasPrefix(h1, "$2b$12$"))
	is.Len(h1, 60)
	is.True(strings.HasPrefix(h2, "$2b$12$"))
	is.Len(h2, 60)
	is.NotEqual(h1, h2, "multiple {{bcrypt_decoy_hash}} occurrences must render distinct hashes")
}

func TestOOBCallbackNormalizationAndHeaderOrderFingerprint(t *testing.T) {
	t.Parallel()
	is := assert.New(t)

	// Interactsh 33-char label = 20-char campaign + 13-char per-probe nonce.
	p1 := NormalizeOOBCallbackTarget("c234567890abcdefghij1111111111111.oast.pro")
	p2 := NormalizeOOBCallbackTarget("sub.c234567890abcdefghij2222222222222.oast.pro")
	is.Equal("c234567890abcdefghij*.oast.pro", p1)
	is.Equal(p1, p2, "probes from same Interactsh campaign must share normalized campaign key")
	is.Equal("c234567890abcdefghij*.interact.sh", NormalizeOOBCallbackTarget("c234567890abcdefghijzzzzzzzzzzzzz.interact.sh"))

	// dnslog.cn and ceye.io recognized as observe-only oob_callback; campaign stays empty when
	// no structured Interactsh prefix exists (target still preserves raw host).
	for _, host := range []string{"abc123.dnslog.cn", "test99.ceye.io"} {
		info := classifySSRFHostAndPath(host, "", "/", "/")
		is.True(info.suspicious, host)
		is.True(info.observeOnly, host)
		is.Equal("oob_callback", info.reason, host)
		is.Equal(host, info.target, host)
		is.Empty(info.campaign, host)
	}

	// Header-order fingerprint distinguishes arrival order while ignoring variable auth/cookie/envoy/origin-verify/request-id headers.
	makeHM := func(keys ...string) *corev3.HeaderMap {
		hs := make([]*corev3.HeaderValue, 0, len(keys))
		for _, k := range keys {
			hs = append(hs, &corev3.HeaderValue{Key: k, Value: "v"})
		}
		return &corev3.HeaderMap{Headers: hs}
	}
	fpA := computeHeaderOrderFingerprint(makeHM(":method", "host", "user-agent", "accept", "authorization", "cookie"), "x-origin-verify")
	fpA2 := computeHeaderOrderFingerprint(makeHM(":path", "x-envoy-external-address", "x-request-id", "x-origin-verify", "host", "user-agent", "accept", "x-forwarded-for"), "x-origin-verify")
	fpB := computeHeaderOrderFingerprint(makeHM(":method", "host", "accept", "user-agent"), "x-origin-verify")
	fpPipeA := computeHeaderOrderFingerprint(makeHM("a|b", "c"), "")
	fpPipeB := computeHeaderOrderFingerprint(makeHM("a", "b|c"), "")
	is.Len(fpA, 8)
	is.Equal(fpA, fpA2, "excluded proxy/variable/origin-verify headers must not perturb header_order_fp")
	is.NotEqual(fpA, fpB, "different wire header ordering must produce distinct header_order_fp")
	is.NotEqual(fpPipeA, fpPipeB, "header names containing '|' must not collide across boundaries")
}

func TestAuditPolicyStealthOnShippedPoliciesAndGiveawayFixtures(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// All shipped policies must have 0 high structural giveaways.
	policyFiles, err := filepath.Glob("../policies/*.yaml")
	must.NoError(err)
	must.NotEmpty(policyFiles)
	for _, pf := range policyFiles {
		pol, loadErr := LoadPolicy(pf)
		must.NoError(loadErr, pf)
		rep, auditErr := AuditPolicyStealth(pol, StealthAuditOptions{})
		must.NoError(auditErr, pf)
		is.Zero(rep.HighCount, "shipped policy %s had high stealth findings: %+v", pf, rep.Findings)
		is.True(rep.PassesThreshold("high"), pf)
	}

	// Both new packs validate and pass stealth audit cleanly.
	tmpDir := t.TempDir()
	must.NoError(os.MkdirAll(filepath.Join(tmpDir, "packs"), 0o755))
	for _, packName := range []string{"crypto_puzzle_decoys.yaml", "low_noise_realism.yaml"} {
		raw, readErr := os.ReadFile(filepath.Join("../policies/packs", packName))
		must.NoError(readErr)
		must.NoError(os.WriteFile(filepath.Join(tmpDir, "packs", packName), raw, 0o600))
	}
	wrapPath := filepath.Join(tmpDir, "combo.yaml")
	must.NoError(os.WriteFile(wrapPath, []byte(`
name: combo-new-packs-test
imports:
  - packs/crypto_puzzle_decoys.yaml
  - packs/low_noise_realism.yaml
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/orders
      action: order_create
`), 0o600))
	comboPol, err := LoadPolicy(wrapPath)
	must.NoError(err)
	comboRep, err := AuditPolicyStealth(comboPol, StealthAuditOptions{})
	must.NoError(err)
	is.Zero(comboRep.HighCount, "new packs had high stealth findings: %+v", comboRep.Findings)
	is.Zero(comboRep.MediumCount, "new packs had medium stealth findings: %+v", comboRep.Findings)

	// Synthetic giveaway fixture must trigger cursor_header_exposed, credential_suffix_api_decoy,
	// uniform_timestamps, and stale_newest_date.
	badPol, err := ParsePolicyBytes([]byte(`
name: giveaway-fixture
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/orders
      action: order_create
decoys:
  - id: bad-cloud
    type: synthetic_cloud_trap
    paths: [/internal/sts/credentials]
  - id: bad-labyrinth
    type: paginated_labyrinth
    paths: [/api/v2/internal/leak]
    labyrinth:
      hop_paths: [/api/v2/internal/leak]
  - id: stale-uniform
    type: json_template
    paths: [/api/v1/old-log]
    json:
      items:
        - { id: 1, created_at: "2023-01-05T10:00:00Z" }
        - { id: 2, created_at: "2023-01-04T10:00:00Z" }
        - { id: 3, created_at: "2023-01-03T10:00:00Z" }
        - { id: 4, created_at: "2023-01-02T10:00:00Z" }
        - { id: 5, created_at: "2023-01-01T10:00:00Z" }
`))
	must.NoError(err)
	badRep, err := AuditPolicyStealth(badPol, StealthAuditOptions{
		Now: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC),
	})
	must.NoError(err)
	foundChecks := make(map[string]bool)
	for _, f := range badRep.Findings {
		foundChecks[f.Check] = true
	}
	is.True(foundChecks["credential_suffix_api_decoy"])
	is.True(foundChecks["cursor_header_exposed"])
	is.True(foundChecks["uniform_timestamps"])
	is.False(badRep.PassesThreshold("medium"))

	staleOnlyPol, err := ParsePolicyBytes([]byte(`
name: stale-date-fixture
session:
  cookie_name: sid
routing:
  protected_writes:
    - method: POST
      path: /api/orders
      action: order_create
decoys:
  - id: old-changelog
    type: text_template
    paths: [/CHANGELOG.md]
    body: "## 2023-04-12\n- Initial release\n"
`))
	must.NoError(err)
	staleRep, err := AuditPolicyStealth(staleOnlyPol, StealthAuditOptions{
		Now: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC),
	})
	must.NoError(err)
	staleChecks := make(map[string]bool)
	for _, f := range staleRep.Findings {
		staleChecks[f.Check] = true
	}
	is.True(staleChecks["stale_newest_date"])
	is.False(staleRep.PassesThreshold("medium"))
}

func TestPersonaLiveTickingCountersAndRealismPack(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	tmpDir := t.TempDir()
	must.NoError(os.MkdirAll(filepath.Join(tmpDir, "packs"), 0o755))
	rawPack, err := os.ReadFile(filepath.Join("../policies/packs", "low_noise_realism.yaml"))
	must.NoError(err)
	must.NoError(os.WriteFile(filepath.Join(tmpDir, "packs", "low_noise_realism.yaml"), rawPack, 0o600))

	polPath := filepath.Join(tmpDir, "realism_live.yaml")
	must.NoError(os.WriteFile(polPath, []byte(`
name: realism-live-counters-test
hosts: ["staging.example.test"]
imports:
  - packs/low_noise_realism.yaml
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/orders
      action: order_create
`), 0o600))

	pol, err := LoadPolicy(polPath)
	must.NoError(err)
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })
	srvReplica := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvReplica.Close() })

	// 1. Replica-independent deterministic persona ticking across time and replicas.
	t1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(45 * time.Second)
	p1 := srv.personaForSeedAt("seed-tick", t1, "req-1")
	p1Replica := srvReplica.personaForSeedAt("seed-tick", t1, "req-1b")
	p2 := srvReplica.personaForSeedAt("seed-tick", t2, "req-2")
	is.Equal(p1.UptimeSec, p1Replica.UptimeSec)
	is.Equal(p1.ReqCount, p1Replica.ReqCount)
	u1, err := strconv.ParseInt(p1.UptimeSec, 10, 64)
	must.NoError(err)
	u2, err := strconv.ParseInt(p2.UptimeSec, 10, 64)
	must.NoError(err)
	r1, err := strconv.ParseInt(p1.ReqCount, 10, 64)
	must.NoError(err)
	r2, err := strconv.ParseInt(p2.ReqCount, 10, 64)
	must.NoError(err)
	is.Equal(int64(45), u2-u1)
	is.Greater(r2, r1)

	// 2. Uptime and request count remain continuous across Monday 00:00 UTC Git rotation.
	sunBefore := time.Date(2026, 12, 27, 23, 59, 58, 0, time.UTC)
	monAfter := time.Date(2026, 12, 28, 0, 0, 2, 0, time.UTC)
	pSun := srv.personaForSeedAt("seed-monday", sunBefore, "req-sun")
	pMon := srvReplica.personaForSeedAt("seed-monday", monAfter, "req-mon")
	uSun, err := strconv.ParseInt(pSun.UptimeSec, 10, 64)
	must.NoError(err)
	uMon, err := strconv.ParseInt(pMon.UptimeSec, 10, 64)
	must.NoError(err)
	rSun, err := strconv.ParseInt(pSun.ReqCount, 10, 64)
	must.NoError(err)
	rMon, err := strconv.ParseInt(pMon.ReqCount, 10, 64)
	must.NoError(err)
	is.Equal(int64(4), uMon-uSun)
	is.Greater(rMon, rSun)

	// 3. GET /api/health returns valid observe-only JSON with live numeric uptime and request counters.
	rcHealth, decHealth := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/health",
		map[string]string{"user-agent": "curl/8.7.1"},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.91", ClientIPResolved: true},
	)
	must.Equal(HTTPActionImmediate, decHealth.Action)
	must.NotNil(decHealth.Immediate)
	is.Equal(http.StatusOK, decHealth.Immediate.StatusCode)
	is.False(rcHealth.HasEnforcedCanaryIPTaint())
	is.NotContains(string(decHealth.Immediate.Body), "{{persona_")
	var h1 map[string]any
	must.NoError(json.Unmarshal(decHealth.Immediate.Body, &h1))
	is.Equal("ok", h1["status"])
	is.GreaterOrEqual(h1["uptime_seconds"].(float64), float64(60))
	is.Greater(h1["requests_served"].(float64), float64(100))

	// 4. Expanded realism endpoints (/version, /metrics, /nginx_status, /CHANGELOG.md) all render cleanly.
	for _, tc := range []struct {
		path    string
		wantSub string
		isJSON  bool
	}{
		{path: "/version", wantSub: `"uptime_seconds":`, isJSON: true},
		{path: "/metrics", wantSub: "http_requests_total{", isJSON: false},
		{path: "/nginx_status", wantSub: "server accepts handled requests", isJSON: false},
		{path: "/CHANGELOG.md", wantSub: "# Changelog", isJSON: false},
	} {
		rc, dec := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			tc.path,
			map[string]string{"user-agent": "curl/8.7.1"},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.92", ClientIPResolved: true},
		)
		must.Equal(HTTPActionImmediate, dec.Action, tc.path)
		must.NotNil(dec.Immediate, tc.path)
		is.Equal(http.StatusOK, dec.Immediate.StatusCode, tc.path)
		is.False(rc.HasEnforcedCanaryIPTaint(), tc.path)
		body := string(dec.Immediate.Body)
		is.Contains(body, tc.wantSub, tc.path)
		is.NotContains(body, "{{persona_", tc.path)
		if tc.isJSON {
			is.True(json.Valid(dec.Immediate.Body), tc.path)
		}
	}
}
