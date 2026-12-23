package processor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttackerIntelOriginSafetyAllExportFormatsAndWebhook(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	var (
		mu           sync.Mutex
		hookPayloads [][]byte
		hookSigs     []string
		hookSigsV2   []string
		hookTS       []string
		hookIDs      []string
	)
	hookSecret := "intel-webhook-hmac-secret-32bytes"
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hookPayloads = append(hookPayloads, body)
		hookSigs = append(hookSigs, r.Header.Get("X-Chicane-Signature"))
		hookSigsV2 = append(hookSigsV2, r.Header.Get("X-Chicane-Signature-V2"))
		hookTS = append(hookTS, r.Header.Get("X-Chicane-Timestamp"))
		hookIDs = append(hookIDs, r.Header.Get("X-Chicane-Delivery-ID"))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(hookSrv.Close)

	polPath := filepath.Join(t.TempDir(), "policy.yaml")
	polYAML := `
name: intel-export-test
hosts: [intel.example.test]
session:
  cookie_name: sid
  hash_salt: "intel-test-shared-salt-0123456789"
routing:
  static_prefixes: [/static/]
decoys:
  - id: dotenv-trap
    type: text_template
    paths: [/.env]
    body: "SECRET=env_{{canary_token}}\n"
  - id: cloud-trap
    type: synthetic_cloud_trap
    paths: [/internal/sts/credentials]
`
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))
	pol, err := LoadPolicy(polPath)
	must.NoError(err)

	// Non-HTTPS non-loopback webhook URL must be rejected cleanly.
	_, badErr := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		IntelWebhookURL:    "http://remote.example.com/intel",
		IntelWebhookSecret: hookSecret,
	})
	must.ErrorContains(badErr, "must use https")

	// Missing HMAC secret must be rejected so unsigned webhooks are never sent silently.
	_, noSecretErr := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{
		Mode:            ModeShadow,
		IntelWebhookURL: hookSrv.URL,
	})
	must.ErrorContains(noSecretErr, "EXTPROC_INTEL_WEBHOOK_SECRET")

	router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		IntelWebhookURL:    hookSrv.URL,
		IntelWebhookSecret: hookSecret,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	srv := router.servers[0]

	// 1. Cross-origin embed on /.env must NEVER enter attacker intel.
	srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"sec-fetch-site":           "cross-site",
		"sec-fetch-mode":           "no-cors",
		"sec-fetch-dest":           "image",
	}, true)

	// 2. Single direct /.env hit -> medium confidence (IPv6).
	srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "2001:db8::99",
		"user-agent":               "curl/8.7.1",
	}, true)

	// 3. Direct interactive cloud trap hit -> immediate high confidence (IPv4) + webhook delivery.
	srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"user-agent":               "python-httpx/0.28.0",
		"cookie":                   "sid=att-cloud",
	}, true)

	snapAll := router.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true})
	is.Equal(2, snapAll.TotalRecords, "cross-origin hit must be excluded")
	is.Equal(1, snapAll.HighCount)
	is.Equal(1, snapAll.MediumCount)

	snapHigh := router.AttackerIntelSnapshot(AttackerIntelQuery{MinConfidence: "high", IncludeRawIP: true})
	must.Equal(1, snapHigh.TotalRecords)
	is.Equal("198.51.100.88", snapHigh.Records[0].IP)
	is.Equal("198.51.100.88/32", snapHigh.Records[0].CIDR)

	snapHashed := router.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: false})
	must.Equal(2, snapHashed.TotalRecords)
	is.Empty(snapHashed.Records[0].IP)
	is.NotEmpty(snapHashed.Records[0].IPHash)

	// Verify all 7 export formats render valid output.
	for _, tc := range []struct {
		format string
		expect []string
	}{
		{"json", []string{`"total_records": 2`, `"198.51.100.88"`}},
		{"txt", []string{"198.51.100.88/32\n", "2001:db8::99/128\n"}},
		{"cloudflare", []string{`"filter_expression"`, `ip.src in {`, `"198.51.100.88"`}},
		{"aws-waf", []string{`"IPV4"`, `"198.51.100.88/32"`, `"IPV6"`, `"2001:db8::99/128"`}},
		{"envoy-rbac", []string{`"action": "DENY"`, `"address_prefix": "198.51.100.88"`, `"prefix_len": 128`}},
		{"crowdsec", []string{`"type": "ban"`, `"scope": "ip"`, `"value": "198.51.100.88"`}},
		{"stix", []string{`"type": "bundle"`, `[ipv4-addr:value = '198.51.100.88']`, `[ipv6-addr:value = '2001:db8::99']`}},
	} {
		ct, body, ferr := FormatAttackerIntel(snapAll, tc.format)
		must.NoError(ferr, "format=%s", tc.format)
		is.NotEmpty(ct)
		for _, want := range tc.expect {
			is.Contains(string(body), want, "format=%s", tc.format)
		}
	}
	_, _, badFmtErr := FormatAttackerIntel(snapAll, "bogus")
	must.ErrorContains(badFmtErr, "unsupported intel export format")

	// Verify HMAC-signed async webhook delivered the high-confidence hit.
	must.Eventually(func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(hookPayloads) == 1
	}, 3*time.Second, 20*time.Millisecond)

	mu.Lock()
	gotBody := hookPayloads[0]
	gotSig := hookSigs[0]
	gotSigV2 := hookSigsV2[0]
	gotTS := hookTS[0]
	gotID := hookIDs[0]
	mu.Unlock()
	is.NotEmpty(gotTS)
	is.Len(gotID, 36)
	macV1 := hmac.New(sha256.New, []byte(hookSecret))
	_, _ = macV1.Write(gotBody)
	is.Equal("sha256="+hex.EncodeToString(macV1.Sum(nil)), gotSig)
	macV2 := hmac.New(sha256.New, []byte(hookSecret))
	_, _ = macV2.Write([]byte(gotTS + "." + gotID + "."))
	_, _ = macV2.Write(gotBody)
	is.Equal("sha256="+hex.EncodeToString(macV2.Sum(nil)), gotSigV2)
	var hookEvent map[string]any
	must.NoError(json.Unmarshal(gotBody, &hookEvent))
	is.Equal("attacker_intel_confirmed", hookEvent["event"])

	// Verify Prometheus metrics expose sightings, entries, mirror drops, corrupt reads, and webhook outcomes.
	must.Eventually(func() bool {
		return strings.Contains(router.PrometheusMetrics(), `extproc_storage_events_total{kind="sent",policy="intel-export-test",subsystem="intel_webhook"} 1`)
	}, 2*time.Second, 10*time.Millisecond)
	scrape := router.PrometheusMetrics()
	is.Contains(scrape, `extproc_signals_total{policy="intel-export-test",signal="attacker_intel_medium"} 1`)
	is.Contains(scrape, `extproc_signals_total{policy="intel-export-test",signal="attacker_intel_high"} 1`)
	is.Contains(scrape, `extproc_state_entries{policy="intel-export-test",store="attacker_intel"} 2`)
	is.Contains(scrape, `extproc_storage_events_total{kind="intel",policy="intel-export-test",subsystem="mirror_drop"} 0`)
	is.Contains(scrape, `extproc_storage_events_total{kind="corrupt_read",policy="intel-export-test",subsystem="intel"} 0`)
	is.Contains(scrape, `extproc_storage_events_total{kind="dropped",policy="intel-export-test",subsystem="intel_webhook"} 0`)
	is.Contains(scrape, `extproc_storage_events_total{kind="deduped",policy="intel-export-test",subsystem="intel_webhook"} 0`)
	is.Contains(scrape, `extproc_storage_events_total{kind="contended",policy="intel-export-test",subsystem="intel_webhook"} 0`)

	// ModeObserve must never record attacker intel or trigger webhooks.
	obsRouter, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	must.NoError(err)
	t.Cleanup(func() { _ = obsRouter.Close() })
	obsRouter.servers[0].EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.99",
	}, true)
	is.Zero(obsRouter.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true}).TotalRecords)

	// Tampered subnet CIDR must be rejected by enforcement formatters.
	tampered := AttackerIntelSnapshot{
		GeneratedAt: time.Now().UTC(),
		Records: []AttackerIntelRecord{{
			IP:         "198.51.100.1",
			CIDR:       "198.51.100.0/24",
			Confidence: "high",
			ExpiresAt:  time.Now().UTC().Add(time.Hour),
		}},
	}
	_, _, tamperedErr := FormatAttackerIntel(tampered, "aws-waf")
	must.ErrorContains(tamperedErr, "does not match host ip")

	// Scoped IPv6 zone addresses must be rejected before rule formatting.
	zoned := AttackerIntelSnapshot{
		GeneratedAt: time.Now().UTC(),
		Records: []AttackerIntelRecord{{
			IP:         "fe80::1%eth0",
			Confidence: "high",
			ExpiresAt:  time.Now().UTC().Add(time.Hour),
		}},
	}
	_, _, zoneErr := FormatAttackerIntel(zoned, "cloudflare")
	must.ErrorContains(zoneErr, "invalid or non-public intel ip")

	// Non-public / internal IPs (loopback, RFC1918/ULA private, link-local, CGNAT, unspecified,
	// multicast, NAT64) must NEVER enter attacker intel or appear in WAF/Envoy DENY exports.
	for _, internalIP := range []string{
		"127.0.0.1",
		"::1",
		"10.0.0.5",
		"172.16.1.2",
		"192.168.1.10",
		"fc00::1",
		"169.254.169.254",
		"fe80::1",
		"100.64.1.1",
		"192.0.0.1",
		"192.88.99.1",
		"0.0.0.0",
		"0.1.2.3",
		"224.0.0.1",
		"ff02::1",
		"::192.0.2.1",
		"fec0::1",
		"64:ff9b::10.0.0.1",
	} {
		srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
			"x-envoy-external-address": internalIP,
		}, true)
		_, _, exportErr := FormatAttackerIntel(AttackerIntelSnapshot{
			GeneratedAt: time.Now().UTC(),
			Records: []AttackerIntelRecord{{
				IP:         internalIP,
				Confidence: "high",
				ExpiresAt:  time.Now().UTC().Add(time.Hour),
			}},
		}, "envoy-rbac")
		must.ErrorContains(exportErr, "invalid or non-public intel ip", "expected rejection for %s", internalIP)
	}
	is.Equal(2, router.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true}).TotalRecords, "internal/non-public IPs must not be recorded")

	// STIX 2.1 export omits "labels" when Reasons is nil/empty instead of emitting "labels": null.
	_, stixNoLabels, stixErr := FormatAttackerIntel(AttackerIntelSnapshot{
		GeneratedAt: time.Now().UTC(),
		Records: []AttackerIntelRecord{{
			IP:         "198.51.100.77",
			Policy:     "intel-export-test",
			Confidence: "high",
			ExpiresAt:  time.Now().UTC().Add(time.Hour),
		}},
	}, "stix")
	must.NoError(stixErr)
	is.NotContains(string(stixNoLabels), `"labels"`)
}

func TestAttackerIntelWebhookRetriesAfterFailureAndBlocksMetadataIPs(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Verify dial-time webhook IP guard blocks link-local/metadata/transition ranges while allowing
	// internal RFC1918 receivers and explicit loopback endpoints.
	for _, blocked := range []string{
		"169.254.169.254",
		"fe80::1",
		"0.1.2.3",
		"100.100.100.200",
		"fd00:ec2::254",
		"64:ff9b::169.254.169.254",
		"64:ff9b::169.254.169.254%eth0",
		"64:ff9b:1::1",
		"2002:a9fe:a9fe::1",
		"2001::1",
	} {
		is.True(isBlockedWebhookIP(netip.MustParseAddr(blocked), false), "expected blocked: %s", blocked)
		is.True(isBlockedWebhookIP(netip.MustParseAddr(blocked), true), "expected blocked even on loopback: %s", blocked)
	}
	is.True(isBlockedWebhookIP(netip.MustParseAddr("127.0.0.1"), false), "non-loopback host must block loopback DNS rebind")
	is.False(isBlockedWebhookIP(netip.MustParseAddr("127.0.0.1"), true), "explicit loopback host allows 127.0.0.1")
	is.False(isBlockedWebhookIP(netip.MustParseAddr("10.0.0.5"), false), "internal HTTPS SIEM receiver allowed")

	var (
		attempts     atomic.Int32
		idMu         sync.Mutex
		retryHookIDs []string
	)
	flakyHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idMu.Lock()
		retryHookIDs = append(retryHookIDs, r.Header.Get("X-Chicane-Delivery-ID"))
		idMu.Unlock()
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(flakyHook.Close)

	polPath := filepath.Join(t.TempDir(), "policy.yaml")
	polYAML := `
name: intel-retry-test
hosts: [retry.example.test]
session:
  cookie_name: sid
  hash_salt: "intel-retry-shared-salt-0123456789"
decoys:
  - id: cloud-trap
    type: synthetic_cloud_trap
    paths: [/internal/sts/credentials]
`
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))
	pol, err := LoadPolicy(polPath)
	must.NoError(err)

	router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		IntelWebhookURL:    flakyHook.URL,
		IntelWebhookSecret: "retry-webhook-hmac-secret-32bytes",
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	srv := router.servers[0]
	srv.attackerIntel.retryBackoff = 25 * time.Millisecond

	// First hit triggers webhook delivery that returns HTTP 500 -> counted as dropped.
	srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
		"x-envoy-external-address": "198.51.100.123",
	}, true)
	must.Eventually(func() bool {
		return router.AttackerIntelSnapshot(AttackerIntelQuery{}).WebhookDrops == 1
	}, 2*time.Second, 10*time.Millisecond)

	// After retry backoff elapses, a subsequent hit from the same IP retries and succeeds (HTTP 202)
	// carrying the EXACT same X-Chicane-Delivery-ID so receivers can deduplicate retries idempotently.
	time.Sleep(40 * time.Millisecond)
	srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
		"x-envoy-external-address": "198.51.100.123",
	}, true)
	must.Eventually(func() bool {
		return router.AttackerIntelSnapshot(AttackerIntelQuery{}).WebhookSent == 1
	}, 2*time.Second, 10*time.Millisecond)
	is.Equal(int32(2), attempts.Load())
	idMu.Lock()
	must.Len(retryHookIDs, 2)
	is.Len(retryHookIDs[0], 36)
	is.Equal(retryHookIDs[0], retryHookIDs[1], "retry of the same intel event must preserve X-Chicane-Delivery-ID")
	idMu.Unlock()
}

func TestAttackerIntelAEADSealOpenAndRecordMerge(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Verify AEAD encryption hides raw IP/UA and binds ciphertext to policy+ipHash AAD.
	salt := []byte("unit-test-shared-policy-salt-0123456789")
	is.Nil(newValkeyIntelMirror(&RedisMirror{}, "p:test:", salt, nil), "disabled RedisMirror must return nil valkeyIntelMirror")
	aead, err := newIntelAEAD(salt)
	must.NoError(err)
	mirrorForCrypto := &valkeyIntelMirror{prefix: "p:test:", aead: aead}

	rec := AttackerIntelRecord{
		IP:         "198.51.100.55",
		CIDR:       "198.51.100.55/32",
		IPHash:     "deadbeef01234567",
		Policy:     "test-pol",
		Confidence: intelConfidenceMedium,
		HitCount:   1,
		Reasons:    []string{"decoy:dotenv"},
		UserAgents: []string{"probe-alpha/1.0"},
		FirstSeen:  time.Now().UTC().Add(-2 * time.Minute),
		LastSeen:   time.Now().UTC().Add(-time.Minute),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	sealed, err := mirrorForCrypto.seal(rec)
	must.NoError(err)
	is.NotContains(string(sealed), rec.IP, "AEAD ciphertext must not contain plaintext IP")
	is.NotContains(string(sealed), "probe-alpha/1.0", "AEAD ciphertext must not contain plaintext UA")
	opened, ok := mirrorForCrypto.open(rec.IPHash, sealed)
	must.True(ok)
	is.Equal(rec.IP, opened.IP)
	is.Equal(rec.Reasons, opened.Reasons)
	_, swappedOK := mirrorForCrypto.open("otherhash9999999", sealed)
	is.False(swappedOK, "swapped ipHash AAD must fail AEAD authentication")
	remote := AttackerIntelRecord{
		IP:         "198.51.100.55",
		CIDR:       "198.51.100.55/32",
		IPHash:     "deadbeef01234567",
		Policy:     "test-pol",
		Confidence: intelConfidenceMedium,
		HitCount:   2,
		Reasons:    []string{"decoy:dotenv", "synthetic_cloud_trap:sts"},
		UserAgents: []string{"probe-beta/2.0"},
		ActorClass: string(ActorAIAgent),
		FirstSeen:  rec.FirstSeen.Add(-time.Minute),
		LastSeen:   time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(2 * time.Hour),
	}
	merged := mergeIntelRecords(rec, remote)
	is.Equal(int64(2), merged.HitCount, "uses max(local, remote) without double-counting in-flight deltas")
	is.Equal(intelConfidenceHigh, merged.Confidence, "combined hit count >= 2 promotes confidence to high")
	is.Equal([]string{"decoy:dotenv", "synthetic_cloud_trap:sts"}, merged.Reasons)
	is.Equal([]string{"probe-alpha/1.0", "probe-beta/2.0"}, merged.UserAgents)
	is.Equal(string(ActorAIAgent), merged.ActorClass)
	is.Equal(remote.FirstSeen, merged.FirstSeen)
	is.Equal(remote.LastSeen, merged.LastSeen)
	is.Equal(remote.ExpiresAt, merged.ExpiresAt)

	// Incomplete snapshots are allowed for diagnostic JSON but refused for WAF enforcement exports.
	incSnap := AttackerIntelSnapshot{
		GeneratedAt: time.Now().UTC(),
		Incomplete:  true,
		Records:     []AttackerIntelRecord{merged},
	}
	_, incJSON, incJSONErr := FormatAttackerIntel(incSnap, "json")
	must.NoError(incJSONErr)
	is.Contains(string(incJSON), `"incomplete": true`)
	_, _, incWAFErr := FormatAttackerIntel(incSnap, "cloudflare")
	must.ErrorIs(incWAFErr, ErrIntelSnapshotIncomplete)

	// Verify RFC 4122 v4 webhook delivery ID format and uniqueness.
	id1 := generateWebhookDeliveryID()
	id2 := generateWebhookDeliveryID()
	must.Len(id1, 36)
	is.NotEqual(id1, id2)
	is.Equal(byte('4'), id1[14])
}
