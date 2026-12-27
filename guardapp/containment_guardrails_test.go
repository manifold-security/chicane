package guardapp

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExportIntelCircuitBreakersAndNewFormats(t *testing.T) {
	now := time.Now().UTC()
	snap := processor.AttackerIntelSnapshot{
		GeneratedAt:  now,
		TotalRecords: 2,
		HighCount:    2,
		Records: []processor.AttackerIntelRecord{
			{
				Policy:     "app",
				IP:         "198.51.100.11",
				CIDR:       "198.51.100.11/32",
				Confidence: "high",
				HitCount:   2,
				Reasons:    []string{"canary_hit:env"},
				FirstSeen:  now.Add(-time.Minute),
				LastSeen:   now,
				ExpiresAt:  now.Add(10 * time.Minute),
			},
			{
				Policy:     "app",
				IP:         "198.51.100.12",
				CIDR:       "198.51.100.12/32",
				Confidence: "high",
				HitCount:   2,
				Reasons:    []string{"canary_hit:env"},
				FirstSeen:  now.Add(-time.Minute),
				LastSeen:   now,
				ExpiresAt:  now.Add(10 * time.Minute),
			},
		},
	}
	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	snapFile := filepath.Join(t.TempDir(), "intel.json")
	require.NoError(t, os.WriteFile(snapFile, raw, 0o600))

	// --max-new 1 trips fail-closed when 2 records exist.
	var out bytes.Buffer
	cmdTrip := &exportIntelCmd{
		FromFile:      snapFile,
		Format:        "nftables",
		MinConfidence: "high",
		MaxNew:        1,
	}
	err = cmdTrip.Run(&Options{Stdout: &out})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "circuit breaker")

	// --allow filters one IP out, bringing total to 1 <= --max-new 1, and --ttl 900 sets timeout.
	out.Reset()
	cmdOK := &exportIntelCmd{
		FromFile:      snapFile,
		Format:        "nftables",
		MinConfidence: "high",
		Allow:         []string{"198.51.100.12/32"},
		MaxNew:        1,
		TTL:           900,
	}
	require.NoError(t, cmdOK.Run(&Options{Stdout: &out}))
	assert.Contains(t, out.String(), "198.51.100.11 timeout")
	assert.NotContains(t, out.String(), "198.51.100.12")

	// --ttl is rejected for static enforcement formats that cannot enforce per-entry expiry.
	for _, staticFmt := range []string{"nginx-geo", "haproxy", "txt", "envoy-rbac", "cloudflare", "aws-waf"} {
		out.Reset()
		err = (&exportIntelCmd{
			FromFile:      snapFile,
			Format:        staticFmt,
			MinConfidence: "high",
			TTL:           600,
		}).Run(&Options{Stdout: &out})
		require.Error(t, err, "expected --ttl rejection for %s", staticFmt)
		assert.Contains(t, err.Error(), "--ttl is not supported")
	}

	// --allow combined with --hash-only is rejected explicitly.
	out.Reset()
	err = (&exportIntelCmd{
		FromFile:      snapFile,
		Format:        "json",
		MinConfidence: "high",
		Allow:         []string{"198.51.100.12/32"},
		HashOnly:      true,
	}).Run(&Options{Stdout: &out})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--allow cannot be combined with --hash-only")

	// Live mode: needsLocalPostFilter overrides include_raw_ip=false in --admin-url for non-JSON formats.
	t.Setenv("EXTPROC_ADMIN_TOKEN", "live-export-token")
	var gotIncludeRawIP string
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotIncludeRawIP = r.URL.Query().Get("include_raw_ip")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer liveSrv.Close()

	out.Reset()
	err = (&exportIntelCmd{
		AdminURL:      liveSrv.URL + "/?include_raw_ip=false",
		Format:        "nftables",
		MinConfidence: "high",
		Allow:         []string{"198.51.100.12"},
	}).Run(&Options{Stdout: &out})
	require.NoError(t, err)
	assert.Equal(t, "true", gotIncludeRawIP)
	assert.Contains(t, out.String(), "198.51.100.11 timeout")
	assert.NotContains(t, out.String(), "198.51.100.12")

	// Live mode: nonempty snapshot with missing raw IP/CIDR errors instead of emitting empty deny list.
	redactedSnap := snap
	redactedSnap.Records = []processor.AttackerIntelRecord{{
		Policy:     "app",
		IPHash:     "0123456789abcdef01234567",
		Confidence: "high",
		HitCount:   2,
		ExpiresAt:  now.Add(10 * time.Minute),
	}}
	redactedRaw, err := json.Marshal(redactedSnap)
	require.NoError(t, err)
	redactedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(redactedRaw)
	}))
	defer redactedSrv.Close()

	out.Reset()
	err = (&exportIntelCmd{
		AdminURL:      redactedSrv.URL,
		Format:        "nftables",
		MinConfidence: "high",
		MaxNew:        10,
	}).Run(&Options{Stdout: &out})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no IP/CIDR address")

	// Live mode: --format json --allow with include_raw_ip=false in --admin-url is rejected explicitly.
	out.Reset()
	err = (&exportIntelCmd{
		AdminURL:      liveSrv.URL + "/?include_raw_ip=false",
		Format:        "json",
		MinConfidence: "high",
		Allow:         []string{"198.51.100.12"},
	}).Run(&Options{Stdout: &out})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "include_raw_ip=false")

	// Live mode: nil records array ({}) fails closed instead of overwriting output with empty list.
	nilRecsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer nilRecsSrv.Close()
	out.Reset()
	err = (&exportIntelCmd{
		AdminURL:      nilRecsSrv.URL,
		Format:        "nftables",
		MinConfidence: "high",
		MaxNew:        10,
	}).Run(&Options{Stdout: &out})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expected a JSON records array")
}

func TestAdminDecisionsAllowlistAndMaxBatchGuardrails(t *testing.T) {
	t.Setenv("EXTPROC_ADMIN_TOKEN", "test-admin-secret-token")
	t.Setenv("EXTPROC_DECISION_ALLOWLIST_CIDRS", "203.0.113.0/24,2001:db8:cafe::/48")
	t.Setenv("EXTPROC_DECISION_MAX_BATCH", "2")

	pol := &processor.PolicySubset{
		Name: "admin-guardrails",
		Decoys: []processor.DecoySpec{
			{ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "X=1\n"},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	var ready atomic.Bool
	ready.Store(true)
	adminLis, adminSrv, _, _, err := newAdminAndHealthServers(&config.Config{AdminAddr: "127.0.0.1:0"}, router, &ready, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer func() { _ = adminLis.Close() }()

	// Exceeding EXTPROC_DECISION_MAX_BATCH fails closed with 400.
	batchReq := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", strings.NewReader(`{"decisions":[{"ip":"198.51.100.1","action":"shadow","ttl_seconds":300},{"ip":"198.51.100.2","action":"shadow","ttl_seconds":300},{"ip":"198.51.100.3","action":"shadow","ttl_seconds":300}]}`))
	batchReq.Header.Set("Authorization", "Bearer test-admin-secret-token")
	batchRec := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(batchRec, batchReq)
	assert.Equal(t, http.StatusBadRequest, batchRec.Code)
	assert.Contains(t, batchRec.Body.String(), "invalid_batch")

	// Decisions matching EXTPROC_DECISION_ALLOWLIST_CIDRS fail closed with 400 for bare IPs and /32, /128, IPv4-in-IPv6 CIDRs.
	for _, blockedInput := range []string{
		"203.0.113.44",
		"203.0.113.44/32",
		"::ffff:203.0.113.44/128",
		"2001:db8:cafe::1/128",
	} {
		allowReq := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", strings.NewReader(`{"decisions":[{"ip":"`+blockedInput+`","action":"shadow","ttl_seconds":300}]}`))
		allowReq.Header.Set("Authorization", "Bearer test-admin-secret-token")
		allowRec := httptest.NewRecorder()
		adminSrv.Handler.ServeHTTP(allowRec, allowReq)
		assert.Equal(t, http.StatusBadRequest, allowRec.Code, blockedInput)
		assert.Contains(t, allowRec.Body.String(), "allowlisted_ip", blockedInput)
	}

	// Zoned IPv6 literal and comma-only EXTPROC_DECISION_ALLOWLIST_CIDRS fail closed as invalid server config.
	for _, badAllow := range []string{"fe80::1%eth0", ","} {
		t.Setenv("EXTPROC_DECISION_ALLOWLIST_CIDRS", badAllow)
		badReq := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", strings.NewReader(`{"decisions":[{"ip":"198.51.100.9","action":"shadow","ttl_seconds":300}]}`))
		badReq.Header.Set("Authorization", "Bearer test-admin-secret-token")
		badRec := httptest.NewRecorder()
		adminSrv.Handler.ServeHTTP(badRec, badReq)
		assert.Equal(t, http.StatusInternalServerError, badRec.Code, badAllow)
		assert.Contains(t, badRec.Body.String(), "invalid_server_config", badAllow)
	}

	// IPv4-mapped IPv6 supernet (::fffe:0:0/95) blocks IPv4 decisions.
	t.Setenv("EXTPROC_DECISION_ALLOWLIST_CIDRS", "::fffe:0:0/95")
	superReq := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", strings.NewReader(`{"decisions":[{"ip":"198.51.100.9","action":"shadow","ttl_seconds":300}]}`))
	superReq.Header.Set("Authorization", "Bearer test-admin-secret-token")
	superRec := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(superRec, superReq)
	assert.Equal(t, http.StatusBadRequest, superRec.Code)
	assert.Contains(t, superRec.Body.String(), "allowlisted_ip")
}

func TestVerifyCutoffChecksForgedXFF(t *testing.T) {
	polPath := filepath.Join("..", "policies", "artex_decoy_vhost_example.yaml")
	var out bytes.Buffer
	cmd := &verifyCutoffCmd{
		Policy:          polPath,
		JSON:            true,
		OriginProbePath: "/api/sc26-origin-probe",
	}
	require.NoError(t, cmd.Run(&Options{Stdout: &out}))
	var rep CutoffEvidenceReport
	require.NoError(t, json.Unmarshal(out.Bytes(), &rep))
	assert.True(t, rep.Passed)
	assert.True(t, rep.Shadow.ForgedXFFTested)
	assert.True(t, rep.Shadow.ForgedXFFRejected)
	// Decoy vhost policies must also evaluate and report the forged-XFF check in Checks.
	assert.Contains(t, strings.Join(rep.Checks, "\n"), "forged X-Forwarded-For")
}
