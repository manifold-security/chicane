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
}

func TestAdminDecisionsAllowlistAndMaxBatchGuardrails(t *testing.T) {
	t.Setenv("EXTPROC_ADMIN_TOKEN", "test-admin-secret-token")
	t.Setenv("EXTPROC_DECISION_ALLOWLIST_CIDRS", "203.0.113.0/24")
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
	batchReq := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", strings.NewReader(`{"decisions":[{"ip":"198.51.100.1","action":"block","ttl_seconds":300},{"ip":"198.51.100.2","action":"block","ttl_seconds":300},{"ip":"198.51.100.3","action":"block","ttl_seconds":300}]}`))
	batchReq.Header.Set("Authorization", "Bearer test-admin-secret-token")
	batchRec := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(batchRec, batchReq)
	assert.Equal(t, http.StatusBadRequest, batchRec.Code)
	assert.Contains(t, batchRec.Body.String(), "invalid_batch")

	// Decision matching EXTPROC_DECISION_ALLOWLIST_CIDRS fails closed with 400.
	allowReq := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", strings.NewReader(`{"decisions":[{"ip":"203.0.113.44","action":"block","ttl_seconds":300}]}`))
	allowReq.Header.Set("Authorization", "Bearer test-admin-secret-token")
	allowRec := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(allowRec, allowReq)
	assert.Equal(t, http.StatusBadRequest, allowRec.Code)
	assert.Contains(t, allowRec.Body.String(), "allowlisted_ip")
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
}
