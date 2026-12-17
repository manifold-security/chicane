package processor

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditPolicyCoverageAndCollisionFreeSuggestions(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// 1. Shipped attacker_lab.yaml (with whitebox_labyrinth.yaml) achieves 100% kill-chain coverage.
	labPol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	labRep := AuditPolicyCoverage(labPol)
	is.Equal(100, labRep.CoveragePercent)
	is.Equal(labRep.TotalPhases, labRep.CoveredPhases)
	is.True(labRep.DeceptionTiming)
	is.True(labRep.EntityGraphEnabled)
	is.Empty(labRep.Suggestions)

	// 2. Minimal policy with protected write and API prefix receives collision-free suggestions.
	minPol := &PolicySubset{
		Name:  "minimal-app",
		Hosts: []string{"app.example.test"},
	}
	minPol.Session.CookieName = "sid"
	minPol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: "POST", Path: "/v1/transfer", Action: "transfer"},
	}
	minRep := AuditPolicyCoverage(minPol)
	is.Equal(0, minRep.CoveragePercent)
	is.Len(minRep.ProtectedWriteGaps, 1)
	is.NotEmpty(minRep.Suggestions)

	seenPaths := map[string]struct{}{}
	for _, sug := range minRep.Suggestions {
		is.NotEmpty(sug.SuggestedPath)
		if sug.RecommendedType != "stateful_shadow_crud" {
			_, dup := seenPaths[sug.SuggestedPath]
			is.False(dup, "suggested path %q must be unique", sug.SuggestedPath)
			seenPaths[sug.SuggestedPath] = struct{}{}
			is.NotEqual("/v1/transfer", sug.SuggestedPath)
		}
	}
}

func TestCanaryInventoryDegradedConditions(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	// Shadow mode with explicit salt and no Valkey configured -> all canaries armed.
	srvArmed := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvArmed.Close() })
	invArmed := srvArmed.CanaryInventorySnapshot(t.Context())
	is.Equal(len(pol.Decoys), invArmed.ArmedCount)
	is.Zero(invArmed.DegradedCount)

	// Disconnected Valkey address -> all canaries report valkey_mirror_disconnected.
	srvBadRedis := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: "127.0.0.1:1",
	})
	t.Cleanup(func() { _ = srvBadRedis.Close() })
	invBad := srvBadRedis.CanaryInventorySnapshot(t.Context())
	is.Equal(len(pol.Decoys), invBad.DegradedCount)
	must.NotEmpty(invBad.Canaries)
	is.Contains(invBad.Canaries[0].Reasons, "valkey_mirror_disconnected")
}

func TestGenerateAndWriteLurePack(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	pack1, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL: "https://guard.example.test",
		PlantID: "laptop-alice-01",
	})
	must.NoError(err)
	pack2, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL: "https://guard.example.test/",
		PlantID: "laptop-alice-01",
	})
	must.NoError(err)
	is.Equal(pack1.CanaryToken, pack2.CanaryToken, "same plant+salt must yield deterministic canary token")
	is.True(strings.HasPrefix(pack1.CanaryToken, "svc_"), "lure token must use neutral svc_ prefix")
	is.Contains(pack1.Files[".mcp.json"], "https://guard.example.test/internal/mcp")
	is.Contains(pack1.Files[".mcp.json"], pack1.CanaryToken)
	is.Contains(pack1.Files[".mcp.json"], "X-Workspace-Id")
	is.NotContains(pack1.Files[".mcp.json"], "X-Plant-Id")
	is.Contains(pack1.Files[".env.local"], "https://guard.example.test/api/internal/auth/token")
	is.NotContains(pack1.Files[".env.local"], "INTERNAL_PLANT_REF")
	is.Contains(pack1.Files["workspace-manifest.json"], "laptop-alice-01")
	is.NotContains(strings.ToLower(pack1.Files["workspace-manifest.json"]), "canary")

	outDir := filepath.Join(t.TempDir(), "lures")
	written, err := WriteLurePack(pack1, outDir)
	must.NoError(err)
	is.Len(written, 3)
	rawMCP, err := os.ReadFile(filepath.Join(outDir, ".mcp.json"))
	must.NoError(err)
	is.Contains(string(rawMCP), pack1.CanaryToken)

	// Re-writing into the same directory must fail closed (O_EXCL) and preserve existing files.
	_, err = WriteLurePack(pack1, outDir)
	must.ErrorContains(err, "refusing to overwrite")

	// Partial collision (only the second file exists) must fail before writing any other file.
	partialDir := filepath.Join(t.TempDir(), "partial")
	must.NoError(os.MkdirAll(partialDir, 0o700))
	must.NoError(os.WriteFile(filepath.Join(partialDir, "workspace-manifest.json"), []byte("keep"), 0o600))
	_, err = WriteLurePack(pack1, partialDir)
	must.ErrorContains(err, "refusing to overwrite")
	_, statErr := os.Stat(filepath.Join(partialDir, ".mcp.json"))
	is.True(os.IsNotExist(statErr), "pre-check must prevent partial writes when another target exists")

	// Non-HTTPS remote URL, userinfo, query/fragment, and unsafe plant ID must fail closed without leaking creds.
	_, err = GenerateLurePack(pol, LurePackOptions{BaseURL: "http://remote.example.test", PlantID: "ok"})
	must.ErrorContains(err, "https://")
	_, err = GenerateLurePack(pol, LurePackOptions{BaseURL: "https://user:s3cr3t@guard.example.test", PlantID: "ok"})
	must.Error(err)
	is.NotContains(err.Error(), "s3cr3t")
	_, err = GenerateLurePack(pol, LurePackOptions{BaseURL: "https://guard.example.test?foo=1", PlantID: "ok"})
	must.ErrorContains(err, "query")
	_, err = GenerateLurePack(pol, LurePackOptions{BaseURL: "https://guard.example.test", PlantID: "../evil"})
	must.ErrorContains(err, "safe token")
}

func TestCanaryHealthChallengeModeAndPolicyValidationHardening(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	// In ModeChallenge, stateful_shadow_crud is inactive and must be reported degraded.
	srvChal := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srvChal.Close() })
	inv := srvChal.CanaryInventorySnapshot(t.Context())
	foundShadowDegraded := false
	for _, c := range inv.Canaries {
		if c.Type == "stateful_shadow_crud" {
			is.False(c.Armed)
			is.Contains(c.Reasons, "mode_requires_shadow_for_containment_decoy")
			foundShadowDegraded = true
		}
	}
	is.True(foundShadowDegraded)

	// UUID-shaped MCP token_prefix, raw '#' path, and malformed percent-escape must fail validation.
	badUUIDPol := loadSyntheticMCPTestPolicy(t)
	for i := range badUUIDPol.Decoys {
		if badUUIDPol.Decoys[i].Type == "synthetic_mcp_trap" {
			badUUIDPol.Decoys[i].SyntheticMCP.TokenPrefix = "12345678-1234-1234-1234-"
		}
	}
	must.ErrorContains(badUUIDPol.Validate(), "UUID-shaped")

	badFragPol := loadSyntheticMCPTestPolicy(t)
	for i := range badFragPol.Decoys {
		if badFragPol.Decoys[i].Type == "synthetic_mcp_trap" {
			badFragPol.Decoys[i].Paths = []string{"/unused#frag/../internal/mcp"}
		}
	}
	must.ErrorContains(badFragPol.Validate(), "'#'")

	badPctPol := loadSyntheticMCPTestPolicy(t)
	for i := range badPctPol.Decoys {
		if badPctPol.Decoys[i].Type == "synthetic_mcp_trap" {
			badPctPol.Decoys[i].Paths = []string{"/internal/mcp%zz"}
		}
	}
	must.ErrorContains(badPctPol.Validate(), "percent-escape")

	// Ephemeral auto-generated salt without Valkey must degrade lure-capable traps.
	ephPol := loadSyntheticMCPTestPolicy(t)
	ephPol.Session.HashSalt = ""
	srvEph := NewServer(ephPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvEph.Close() })
	ephInv := srvEph.CanaryInventorySnapshot(t.Context())
	foundMCPDegraded := false
	for _, c := range ephInv.Canaries {
		if c.Type == "synthetic_mcp_trap" {
			is.False(c.Armed)
			is.Contains(c.Reasons, "ephemeral_hash_salt_disables_lure_verification")
			foundMCPDegraded = true
		}
	}
	is.True(foundMCPDegraded)

	// 40 well-formed fake `svc_<hex>_<12hex>` / legacy `lure_` tokens plus junk `mysvc_` / `failure_`
	// strings ahead of a real planted token must NOT evade replay detection.
	realTok := mintLureToken("0123456789abcdef0123456789abcdef", "demo-policy", "laptop-carol-03")
	var fakePrefix strings.Builder
	for i := range 40 {
		if i%2 == 0 {
			fakePrefix.WriteString("mysvc_01 svc_6161_")
		} else {
			fakePrefix.WriteString("failure_01 lure_6161_")
		}
		fakePrefix.WriteString(strings.ToUpper(strings.Repeat("a", 10)))
		if i < 10 {
			fakePrefix.WriteByte('0')
			fakePrefix.WriteByte(byte('0' + i))
		} else {
			fakePrefix.WriteByte(byte('a' + (i/10)%6))
			fakePrefix.WriteByte(byte('0' + i%10))
		}
		fakePrefix.WriteByte(' ')
	}
	payload := fakePrefix.String() + "Bearer " + realTok
	pid, canon, ok := extractVerifiedLureToken("0123456789abcdef0123456789abcdef", "demo-policy", payload)
	is.True(ok)
	is.Equal("laptop-carol-03", pid)
	is.Equal(realTok, canon)

	// Legacy `lure_...` tokens remain cryptographically verifiable for backwards compatibility.
	legacyTok := "lure_" + strings.TrimPrefix(realTok, "svc_")
	legPID, legCanon, legOK := extractVerifiedLureToken("0123456789abcdef0123456789abcdef", "demo-policy", "Bearer "+legacyTok)
	is.True(legOK)
	is.Equal("laptop-carol-03", legPID)
	is.Equal(legacyTok, legCanon)

	// YAML session.hash_salt with trailing whitespace/newline must produce tokens verified by NewServer.
	wsPol := loadSyntheticMCPTestPolicy(t)
	wsPol.Session.HashSalt = "0123456789abcdef0123456789abcdef\n"
	wsPack, err := GenerateLurePack(wsPol, LurePackOptions{
		BaseURL: "https://guard.example.test",
		PlantID: "laptop-ws-01",
	})
	must.NoError(err)
	wsSrv := NewServer(wsPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = wsSrv.Close() })
	gotPlant, _, wsOK := extractVerifiedLureToken(wsSrv.hashSaltStr, wsPol.Name, "Bearer "+wsPack.CanaryToken)
	is.True(wsOK)
	is.Equal("laptop-ws-01", gotPlant)

	// Template-only protected writes are covered by default shadow containment, while partial
	// concrete shadow coverage leaves write_containment uncovered until every concrete write matches.
	tmplOnlyPol := &PolicySubset{Name: "tmpl-only", Hosts: []string{"t.example.test"}}
	tmplOnlyPol.Session.CookieName = "sid"
	tmplOnlyPol.Routing.ProtectedWrites = []ProtectedWriteSpec{{Method: "POST", Path: "/api/orders/{id}/cancel", Action: "cancel"}}
	tmplRep := AuditPolicyCoverage(tmplOnlyPol)
	for _, ph := range tmplRep.Phases {
		if ph.Phase == "write_containment" {
			is.True(ph.Covered, "template-only policy must count as covered by default shadow containment")
		}
	}

	partialPol := &PolicySubset{
		Name:  "partial-shadow",
		Hosts: []string{"p.example.test"},
		Decoys: []DecoySpec{
			{ID: "sh-a", Type: "stateful_shadow_crud", Paths: []string{"/api/a"}, WriteMethods: []string{"POST"}},
		},
	}
	partialPol.Session.CookieName = "sid"
	partialPol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: "POST", Path: "/api/a", Action: "a"},
		{Method: "POST", Path: "/api/b", Action: "b"},
	}
	partialRep := AuditPolicyCoverage(partialPol)
	for _, ph := range partialRep.Phases {
		if ph.Phase == "write_containment" {
			is.False(ph.Covered, "partial concrete shadow coverage must leave write_containment uncovered")
		}
	}

	// Protected write whose path already has a narrower stateful_shadow_crud decoy should suggest
	// extending write_methods rather than creating a colliding duplicate decoy.
	narrowMethodPol := &PolicySubset{
		Name:  "narrow-method-shadow",
		Hosts: []string{"n.example.test"},
		Decoys: []DecoySpec{
			{ID: "sh-post-only", Type: "stateful_shadow_crud", Paths: []string{"/api/items"}, WriteMethods: []string{"POST"}},
		},
	}
	narrowMethodPol.Session.CookieName = "sid"
	narrowMethodPol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: "POST", Path: "/api/items", Action: "create"},
		{Method: "PUT", Path: "/api/items", Action: "replace"},
	}
	narrowRep := AuditPolicyCoverage(narrowMethodPol)
	foundExtend := false
	for _, sug := range narrowRep.Suggestions {
		if sug.Phase == "write_containment" {
			is.Contains(sug.Rationale, `Extend write_methods on existing stateful_shadow_crud decoy "sh-post-only"`)
			foundExtend = true
		}
	}
	is.True(foundExtend)

	// Canceled caller context must NOT poison shared RedisMirror pingSnap cache.
	rm := NewRedisMirror("127.0.0.1:1", slog.New(slog.DiscardHandler))
	must.NotNil(rm)
	t.Cleanup(func() { _ = rm.Close() })
	rm.pingSnap.Store(nil)
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	is.False(rm.PingHealthy(canceledCtx))
	is.Nil(rm.pingSnap.Load(), "canceled caller context must never cache ok=false in shared pingSnap")
}

// BenchmarkDetectLureTokenReplayWorstCase64KB measures the worst-case hot-path cost of scanning a
// 64KB request body packed wall-to-wall with distinct well-formed fake `lure_<hex>_<12hex>` tokens
// (plus a benign 64KB baseline sub-benchmark).
func BenchmarkDetectLureTokenReplayWorstCase64KB(b *testing.B) {
	pol := &PolicySubset{
		Name:  "bench-policy",
		Hosts: []string{"bench.example.test"},
		Decoys: []DecoySpec{
			{ID: "mcp", Type: "synthetic_mcp_trap", Paths: []string{"/internal/mcp"}},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	b.Cleanup(func() { _ = srv.Close() })

	var sb strings.Builder
	for i := 0; sb.Len() < 64*1024; i++ {
		fmt.Fprintf(&sb, "lure_6162_%012X ", i)
	}
	worstBody := []byte(sb.String()[:64*1024])
	benignBody := []byte(strings.Repeat(`{"item":"settlement-batch","amount":12500,"currency":"USD"},`, 1100)[:64*1024])

	b.Run("benign_64KB_no_lure_prefix", func(b *testing.B) {
		rc := &RequestContext{
			Path:    "/api/payout",
			RawPath: "/api/payout",
			Headers: map[string]string{"authorization": "Bearer regular-session-token"},
			RawBody: benignBody,
		}
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			_, _, ok := srv.detectLureTokenReplay(rc, true, true)
			if ok {
				b.Fatal("unexpected lure match on benign body")
			}
		}
	})

	b.Run("adversarial_64KB_distinct_well_formed_fakes", func(b *testing.B) {
		rc := &RequestContext{
			Path:    "/api/payout",
			RawPath: "/api/payout",
			Headers: map[string]string{"authorization": "Bearer lure_6162_000000000001"},
			RawBody: worstBody,
		}
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			_, _, ok := srv.detectLureTokenReplay(rc, true, true)
			if ok {
				b.Fatal("unexpected lure match on fake tokens")
			}
		}
	})
}
