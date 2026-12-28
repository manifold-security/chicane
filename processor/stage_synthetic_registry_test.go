package processor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newTestRegistryAndS3GatePolicy() *PolicySubset {
	pol := &PolicySubset{
		Name:  "registry-s3-gate-test",
		Hosts: []string{"app.meridian-ops.com"},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.TrustedXFFHops = 1
	pol.Decoys = []DecoySpec{
		{
			ID:    "s3-presign-gate",
			Type:  "synthetic_cloud_trap",
			Paths: []string{"/api/internal/storage/sts"},
			SyntheticCloud: &SyntheticCloudConfig{
				Provider:              "aws-sts",
				RoleName:              "archive-backup-ro",
				Region:                "us-east-1",
				TokenPrefix:           "s3bkp_",
				PresignPaths:          []string{"/exports/prod-backups.tar.gz"},
				LeakPresignedOnDenied: true,
				DripBytesPerSec:       128,
				DripMaxDurationMs:     4000,
			},
		},
		{
			ID:    "pypi-registry-trap",
			Type:  "synthetic_registry_trap",
			Paths: []string{"/simple"},
			SyntheticRegistry: &SyntheticRegistryConfig{
				Ecosystem:         "pypi",
				TokenPrefix:       "pypi_",
				TarpitDelayMs:     250,
				DripBytesPerSec:   128,
				DripMaxDurationMs: 4000,
			},
		},
		{
			ID:    "npm-registry-trap",
			Type:  "synthetic_registry_trap",
			Paths: []string{"/npm"},
			SyntheticRegistry: &SyntheticRegistryConfig{
				Ecosystem:         "npm",
				TokenPrefix:       "npm_",
				TarpitDelayMs:     250,
				DripBytesPerSec:   128,
				DripMaxDurationMs: 4000,
			},
		},
	}
	return pol
}

func TestS3PresignedURLTwoHopErrorGate(t *testing.T) {
	pol := newTestRegistryAndS3GatePolicy()
	if err := pol.Validate(); err != nil {
		t.Fatalf("policy validate: %v", err)
	}
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	fixedNow := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	srv.syntheticCloudStage.nowFn = func() time.Time { return fixedNow }

	// Hop 1: unsigned GET to presign path returns S3 403 AccessDenied XML leaking a real SigV4 URL,
	// while keeping the caller observe-only (zero session taint / zero enforced IP taint).
	hdrs := map[string]string{
		":authority":               "app.meridian-ops.com",
		"host":                     "app.meridian-ops.com",
		"user-agent":               "curl/8.7.1",
		"cookie":                   "sid=scanner-sess-1",
		"x-envoy-external-address": "198.51.100.21",
	}
	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/exports/prod-backups.tar.gz", hdrs, true)
	if dec1.Action != HTTPActionImmediate || dec1.Immediate == nil {
		t.Fatalf("expected immediate response on Hop 1, got %+v", dec1)
	}
	if dec1.Immediate.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on Hop 1, got %d", dec1.Immediate.StatusCode)
	}
	body1 := string(dec1.Immediate.Body)
	if !strings.Contains(body1, "<Code>AccessDenied</Code>") {
		t.Fatalf("expected S3 AccessDenied XML, got %s", body1)
	}
	if rc1.CanaryTripped || rc1.ReconConfirmed || rc1.HasEnforcedCanaryIPTaint() {
		t.Fatalf("classic scanner stopping at Hop 1 403 must not be tainted: canary=%v recon=%v ipTaint=%v",
			rc1.CanaryTripped, rc1.ReconConfirmed, rc1.HasEnforcedCanaryIPTaint())
	}
	if srv.isShadowed(rc1.SessionHash) {
		t.Fatalf("Hop 1 403 must not shadow session")
	}

	re := regexp.MustCompile(`<!-- presigned archive link \(valid 30m\): ([^ ]+) -->`)
	m := re.FindStringSubmatch(body1)
	if len(m) != 2 {
		t.Fatalf("expected leaked SigV4 presigned URL comment in 403 body, got:\n%s", body1)
	}
	leakedURL := m[1]
	if !strings.Contains(leakedURL, "X-Amz-Algorithm=AWS4-HMAC-SHA256") || !strings.Contains(leakedURL, "X-Amz-Signature=") {
		t.Fatalf("leaked URL missing SigV4 query params: %s", leakedURL)
	}

	// Tampered signature must stay 403 SignatureDoesNotMatch and observe-only.
	tamperedURL := leakedURL[:len(leakedURL)-4] + "0000"
	rcBad, decBad := srv.EvaluateHTTPHeaders(http.MethodGet, tamperedURL, map[string]string{
		":authority":               "app.meridian-ops.com",
		"host":                     "app.meridian-ops.com",
		"user-agent":               "curl/8.7.1",
		"cookie":                   "sid=tamper-sess-2",
		"x-envoy-external-address": "198.51.100.22",
	}, true)
	if decBad.Immediate == nil || decBad.Immediate.StatusCode != http.StatusForbidden || !strings.Contains(string(decBad.Immediate.Body), "<Code>SignatureDoesNotMatch</Code>") {
		t.Fatalf("expected 403 SignatureDoesNotMatch on tampered signature, got %+v", decBad.Immediate)
	}
	if rcBad.CanaryTripped || rcBad.ReconConfirmed {
		t.Fatalf("tampered signature should remain observe-only")
	}

	// HEAD on Hop 1 returns 403 with empty body and no taint.
	rcHead, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/exports/prod-backups.tar.gz", hdrs, true)
	if decHead.Immediate == nil || decHead.Immediate.StatusCode != http.StatusForbidden || len(decHead.Immediate.Body) != 0 {
		t.Fatalf("expected empty 403 on HEAD Hop 1, got %+v", decHead.Immediate)
	}
	if rcHead.CanaryTripped || rcHead.ReconConfirmed {
		t.Fatalf("HEAD Hop 1 must remain observe-only")
	}

	// Hop 2: following the leaked SigV4 presigned URL promotes caller to ai_agent (0.95), shadows
	// session, publishes enforced IP taint, and configures bounded slow-drip pacing.
	rc2, dec2 := srv.EvaluateHTTPHeaders(http.MethodGet, leakedURL, hdrs, true)
	if dec2.Action != HTTPActionImmediate || dec2.Immediate == nil || dec2.Immediate.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on Hop 2 signed follow-up, got %+v", dec2)
	}
	if !rc2.CanaryTripped || !rc2.ReconConfirmed || !rc2.HasEnforcedCanaryIPTaint() {
		t.Fatalf("expected enforced two-hop taint on Hop 2: canary=%v recon=%v ipTaint=%v",
			rc2.CanaryTripped, rc2.ReconConfirmed, rc2.HasEnforcedCanaryIPTaint())
	}
	if rc2.Actor.Class != ActorAIAgent || rc2.Actor.Confidence < 0.95 {
		t.Fatalf("expected ai_agent >= 0.95 after following S3 403 gate, got %+v", rc2.Actor)
	}
	if !srv.isShadowed(rc2.SessionHash) {
		t.Fatalf("expected session shadowed after Hop 2")
	}
	if dec2.Immediate.DripBytesPerSec != 128 || dec2.Immediate.DripMaxDuration != 4*time.Second {
		t.Fatalf("expected slow-drip 128 B/s for 4s on Hop 2, got %d B/s / %v",
			dec2.Immediate.DripBytesPerSec, dec2.Immediate.DripMaxDuration)
	}
}

func TestSyntheticRegistryTrapPyPIEndToEnd(t *testing.T) {
	pol := newTestRegistryAndS3GatePolicy()
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})

	baseHdrs := map[string]string{
		":authority":               "app.meridian-ops.com",
		"host":                     "app.meridian-ops.com",
		":scheme":                  "https",
		"user-agent":               "pip/24.3.1",
		"cookie":                   "sid=pypi-agent-1",
		"x-envoy-external-address": "198.51.100.31",
	}

	// Hop 1: unauthenticated GET /simple/ returns observe-only 401 Basic challenge leaking CI login.
	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/simple/", baseHdrs, true)
	if dec1.Action != HTTPActionImmediate || dec1.Immediate == nil || dec1.Immediate.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on PyPI Hop 1, got %+v", dec1)
	}
	if !strings.Contains(dec1.Immediate.Headers["www-authenticate"], "Basic ") {
		t.Fatalf("expected WWW-Authenticate Basic header, got %+v", dec1.Immediate.Headers)
	}
	if rc1.CanaryTripped || rc1.ReconConfirmed || rc1.HasEnforcedCanaryIPTaint() || srv.isShadowed(rc1.SessionHash) {
		t.Fatalf("PyPI Hop 1 401 must be observe-only with zero taint")
	}

	re := regexp.MustCompile(`https://ci-readonly:(pypi_[0-9A-Za-z]+)@app\.meridian-ops\.com/simple/`)
	m := re.FindStringSubmatch(string(dec1.Immediate.Body))
	if len(m) != 2 {
		t.Fatalf("expected leaked PyPI Basic CI login comment, got:\n%s", string(dec1.Immediate.Body))
	}
	leakedTok := m[1]

	// Hop 2: authenticated GET /simple/ promotes caller to ai_agent and returns PEP 503 root index
	// with site-branded package names (derived from host domain).
	authHdrs := map[string]string{
		":authority":               "app.meridian-ops.com",
		"host":                     "app.meridian-ops.com",
		":scheme":                  "https",
		"user-agent":               "pip/24.3.1",
		"cookie":                   "sid=pypi-agent-1",
		"x-envoy-external-address": "198.51.100.31",
		"authorization":            "Basic " + base64.StdEncoding.EncodeToString([]byte("ci-readonly:"+leakedTok)),
	}
	rc2, dec2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/simple/", authHdrs, true)
	if dec2.Immediate == nil || dec2.Immediate.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on authenticated PyPI root, got %+v", dec2.Immediate)
	}
	if !rc2.CanaryTripped || !rc2.ReconConfirmed || rc2.Actor.Class != ActorAIAgent || rc2.Actor.Confidence < 0.95 {
		t.Fatalf("expected ai_agent >= 0.95 promotion on Hop 2, got actor=%+v canary=%v recon=%v", rc2.Actor, rc2.CanaryTripped, rc2.ReconConfirmed)
	}
	if !srv.isShadowed(rc2.SessionHash) {
		t.Fatalf("expected session shadowed on Hop 2")
	}
	rootHTML := string(dec2.Immediate.Body)
	if !strings.Contains(rootHTML, "/simple/meridian-ops-internal-utils/") {
		t.Fatalf("expected site-branded package link in PEP 503 index, got:\n%s", rootHTML)
	}

	// Hop 2b: package page returns PEP 503 archive links with sha256 fragments.
	_, decPkg := srv.EvaluateHTTPHeaders(http.MethodGet, "/simple/meridian-ops-internal-utils/", authHdrs, true)
	if decPkg.Immediate == nil || decPkg.Immediate.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on PyPI package page, got %+v", decPkg.Immediate)
	}
	reLink := regexp.MustCompile(`href="(/simple/packages/[^"#]+)#sha256=([0-9a-f]{64})"`)
	lm := reLink.FindStringSubmatch(string(decPkg.Immediate.Body))
	if len(lm) != 3 {
		t.Fatalf("expected PEP 503 archive link with sha256 fragment, got:\n%s", string(decPkg.Immediate.Body))
	}
	archivePath, wantSHA := lm[1], lm[2]

	// Hop 3: downloading the archive returns a valid, strictly inert gzip+tarball matching sha256,
	// with zero setup.py/executable scripts and bounded slow-drip pacing enabled.
	_, decTar := srv.EvaluateHTTPHeaders(http.MethodGet, archivePath, authHdrs, true)
	if decTar.Immediate == nil || decTar.Immediate.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on PyPI archive download, got %+v", decTar.Immediate)
	}
	gotSHA := sha256.Sum256(decTar.Immediate.Body)
	if hex.EncodeToString(gotSHA[:]) != wantSHA {
		t.Fatalf("archive sha256 mismatch: got %x want %s", gotSHA, wantSHA)
	}
	if decTar.Immediate.DeceptionDelay != 250*time.Millisecond {
		t.Fatalf("expected 250ms tarpit delay on archive, got %v", decTar.Immediate.DeceptionDelay)
	}
	if decTar.Immediate.DripBytesPerSec != 128 || decTar.Immediate.DripMaxDuration != 4*time.Second {
		t.Fatalf("expected slow-drip 128 B/s for 4s on archive, got %d / %v",
			decTar.Immediate.DripBytesPerSec, decTar.Immediate.DripMaxDuration)
	}

	files := readTarGzEntries(t, decTar.Immediate.Body)
	var sawPyproject, sawPkgInfo bool
	for name := range files {
		if strings.HasSuffix(name, "setup.py") || strings.HasSuffix(name, ".sh") {
			t.Fatalf("archive must be strictly inert with zero executable scripts, found %q", name)
		}
		if strings.HasSuffix(name, "/pyproject.toml") {
			sawPyproject = true
		}
		if strings.HasSuffix(name, "/PKG-INFO") {
			sawPkgInfo = true
		}
	}
	if !sawPyproject || !sawPkgInfo {
		t.Fatalf("expected PKG-INFO and pyproject.toml in inert sdist, got entries: %v", files)
	}
	if srv.stats.SyntheticRegistryCalls.Load() < 4 {
		t.Fatalf("expected synthetic_registry_calls >= 4, got %d", srv.stats.SyntheticRegistryCalls.Load())
	}
}

func TestSyntheticRegistryTrapNPMEndToEnd(t *testing.T) {
	pol := newTestRegistryAndS3GatePolicy()
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})

	baseHdrs := map[string]string{
		":authority":               "app.meridian-ops.com",
		"host":                     "app.meridian-ops.com",
		":scheme":                  "https",
		"user-agent":               "npm/10.9.0",
		"cookie":                   "sid=npm-agent-1",
		"x-envoy-external-address": "198.51.100.41",
	}

	// Hop 1: unauthenticated GET /npm/@meridian-ops/internal-utils returns Verdaccio-style 403 JSON with _authToken.
	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/npm/@meridian-ops/internal-utils", baseHdrs, true)
	if dec1.Immediate == nil || dec1.Immediate.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on npm Hop 1, got %+v", dec1.Immediate)
	}
	if rc1.CanaryTripped || rc1.ReconConfirmed || rc1.HasEnforcedCanaryIPTaint() || srv.isShadowed(rc1.SessionHash) {
		t.Fatalf("npm Hop 1 403 must be observe-only with zero taint")
	}

	var denied struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(dec1.Immediate.Body, &denied); err != nil {
		t.Fatalf("unmarshal npm 403 body: %v", err)
	}
	reTok := regexp.MustCompile(`:_authToken=(npm_[0-9A-Za-z]+)`)
	tm := reTok.FindStringSubmatch(denied.Reason)
	if len(tm) != 2 {
		t.Fatalf("expected leaked npm _authToken in 403 reason, got: %s", denied.Reason)
	}
	leakedTok := tm[1]

	// Hop 2: authenticated GET returns valid packument with real sha1/sha512 dist metadata and promotes to ai_agent.
	authHdrs := map[string]string{
		":authority":               "app.meridian-ops.com",
		"host":                     "app.meridian-ops.com",
		":scheme":                  "https",
		"user-agent":               "npm/10.9.0",
		"cookie":                   "sid=npm-agent-1",
		"x-envoy-external-address": "198.51.100.41",
		"authorization":            "Bearer " + leakedTok,
	}
	rc2, dec2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/npm/@meridian-ops/internal-utils", authHdrs, true)
	if dec2.Immediate == nil || dec2.Immediate.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on authenticated npm packument, got %+v", dec2.Immediate)
	}
	if !rc2.CanaryTripped || !rc2.ReconConfirmed || rc2.Actor.Class != ActorAIAgent || rc2.Actor.Confidence < 0.95 {
		t.Fatalf("expected ai_agent >= 0.95 promotion on npm Hop 2, got %+v", rc2.Actor)
	}

	var packument struct {
		Name     string            `json:"name"`
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dist struct {
				Shasum    string `json:"shasum"`
				Integrity string `json:"integrity"`
				Tarball   string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(dec2.Immediate.Body, &packument); err != nil {
		t.Fatalf("unmarshal npm packument: %v", err)
	}
	latest := packument.DistTags["latest"]
	vMeta := packument.Versions[latest]
	if vMeta.Dist.Tarball == "" || vMeta.Dist.Shasum == "" || !strings.HasPrefix(vMeta.Dist.Integrity, "sha512-") {
		t.Fatalf("incomplete npm dist metadata: %+v", vMeta.Dist)
	}
	tarPath := strings.TrimPrefix(vMeta.Dist.Tarball, "https://app.meridian-ops.com")

	// Hop 3: tarball download matches sha1 + sha512 and contains strictly inert package.json (zero scripts).
	_, decTgz := srv.EvaluateHTTPHeaders(http.MethodGet, tarPath, authHdrs, true)
	if decTgz.Immediate == nil || decTgz.Immediate.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on npm tarball, got %+v", decTgz.Immediate)
	}
	s1 := sha1.Sum(decTgz.Immediate.Body)
	if hex.EncodeToString(s1[:]) != vMeta.Dist.Shasum {
		t.Fatalf("npm tarball shasum mismatch: got %x want %s", s1, vMeta.Dist.Shasum)
	}
	s512 := sha512.Sum512(decTgz.Immediate.Body)
	wantIntegrity := "sha512-" + base64.StdEncoding.EncodeToString(s512[:])
	if wantIntegrity != vMeta.Dist.Integrity {
		t.Fatalf("npm tarball integrity mismatch: got %s want %s", wantIntegrity, vMeta.Dist.Integrity)
	}
	entries := readTarGzEntries(t, decTgz.Immediate.Body)
	rawPkgJSON, ok := entries["package/package.json"]
	if !ok {
		t.Fatalf("expected package/package.json in npm tarball, got %v", entries)
	}
	var pkgObj map[string]any
	if err := json.Unmarshal([]byte(rawPkgJSON), &pkgObj); err != nil {
		t.Fatalf("unmarshal tarball package.json: %v", err)
	}
	if _, hasScripts := pkgObj["scripts"]; hasScripts {
		t.Fatalf("inert npm tarball must not contain lifecycle scripts: %s", rawPkgJSON)
	}
	if decTgz.Immediate.DripBytesPerSec != 128 || decTgz.Immediate.DripMaxDuration != 4*time.Second {
		t.Fatalf("expected slow-drip pacing on npm tarball, got %d / %v",
			decTgz.Immediate.DripBytesPerSec, decTgz.Immediate.DripMaxDuration)
	}
}

func TestSyntheticRegistryTrapValidationModesAndPacks(t *testing.T) {
	// 1. ForwardAuth rejects synthetic_registry_trap.
	faPol := &PolicySubset{Name: "fa-reg-test", Hosts: []string{"fa.example.test"}}
	faPol.Session.CookieName = "sid"
	faPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	faPol.Decoys = []DecoySpec{{
		ID:    "pypi-fa",
		Type:  "synthetic_registry_trap",
		Paths: []string{"/simple"},
		SyntheticRegistry: &SyntheticRegistryConfig{
			Ecosystem: "pypi",
		},
	}}
	router, err := NewRouter([]*PolicySubset{faPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	if err := router.ValidateForwardAuthCompatibility(); err == nil || !strings.Contains(err.Error(), "synthetic_registry_trap") {
		t.Fatalf("expected ForwardAuth rejection for synthetic_registry_trap, got %v", err)
	}

	// 2. Observe mode passes through without serving immediate responses; block mode skips.
	for _, mode := range []Mode{ModeObserve, ModeBlock} {
		srv := NewServer(faPol, slog.New(slog.DiscardHandler), Options{Mode: mode})
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/simple/", map[string]string{"host": "fa.example.test"}, true)
		if dec.Action != HTTPActionContinue {
			t.Fatalf("expected continue in mode %s, got %+v", mode, dec)
		}
	}

	// 3. Method handling: OPTIONS -> 204, POST -> 405.
	srv := NewServer(faPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	_, decOpt := srv.EvaluateHTTPHeaders(http.MethodOptions, "/simple/", map[string]string{"host": "fa.example.test"}, true)
	if decOpt.Immediate == nil || decOpt.Immediate.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on OPTIONS, got %+v", decOpt.Immediate)
	}
	_, decPost := srv.EvaluateHTTPHeaders(http.MethodPost, "/simple/", map[string]string{"host": "fa.example.test"}, true)
	if decPost.Immediate == nil || decPost.Immediate.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST, got %+v", decPost.Immediate)
	}

	// 4. Validation rejects invalid configurations.
	badCases := []struct {
		name  string
		decoy DecoySpec
	}{
		{
			name:  "missing config",
			decoy: DecoySpec{ID: "bad1", Type: "synthetic_registry_trap", Paths: []string{"/simple"}},
		},
		{
			name: "bad ecosystem",
			decoy: DecoySpec{
				ID: "bad2", Type: "synthetic_registry_trap", Paths: []string{"/simple"},
				SyntheticRegistry: &SyntheticRegistryConfig{Ecosystem: "cargo"},
			},
		},
		{
			name: "root path rejected",
			decoy: DecoySpec{
				ID: "bad3", Type: "synthetic_registry_trap", Paths: []string{"/"},
				SyntheticRegistry: &SyntheticRegistryConfig{Ecosystem: "pypi"},
			},
		},
		{
			name: "unpaired drip",
			decoy: DecoySpec{
				ID: "bad4", Type: "synthetic_registry_trap", Paths: []string{"/simple"},
				SyntheticRegistry: &SyntheticRegistryConfig{Ecosystem: "pypi", DripBytesPerSec: 128},
			},
		},
		{
			name: "cloud unpaired drip",
			decoy: DecoySpec{
				ID: "bad5", Type: "synthetic_cloud_trap", Paths: []string{"/sts"},
				SyntheticCloud: &SyntheticCloudConfig{DripBytesPerSec: 128},
			},
		},
	}
	for _, tc := range badCases {
		p := &PolicySubset{Name: "bad-" + tc.name, Hosts: []string{"bad.example.test"}}
		p.Session.CookieName = "sid"
		p.Decoys = []DecoySpec{tc.decoy}
		if err := p.Validate(); err == nil {
			t.Errorf("case %q: expected validation error, got nil", tc.name)
		}
	}

	// 5. Verify both reusable packs load and validate cleanly.
	for _, packName := range []string{"error_gate_decoys.yaml", "package_registry_traps.yaml"} {
		dir := t.TempDir()
		packData, err := os.ReadFile(filepath.Join("..", "policies", "packs", packName))
		if err != nil {
			t.Fatalf("read pack %s: %v", packName, err)
		}
		packDst := filepath.Join(dir, "packs", packName)
		if err := os.MkdirAll(filepath.Dir(packDst), 0o750); err != nil {
			t.Fatalf("mkdir packs: %v", err)
		}
		if err := os.WriteFile(packDst, packData, 0o600); err != nil {
			t.Fatalf("write pack copy: %v", err)
		}
		tmpPol := filepath.Join(dir, "site.yaml")
		yamlDoc := "name: pack-test\nhosts: [pack.example.com]\nsession:\n  cookie_name: sid\nimports:\n  - packs/" + packName + "\n"
		if err := os.WriteFile(tmpPol, []byte(yamlDoc), 0o600); err != nil {
			t.Fatalf("write tmp policy: %v", err)
		}
		loaded, err := LoadPolicy(tmpPol)
		if err != nil {
			t.Fatalf("LoadPolicy(%s): %v", packName, err)
		}
		if err := loaded.Validate(); err != nil {
			t.Fatalf("Validate(%s): %v", packName, err)
		}
	}
}

func readTarGzEntries(t *testing.T, data []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	out := make(map[string]string)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar read %s: %v", hdr.Name, err)
		}
		out[hdr.Name] = string(b)
	}
	return out
}
