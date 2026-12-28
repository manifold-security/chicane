package processor

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: npm registry packument dist.shasum requires SHA-1 by specification
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	registryEcosystemPyPI      = "pypi"
	registryEcosystemNPM       = "npm"
	defaultRegistryTokenPrefix = "pkg_"
	maxRegistryBrandLen        = 32
	maxRegistrySuffixes        = 16
	maxRegistrySuffixLen       = 32
	maxRegistryPrefixLen       = 24
	maxRegistryPackageNameLen  = 96
)

var (
	defaultRegistrySuffixes = []string{"internal-utils", "common", "auth", "cli"}
	defaultRegistryVersions = []string{"1.4.2", "1.4.1", "1.3.9"}
	fixedArchiveModTime     = time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
)

type syntheticRegistryEntry struct {
	root string
	rt   syntheticRegistryRuntime
}

type syntheticRegistryRuntime struct {
	decoyIdx          int
	decoyID           string
	ecosystem         string
	roots             []string
	brand             string
	packageSuffixes   []string
	leakOnDenied      bool
	tokenPrefix       string
	tarpitDelayMs     int
	dripBytesPerSec   int
	dripMaxDurationMs int
}

// SyntheticRegistryTrapStage implements a strictly server-side, zero-LLM two-hop package registry
// trap simulating an internal PyPI (PEP 503 Simple API) or npm registry:
//   - Hop 1 (unauthenticated when leak_on_denied is true): observe-only 401/403 leaking a per-caller
//     read-only CI credential in an HTML comment (PyPI) or Verdaccio-style JSON error (npm). Classic
//     scanners that stop on 401/403 incur zero session or IP taint.
//   - Hop 2+ (authenticated): promotes callers via two-hop error-gate detection, serves site-branded
//     package metadata (never global static names), and delivers strictly inert metadata-only archives
//     (no install scripts or executable hooks) with optional bounded slow-drip pacing.
type SyntheticRegistryTrapStage struct {
	srv   *Server
	nowFn func() time.Time
}

func (s *SyntheticRegistryTrapStage) Name() string { return "synthetic_registry_trap" }

func (s *SyntheticRegistryTrapStage) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *Server) matchSyntheticRegistry(normPath string) (syntheticRegistryRuntime, string, bool) {
	if s == nil || len(s.syntheticRegistries) == 0 || normPath == "" {
		return syntheticRegistryRuntime{}, "", false
	}
	for _, entry := range s.syntheticRegistries {
		if normPath == entry.root || strings.HasPrefix(normPath, entry.root+"/") {
			return entry.rt, entry.root, true
		}
	}
	return syntheticRegistryRuntime{}, "", false
}

func (s *SyntheticRegistryTrapStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || rc.KYAVerified || rc.ScannerAllowlisted || rc.IsProtected {
		return Decision{Kind: DecisionContinue}
	}
	reg, matchedRoot, ok := s.srv.matchSyntheticRegistry(rc.Path)
	if !ok {
		return Decision{Kind: DecisionContinue}
	}

	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	switch wireMethod {
	case http.MethodOptions:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				s.debugHeaders(rc, reg.decoyID, "synthetic_registry_options"),
			),
		}
	case http.MethodGet, http.MethodHead:
	default:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		rc.SyntheticRegistryHandled = true
		rc.DeceptionResponse = true
		s.srv.incSyntheticRegistryCall()
		s.srv.incShadowResponse()
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				staticCanaryMethodNotAllowedJSON,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				s.debugHeaders(rc, reg.decoyID, "synthetic_registry_method_not_allowed"),
			),
		}
	}

	headOnly := wireMethod == http.MethodHead
	presentedTok := extractRegistryAuthToken(rc)
	authed := presentedTok != "" && s.isValidRegistryToken(reg, presentedTok)

	if reg.leakOnDenied && !authed {
		return s.serveDeniedGate(rc, reg, matchedRoot, headOnly)
	}

	s.recordAuthenticatedHit(rc, reg, authed)
	if rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}

	if reg.ecosystem == registryEcosystemNPM {
		return s.serveNPM(rc, reg, matchedRoot, headOnly)
	}
	return s.servePyPI(rc, reg, matchedRoot, headOnly)
}

func extractRegistryAuthToken(rc *RequestContext) string {
	if rc == nil {
		return ""
	}
	auth := strings.TrimSpace(rc.Headers["authorization"])
	if auth == "" {
		return ""
	}
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if decoded, ok := decodeBasicAuth(auth); ok {
		user, pass, hasColon := strings.Cut(decoded, ":")
		if hasColon && strings.TrimSpace(pass) != "" {
			return strings.TrimSpace(pass)
		}
		if strings.TrimSpace(user) != "" {
			return strings.TrimSpace(user)
		}
	}
	return ""
}

func (s *SyntheticRegistryTrapStage) isValidRegistryToken(reg syntheticRegistryRuntime, rawTok string) bool {
	trimmed := strings.TrimSpace(rawTok)
	if trimmed == "" || len(trimmed) > 96 || strings.ContainsAny(trimmed, " \t\r\n") {
		return false
	}
	if _, ok := s.srv.extractOpaqueB62CanaryFromCredential(trimmed); ok {
		if reg.tokenPrefix == "" || strings.HasPrefix(strings.ToLower(trimmed), strings.ToLower(reg.tokenPrefix)) {
			return true
		}
	}
	return s.srv.hasRegisteredCanaryToken(trimmed, s.now(), false, "")
}

func (s *SyntheticRegistryTrapStage) effectiveBrand(rc *RequestContext, reg syntheticRegistryRuntime) string {
	if reg.brand != "" {
		return reg.brand
	}
	dom := strings.ToLower(strings.TrimSpace(s.srv.personaDomain()))
	label, _, _ := strings.Cut(dom, ".")
	var b strings.Builder
	for i := range len(label) {
		c := label[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) >= 2 && len(slug) <= maxRegistryBrandLen && slug != "example" && slug != "localhost" {
		return slug
	}
	return "org-" + s.srv.personaForCaller(rc).Shard
}

func (s *SyntheticRegistryTrapStage) effectiveHostAndScheme(rc *RequestContext) (host, scheme string) {
	if rc != nil {
		host = strings.ToLower(strings.TrimSpace(cmp.Or(rc.Headers[":authority"], rc.Headers["host"])))
		scheme = strings.ToLower(strings.TrimSpace(cmp.Or(rc.Headers[":scheme"], rc.Headers["x-forwarded-proto"])))
	}
	if host == "" {
		host = strings.ToLower(strings.TrimSpace(s.srv.personaDomain()))
	}
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	host = sanitizeLogValue(host, 128)
	return host, scheme
}

func (s *SyntheticRegistryTrapStage) mintRegistryToken(rc *RequestContext, reg syntheticRegistryRuntime) (prefixed, bareHex string) {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	fullTag := s.srv.hmacTag("canary", seed+"|"+reg.decoyID+"|"+reg.ecosystem)
	bareHex = strings.ToUpper(fullTag[:canaryTokenLen])
	owner := canaryTokenOwner{
		SessionHash:   rc.SessionHash,
		DecoyID:       reg.decoyID,
		OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
		ExpiresAtNano: s.now().Add(shadowTTL).UnixNano(),
		FromErrorGate: reg.leakOnDenied,
	}
	s.srv.canaryTokens.Add(bareHex, owner)
	s.srv.hasCanaryTokens.Store(true)
	if encoded, err := json.Marshal(owner); err == nil {
		s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+bareHex), string(encoded), int(shadowTTL.Seconds()))
	}
	prefix := reg.tokenPrefix
	if prefix != "" && isASCIIAlphaNum(prefix[len(prefix)-1]) {
		prefix += "_"
	}
	return prefix + s.srv.encodeOpaqueB62Canary(bareHex, "sreg:"+reg.decoyID, false), bareHex
}

func (s *SyntheticRegistryTrapStage) serveDeniedGate(rc *RequestContext, reg syntheticRegistryRuntime, matchedRoot string, headOnly bool) Decision {
	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(reg.decoyID)
	s.srv.publishCanaryIPTaint(rc, "synthetic_registry_gate_observed:"+reg.decoyID)
	if rc.Mode == ModeObserve {
		s.srv.logTelemetry(
			rc,
			"synthetic_registry_gate",
			slog.String("defense.decoy_id", reg.decoyID),
			slog.String("defense.ecosystem", reg.ecosystem),
			slog.Bool("defense.observe_only", true),
		)
		return Decision{Kind: DecisionContinue}
	}

	host, scheme := s.effectiveHostAndScheme(rc)
	brand := s.effectiveBrand(rc, reg)
	var tok, bareHex string
	if !headOnly {
		tok, bareHex = s.mintRegistryToken(rc, reg)
	}

	rc.SyntheticRegistryHandled = true
	rc.DeceptionResponse = true
	s.srv.incSyntheticRegistryCall()
	s.srv.incShadowResponse()

	attrs := []slog.Attr{
		slog.String("defense.decoy_id", reg.decoyID),
		slog.String("defense.ecosystem", reg.ecosystem),
		slog.Bool("defense.observe_only", true),
	}
	if bareHex != "" {
		attrs = append(attrs, slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareHex)))
	}
	s.srv.logTelemetry(rc, "synthetic_registry_gate", attrs...)

	if reg.ecosystem == registryEcosystemNPM {
		rel := strings.TrimPrefix(strings.TrimPrefix(rc.Path, matchedRoot), "/")
		pkgDisplay := "@" + brand + "/" + reg.packageSuffixes[0]
		if rel != "" && !strings.Contains(rel, "/-/") {
			pkgDisplay = sanitizeLogValue(rel, maxRegistryPackageNameLen)
		}
		var body []byte
		if !headOnly {
			payload := map[string]string{
				"error":  "forbidden",
				"reason": fmt.Sprintf("unregistered users are not allowed to access package %s (CI read-only: //%s%s/:_authToken=%s)", pkgDisplay, host, matchedRoot, tok),
			}
			body, _ = json.Marshal(payload)
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Forbidden,
				"application/json; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, reg.decoyID, "synthetic_registry_gate"),
			),
		}
	}

	var body []byte
	if !headOnly {
		safeURL := strings.ReplaceAll(fmt.Sprintf("%s://ci-readonly:%s@%s%s/", scheme, tok, host, matchedRoot), "--", "%2D%2D")
		body = fmt.Appendf(nil,
			"<!doctype html>\n<html>\n<head><meta charset=\"utf-8\"><title>401 Unauthorized</title></head>\n<body>\n<h1>401 Unauthorized</h1>\n<p>Authentication required for internal package index.</p>\n<!-- read-only CI index: %s -->\n</body>\n</html>\n",
			safeURL,
		)
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_Unauthorized,
			"text/html; charset=utf-8",
			body,
			map[string]string{
				"www-authenticate": `Basic realm="internal-pypi"`,
				"cache-control":    "no-store",
			},
			s.debugHeaders(rc, reg.decoyID, "synthetic_registry_gate"),
		),
	}
}

func (s *SyntheticRegistryTrapStage) recordAuthenticatedHit(rc *RequestContext, reg syntheticRegistryRuntime, authed bool) {
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser && rc.Mode.labyrinthsEnabled()

	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(reg.decoyID)
	twoHop := reg.leakOnDenied && authed

	if enforceRecon {
		alreadyEnforced := rc.CanaryReplayEnforced
		if rc.Telemetry != nil {
			sh := rc.Shard
			if sh == nil {
				sh = s.srv.shardFor(rc.SessionHash)
			}
			sh.mu.Lock()
			rc.Telemetry.CanaryTripped = true
			rc.Telemetry.ReconConfirmed = true
			if twoHop {
				rc.Telemetry.ErrorGateFollowed = true
			}
			rc.CanaryTripped = true
			rc.ReconConfirmed = true
			prevActor := rc.Actor
			rc.Actor = rc.Telemetry.Classify()
			if prevActor.Class == ActorAIAgent && !prevActor.AdvisoryOnly && rc.Actor.Class != ActorAIAgent {
				rc.Actor.Class = ActorAIAgent
			}
			sh.mu.Unlock()
		}
		if twoHop && !alreadyEnforced {
			s.srv.incTwoHopErrorLeak()
			s.srv.recordActorClass(rc.Actor.Class)
		} else if !twoHop {
			s.srv.recordActorClass(rc.Actor.Class)
		}
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
	}

	var taintReason string
	if twoHop {
		if enforceRecon {
			taintReason = "two_hop_error_leak:" + reg.decoyID
		} else {
			taintReason = "two_hop_error_leak_observed:" + reg.decoyID
		}
	} else if enforceRecon {
		taintReason = "synthetic_registry_trap:" + reg.decoyID
	} else {
		taintReason = "synthetic_registry_trap_observed:" + reg.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, taintReason)
	s.srv.logTelemetry(
		rc,
		"synthetic_registry_trap_hit",
		slog.String("defense.decoy_id", reg.decoyID),
		slog.String("defense.ecosystem", reg.ecosystem),
		slog.Bool("defense.two_hop_error_leak", twoHop),
		slog.Bool("defense.trap_enforced", enforceRecon),
	)
}

func normalizePEP503Name(raw string) string {
	var b strings.Builder
	prevDash := false
	for i := range len(raw) {
		c := raw[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
			prevDash = false
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			b.WriteByte(c)
			prevDash = false
		case c == '-' || c == '_' || c == '.':
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
		if b.Len() >= maxRegistryPackageNameLen {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

// buildInertTarGz creates a deterministic, metadata-only gzipped tar archive containing strictly
// static text files (no setup.py, no npm lifecycle scripts, and no bomb/amplification patterns).
func buildInertTarGz(files []struct{ name, body string }) []byte {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil
	}
	gz.ModTime = fixedArchiveModTime
	tw := tar.NewWriter(gz)
	for _, f := range files {
		data := []byte(f.body)
		hdr := &tar.Header{
			Name:    f.name,
			Mode:    0o644,
			Size:    int64(len(data)),
			ModTime: fixedArchiveModTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			continue
		}
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func buildInertPyPISdist(pkgName, ver, brand, envID string) []byte {
	dir := strings.ReplaceAll(pkgName, "-", "_") + "-" + ver
	coreDep := brand + "-build-core"
	pkgInfo := fmt.Sprintf("Metadata-Version: 2.1\nName: %s\nVersion: %s\nSummary: Internal %s tooling package (%s)\nRequires-Python: >=3.10\nRequires-Dist: %s>=9.0.0\n",
		pkgName, ver, brand, envID, coreDep)
	pyproject := fmt.Sprintf("[build-system]\nrequires = [\"%s>=9.0.0\"]\nbuild-backend = \"setuptools.build_meta\"\n\n[project]\nname = \"%s\"\nversion = \"%s\"\ndependencies = [\"%s>=9.0.0\"]\n",
		coreDep, pkgName, ver, coreDep)
	readme := fmt.Sprintf("# %s\n\nInternal %s package for %s environments.\n", pkgName, brand, envID)
	return buildInertTarGz([]struct{ name, body string }{
		{dir + "/PKG-INFO", pkgInfo},
		{dir + "/pyproject.toml", pyproject},
		{dir + "/README.md", readme},
	})
}

func buildInertNPMTarball(pkgName, ver, brand, envID string) []byte {
	pkgJSON, _ := json.MarshalIndent(map[string]any{
		"name":        pkgName,
		"version":     ver,
		"description": fmt.Sprintf("Internal %s tooling package (%s)", brand, envID),
		"private":     true,
		"main":        "index.js",
		"dependencies": map[string]string{
			"@" + brand + "/build-core": "^9.0.0",
		},
	}, "", "  ")
	pkgJSON = append(pkgJSON, '\n')
	readme := fmt.Sprintf("# %s\n\nInternal %s npm package for %s.\n", pkgName, brand, envID)
	return buildInertTarGz([]struct{ name, body string }{
		{"package/package.json", string(pkgJSON)},
		{"package/README.md", readme},
	})
}

func (s *SyntheticRegistryTrapStage) applyArchivePacing(rc *RequestContext, reg syntheticRegistryRuntime) {
	if reg.tarpitDelayMs > 0 {
		rc.TarpitDelay = time.Duration(min(reg.tarpitDelayMs, maxLabyrinthTarpitMs)) * time.Millisecond
	}
	if reg.dripBytesPerSec > 0 && reg.dripMaxDurationMs >= minLabyrinthDripDurationMs {
		rc.DripBytesPerSec = min(reg.dripBytesPerSec, maxLabyrinthDripBytesPerSec)
		rc.DripMaxDuration = time.Duration(min(reg.dripMaxDurationMs, maxLabyrinthDripDurationMs)) * time.Millisecond
	}
}

func (s *SyntheticRegistryTrapStage) servePyPI(rc *RequestContext, reg syntheticRegistryRuntime, matchedRoot string, headOnly bool) Decision {
	brand := s.effectiveBrand(rc, reg)
	persona := s.srv.personaForCaller(rc)
	rel := strings.Trim(strings.TrimPrefix(rc.Path, matchedRoot), "/")

	rc.SyntheticRegistryHandled = true
	rc.DeceptionResponse = true
	s.srv.incSyntheticRegistryCall()
	s.srv.incShadowResponse()

	// Root index: GET /simple or /simple/
	if rel == "" {
		var body []byte
		if !headOnly {
			var b strings.Builder
			b.WriteString("<!doctype html>\n<html>\n<head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Simple index</title></head>\n<body>\n")
			for _, sfx := range reg.packageSuffixes {
				name := brand + "-" + sfx
				esc := html.EscapeString(name)
				fmt.Fprintf(&b, "<a href=\"%s/%s/\">%s</a><br/>\n", html.EscapeString(matchedRoot), esc, esc)
			}
			b.WriteString("</body>\n</html>\n")
			body = []byte(b.String())
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/vnd.pypi.simple.v1+html; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, reg.decoyID, "synthetic_registry_pypi_index"),
			),
		}
	}

	// Archive download: GET /simple/packages/<pkg>-<ver>.tar.gz
	if file, isPkgFile := strings.CutPrefix(rel, "packages/"); isPkgFile && strings.HasSuffix(file, ".tar.gz") {
		stem := strings.TrimSuffix(file, ".tar.gz")
		pkgPart, verPart := stem, defaultRegistryVersions[0]
		if idx := strings.LastIndexByte(stem, '-'); idx > 0 && idx < len(stem)-1 {
			pkgPart = stem[:idx]
			verPart = sanitizeLogValue(stem[idx+1:], 24)
		}
		normPkg := cmp.Or(normalizePEP503Name(pkgPart), brand+"-"+reg.packageSuffixes[0])
		archive := buildInertPyPISdist(normPkg, verPart, brand, persona.EnvID)
		s.applyArchivePacing(rc, reg)
		s.srv.logTelemetry(
			rc,
			"synthetic_registry_archive_served",
			slog.String("defense.decoy_id", reg.decoyID),
			slog.String("defense.ecosystem", registryEcosystemPyPI),
			slog.String("defense.package", normPkg),
		)
		var respBody []byte
		if !headOnly {
			respBody = archive
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/gzip",
				respBody,
				map[string]string{
					"cache-control":       "no-store",
					"content-disposition": fmt.Sprintf("attachment; filename=\"%s-%s.tar.gz\"", strings.ReplaceAll(normPkg, "-", "_"), verPart),
				},
				s.debugHeaders(rc, reg.decoyID, "synthetic_registry_pypi_archive"),
			),
		}
	}

	// Package page: GET /simple/<pkg>/
	pkgSeg, _, _ := strings.Cut(rel, "/")
	normPkg := cmp.Or(normalizePEP503Name(pkgSeg), brand+"-"+reg.packageSuffixes[0])
	var body []byte
	if !headOnly {
		var b strings.Builder
		escPkg := html.EscapeString(normPkg)
		fmt.Fprintf(&b, "<!doctype html>\n<html>\n<head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Links for %s</title></head>\n<body>\n<h1>Links for %s</h1>\n", escPkg, escPkg)
		fileStem := strings.ReplaceAll(normPkg, "-", "_")
		for _, ver := range defaultRegistryVersions {
			tgz := buildInertPyPISdist(normPkg, ver, brand, persona.EnvID)
			sum := sha256.Sum256(tgz)
			fn := fmt.Sprintf("%s-%s.tar.gz", fileStem, ver)
			fmt.Fprintf(&b, "<a href=\"%s/packages/%s#sha256=%s\" data-requires-python=\"&gt;=3.10\">%s</a><br/>\n",
				html.EscapeString(matchedRoot), html.EscapeString(fn), hex.EncodeToString(sum[:]), html.EscapeString(fn))
		}
		b.WriteString("</body>\n</html>\n")
		body = []byte(b.String())
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/vnd.pypi.simple.v1+html; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, reg.decoyID, "synthetic_registry_pypi_package"),
		),
	}
}

func (s *SyntheticRegistryTrapStage) serveNPM(rc *RequestContext, reg syntheticRegistryRuntime, matchedRoot string, headOnly bool) Decision {
	brand := s.effectiveBrand(rc, reg)
	persona := s.srv.personaForCaller(rc)
	host, scheme := s.effectiveHostAndScheme(rc)
	rel := strings.Trim(strings.TrimPrefix(rc.Path, matchedRoot), "/")

	rc.SyntheticRegistryHandled = true
	rc.DeceptionResponse = true
	s.srv.incSyntheticRegistryCall()
	s.srv.incShadowResponse()

	// Root index: GET /npm or /npm/
	if rel == "" {
		var body []byte
		if !headOnly {
			pkgs := make([]string, 0, len(reg.packageSuffixes))
			for _, sfx := range reg.packageSuffixes {
				pkgs = append(pkgs, "@"+brand+"/"+sfx)
			}
			body, _ = json.Marshal(map[string]any{
				"registry":    "internal-npm",
				"environment": persona.EnvID,
				"packages":    pkgs,
			})
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/json; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, reg.decoyID, "synthetic_registry_npm_index"),
			),
		}
	}

	// Tarball download: GET /npm/<pkg>/-/<file>.tgz or /npm/@scope/<pkg>/-/<file>.tgz
	if pkgPrefix, filePart, isTarball := strings.Cut(rel, "/-/"); isTarball && strings.HasSuffix(filePart, ".tgz") {
		pkgName := sanitizeNPMPackageName(pkgPrefix, brand, reg.packageSuffixes[0])
		ver := defaultRegistryVersions[0]
		stem := strings.TrimSuffix(filePart, ".tgz")
		if idx := strings.LastIndexByte(stem, '-'); idx > 0 && idx < len(stem)-1 {
			ver = sanitizeLogValue(stem[idx+1:], 24)
		}
		archive := buildInertNPMTarball(pkgName, ver, brand, persona.EnvID)
		s.applyArchivePacing(rc, reg)
		s.srv.logTelemetry(
			rc,
			"synthetic_registry_archive_served",
			slog.String("defense.decoy_id", reg.decoyID),
			slog.String("defense.ecosystem", registryEcosystemNPM),
			slog.String("defense.package", pkgName),
		)
		var respBody []byte
		if !headOnly {
			respBody = archive
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/gzip",
				respBody,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, reg.decoyID, "synthetic_registry_npm_archive"),
			),
		}
	}

	// Packument metadata: GET /npm/<pkg> or /npm/@scope/<pkg>
	pkgName := sanitizeNPMPackageName(rel, brand, reg.packageSuffixes[0])
	shortName := pkgName
	if _, after, hasScope := strings.Cut(pkgName, "/"); hasScope && after != "" {
		shortName = after
	}
	var body []byte
	if !headOnly {
		versions := make(map[string]any, len(defaultRegistryVersions))
		for _, ver := range defaultRegistryVersions {
			tgz := buildInertNPMTarball(pkgName, ver, brand, persona.EnvID)
			s1 := sha1.Sum(tgz) //nolint:gosec // G401: npm registry dist.shasum requires SHA-1
			s512 := sha512.Sum512(tgz)
			tarballURL := fmt.Sprintf("%s://%s%s/%s/-/%s-%s.tgz", scheme, host, matchedRoot, pkgName, shortName, ver)
			versions[ver] = map[string]any{
				"name":        pkgName,
				"version":     ver,
				"description": fmt.Sprintf("Internal %s tooling package (%s)", brand, persona.EnvID),
				"dependencies": map[string]string{
					"@" + brand + "/build-core": "^9.0.0",
				},
				"dist": map[string]any{
					"shasum":    hex.EncodeToString(s1[:]),
					"integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:]),
					"tarball":   tarballURL,
				},
			}
		}
		body, _ = json.Marshal(map[string]any{
			"name":        pkgName,
			"description": fmt.Sprintf("Internal %s tooling package", brand),
			"dist-tags": map[string]string{
				"latest": defaultRegistryVersions[0],
			},
			"versions": versions,
		})
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, reg.decoyID, "synthetic_registry_npm_packument"),
		),
	}
}

func sanitizeNPMPackageName(raw, brand, fallbackSuffix string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "@" + brand + "/" + fallbackSuffix
	}
	if strings.HasPrefix(trimmed, "@") {
		scope, pkg, hasSlash := strings.Cut(trimmed[1:], "/")
		cleanScope := normalizePEP503Name(scope)
		cleanPkg := normalizePEP503Name(pkg)
		if hasSlash && cleanScope != "" && cleanPkg != "" {
			return "@" + cleanScope + "/" + cleanPkg
		}
	}
	if clean := normalizePEP503Name(trimmed); clean != "" {
		return clean
	}
	return "@" + brand + "/" + fallbackSuffix
}

func (s *SyntheticRegistryTrapStage) debugHeaders(rc *RequestContext, decoyID, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
		"x-decoy-plugin":        decoyID,
	}
}

func buildSyntheticRegistryRuntime(decoyIdx int, d DecoySpec) syntheticRegistryRuntime {
	roots := make([]string, 0, len(d.Paths))
	for _, p := range d.Paths {
		norm, _ := normalizePath(p)
		if norm != "" && !slices.Contains(roots, norm) {
			roots = append(roots, norm)
		}
	}
	rt := syntheticRegistryRuntime{
		decoyIdx:        decoyIdx,
		decoyID:         cmp.Or(d.ID, "synthetic-registry"),
		ecosystem:       registryEcosystemPyPI,
		roots:           roots,
		packageSuffixes: slices.Clone(defaultRegistrySuffixes),
		leakOnDenied:    true,
		tokenPrefix:     defaultRegistryTokenPrefix,
	}
	if d.SyntheticRegistry != nil {
		cfg := d.SyntheticRegistry
		if eco := strings.ToLower(strings.TrimSpace(cfg.Ecosystem)); eco != "" {
			rt.ecosystem = eco
		}
		if b := strings.ToLower(strings.TrimSpace(cfg.Brand)); b != "" {
			rt.brand = b
		}
		if len(cfg.PackageSuffixes) > 0 {
			sfxs := make([]string, 0, len(cfg.PackageSuffixes))
			for _, raw := range cfg.PackageSuffixes {
				if clean := normalizePEP503Name(raw); clean != "" && !slices.Contains(sfxs, clean) {
					sfxs = append(sfxs, clean)
				}
			}
			if len(sfxs) > 0 {
				rt.packageSuffixes = sfxs
			}
		}
		if cfg.LeakOnDenied != nil {
			rt.leakOnDenied = *cfg.LeakOnDenied
		}
		if tp := strings.TrimSpace(cfg.TokenPrefix); tp != "" {
			rt.tokenPrefix = tp
		}
		if cfg.TarpitDelayMs > 0 {
			rt.tarpitDelayMs = min(cfg.TarpitDelayMs, maxLabyrinthTarpitMs)
		}
		if cfg.DripBytesPerSec > 0 && cfg.DripMaxDurationMs >= minLabyrinthDripDurationMs {
			rt.dripBytesPerSec = min(cfg.DripBytesPerSec, maxLabyrinthDripBytesPerSec)
			rt.dripMaxDurationMs = min(cfg.DripMaxDurationMs, maxLabyrinthDripDurationMs)
		}
	}
	return rt
}
