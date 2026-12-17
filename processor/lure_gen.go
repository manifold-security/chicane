package processor

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// LurePackOptions configures self-hosted developer-laptop or repository canary lure generation
// (pointing back to the operator's own guard-proxy synthetic_mcp_trap / synthetic_auth_trap /
// synthetic_graphql_trap endpoints with zero external SaaS dependencies).
type LurePackOptions struct {
	BaseURL string
	PlantID string
	Salt    string // optional override when policy.session.hash_salt is empty in git
}

// LurePack holds generated file contents for a specific plant site (e.g. dev laptop or repo).
type LurePack struct {
	Policy          string            `json:"policy"`
	PlantID         string            `json:"plant_id"`
	BaseURL         string            `json:"base_url"`
	CanaryToken     string            `json:"canary_token"`
	MCPEndpoint     string            `json:"mcp_endpoint,omitempty"`
	AuthEndpoint    string            `json:"auth_endpoint,omitempty"`
	GraphQLEndpoint string            `json:"graphql_endpoint,omitempty"`
	CloudEndpoint   string            `json:"cloud_endpoint,omitempty"`
	Files           map[string]string `json:"files"`
}

const (
	defaultLureTokenPrefix = "svc_"
	legacyLureTokenPrefix  = "lure_"
)

var (
	defaultLurePrefixBytes = []byte(defaultLureTokenPrefix)
	legacyLurePrefixBytes  = []byte(legacyLureTokenPrefix)
)

func hasLureTokenPrefix(text string) bool {
	return strings.Contains(text, defaultLureTokenPrefix) || strings.Contains(text, legacyLureTokenPrefix)
}

func hasLureTokenPrefixBytes(raw []byte) bool {
	return bytes.Contains(raw, defaultLurePrefixBytes) || bytes.Contains(raw, legacyLurePrefixBytes)
}

func stripLureTokenPrefix(token string) (prefix, rest string, ok bool) {
	if strings.HasPrefix(token, defaultLureTokenPrefix) {
		return defaultLureTokenPrefix, token[len(defaultLureTokenPrefix):], true
	}
	if strings.HasPrefix(token, legacyLureTokenPrefix) {
		return legacyLureTokenPrefix, token[len(legacyLureTokenPrefix):], true
	}
	return "", "", false
}

// mintLureToken creates a stateless, HMAC-authenticated plant canary token of the form
// `svc_<hex(plantID)>_<12-hex-HMAC>` so any guard-proxy replica sharing HASH_SALT can
// cryptographically verify the plant attribution on any route without pre-registration
// while avoiding overt `lure_`/`hp_` decoy prefix tells.
func mintLureToken(salt, policyName, plantID string) string {
	plantHex := hex.EncodeToString([]byte(plantID))
	mac := hmac.New(sha256.New, []byte(salt))
	_, _ = mac.Write([]byte("lure-plant|" + strconv.Itoa(len(policyName)) + ":" + policyName + "|" + plantID))
	sigHex := strings.ToUpper(hex.EncodeToString(mac.Sum(nil))[:canaryTokenLen])
	return defaultLureTokenPrefix + plantHex + "_" + sigHex
}

func isSafePlantByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

// verifyLureTokenWithHMAC verifies a candidate lure token using a caller-owned/pooled keyed
// HMAC-SHA256 instance with stack-allocated decode/digest buffers (zero allocations on misses).
func verifyLureTokenWithHMAC(mac hash.Hash, policyPrefix []byte, token string) (plantID, canonical string, ok bool) {
	if !isStructurallyValidLureToken(token) {
		return "", "", false
	}
	prefix, rest, ok := stripLureTokenPrefix(token)
	if !ok {
		return "", "", false
	}
	plantHex, sigHex, _ := strings.Cut(rest, "_")
	var hexIn [128]byte
	hn := copy(hexIn[:], plantHex)
	var plantBuf [64]byte
	n, err := hex.Decode(plantBuf[:], hexIn[:hn])
	if err != nil || n == 0 || n > 64 {
		return "", "", false
	}
	for i := range n {
		if !isSafePlantByte(plantBuf[i]) {
			return "", "", false
		}
	}
	mac.Reset()
	_, _ = mac.Write(policyPrefix)
	_, _ = mac.Write(plantBuf[:n])
	var sumBuf [sha256.Size]byte
	sum := mac.Sum(sumBuf[:0])
	var wantHex [canaryTokenLen]byte
	hex.Encode(wantHex[:], sum[:canaryTokenLen/2])
	var gotHex [canaryTokenLen]byte
	for i := range canaryTokenLen {
		c := sigHex[i]
		if c >= 'A' && c <= 'F' {
			c += 'a' - 'A'
		}
		gotHex[i] = c
	}
	if !hmac.Equal(wantHex[:], gotHex[:]) {
		return "", "", false
	}
	pid := string(plantBuf[:n])
	return pid, prefix + strings.ToLower(plantHex) + "_" + strings.ToUpper(sigHex), true
}

func isLureIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// isStructurallyValidLureToken performs a cheap O(len) structural pre-check (no HMAC or allocation)
// so non-token substrings like "failure_x" or malformed token fragments are rejected immediately.
func isStructurallyValidLureToken(token string) bool {
	_, rest, ok := stripLureTokenPrefix(token)
	if !ok {
		return false
	}
	plantHex, sigHex, hasSep := strings.Cut(rest, "_")
	if !hasSep || len(sigHex) != canaryTokenLen || len(plantHex) == 0 || len(plantHex) > 128 || len(plantHex)%2 != 0 {
		return false
	}
	for i := range len(plantHex) {
		if !isHexByte(plantHex[i]) {
			return false
		}
	}
	for i := range len(sigHex) {
		if !isHexByte(sigHex[i]) {
			return false
		}
	}
	return true
}

// extractVerifiedLureToken scans text for a cryptographically valid `svc_...` (or legacy `lure_...`)
// token using a zero-allocation fast-path when neither prefix is present. Every structurally valid
// candidate within the bounded request input is verified (with deduplication) so prepended
// well-formed fakes cannot evade replay attribution.
func extractVerifiedLureToken(salt, policyName, text string) (plantID, canonical string, ok bool) {
	return extractVerifiedLureTokenPooled(nil, salt, policyName, text, nil)
}

func extractVerifiedLureTokenPooled(pool *sync.Pool, salt, policyName, text string, seen map[string]struct{}) (plantID, canonical string, ok bool) {
	if salt == "" || !hasLureTokenPrefix(text) {
		return "", "", false
	}
	if len(text) > maxInspectBodyBytes {
		text = text[:maxInspectBodyBytes]
	}
	var mac hash.Hash
	if pool != nil {
		if pooled, ok := pool.Get().(hash.Hash); ok {
			mac = pooled
			defer pool.Put(mac)
		}
	}
	if mac == nil {
		mac = hmac.New(sha256.New, []byte(salt))
		if pool != nil {
			defer pool.Put(mac)
		}
	}
	policyPrefix := []byte("lure-plant|" + strconv.Itoa(len(policyName)) + ":" + policyName + "|")
	// Maintain independent cursors for each prefix so scanning stays strictly O(N) even when
	// one prefix occurs thousands of times and the other is absent.
	nextSvc := strings.Index(text, defaultLureTokenPrefix)
	nextLeg := strings.Index(text, legacyLureTokenPrefix)
	for nextSvc >= 0 || nextLeg >= 0 {
		var start, pfxLen int
		if nextSvc >= 0 && (nextLeg < 0 || nextSvc <= nextLeg) {
			start = nextSvc
			pfxLen = len(defaultLureTokenPrefix)
			if rel := strings.Index(text[start+pfxLen:], defaultLureTokenPrefix); rel >= 0 {
				nextSvc = start + pfxLen + rel
			} else {
				nextSvc = -1
			}
		} else {
			start = nextLeg
			pfxLen = len(legacyLureTokenPrefix)
			if rel := strings.Index(text[start+pfxLen:], legacyLureTokenPrefix); rel >= 0 {
				nextLeg = start + pfxLen + rel
			} else {
				nextLeg = -1
			}
		}
		// Reject mid-identifier matches such as "failure_123" or "mysvc_123".
		if start > 0 && isLureIdentByte(text[start-1]) {
			continue
		}
		end := start + pfxLen
		for end < len(text) && end-start < 160 {
			c := text[end]
			if isHexByte(c) || c == '_' {
				end++
				continue
			}
			break
		}
		cand := text[start:end]
		if !isStructurallyValidLureToken(cand) {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{}, 4)
		}
		if _, dup := seen[cand]; dup {
			continue
		}
		seen[cand] = struct{}{}
		if pid, canon, valid := verifyLureTokenWithHMAC(mac, policyPrefix, cand); valid {
			return pid, canon, true
		}
	}
	return "", "", false
}

func joinBaseDecoyURL(base *url.URL, rawDecoyPath string) string {
	normPath, _ := normalizePath(rawDecoyPath)
	if normPath == "" {
		normPath = "/"
	}
	joined := *base
	basePath := strings.TrimRight(base.Path, "/")
	joined.Path = basePath + normPath
	joined.RawPath = ""
	return joined.String()
}

// GenerateLurePack builds drop-in `.mcp.json`, `.env.local`, and `workspace-manifest.json`
// artifacts whose endpoints and deterministic HMAC-authenticated per-plant tokens target
// the policy's live guard-proxy traps without self-labeling canary/lure tells.
func GenerateLurePack(pol *PolicySubset, opts LurePackOptions) (*LurePack, error) {
	if pol == nil {
		return nil, errors.New("policy is required")
	}
	rawBase := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	u, err := url.Parse(rawBase)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("base-url must be a valid http(s):// URL")
	}
	if u.User != nil {
		return nil, errors.New("base-url must not include embedded credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("base-url must not include a query string or fragment")
	}
	if u.Scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return nil, errors.New("base-url must use https:// for non-loopback targets")
		}
	}
	plantID := strings.TrimSpace(opts.PlantID)
	if plantID == "" || len(plantID) > 64 || !isSafeToken(plantID) {
		return nil, fmt.Errorf("plant-id %q must be 1..64 safe token characters [A-Za-z0-9_-]", opts.PlantID)
	}
	// Match runtime salt resolution byte-for-byte: EXTPROC_HASH_SALT / explicit override is
	// trimmed (matching ApplyEnvSecrets), while YAML session.hash_salt is preserved verbatim.
	salt := strings.TrimSpace(opts.Salt)
	if salt == "" {
		salt = pol.Session.HashSalt
	}
	if len(salt) < 16 {
		return nil, errors.New("lure generation requires a >=16-char salt via EXTPROC_HASH_SALT, --salt, or policy session.hash_salt")
	}

	var mcpPath, authPath, gqlPath, cloudPath, mcpServerName string
	for _, d := range pol.Decoys {
		switch d.Type {
		case "synthetic_mcp_trap":
			if mcpPath == "" && len(d.Paths) > 0 {
				mcpPath = d.Paths[0]
				mcpServerName = defaultSyntheticMCPServerName
				if d.SyntheticMCP != nil && strings.TrimSpace(d.SyntheticMCP.ServerName) != "" {
					mcpServerName = strings.TrimSpace(d.SyntheticMCP.ServerName)
				}
			}
		case "synthetic_auth_trap":
			if authPath == "" && len(d.Paths) > 0 {
				authPath = d.Paths[0]
			}
		case "synthetic_graphql_trap":
			if gqlPath == "" && len(d.Paths) > 0 {
				gqlPath = d.Paths[0]
			}
		case "synthetic_cloud_trap":
			if cloudPath == "" && len(d.Paths) > 0 {
				cloudPath = d.Paths[0]
			}
		}
	}
	if mcpPath == "" && authPath == "" && gqlPath == "" && cloudPath == "" {
		return nil, fmt.Errorf("policy %q declares no synthetic_mcp_trap, synthetic_auth_trap, synthetic_graphql_trap, or synthetic_cloud_trap decoys", pol.Name)
	}

	canaryTok := mintLureToken(salt, pol.Name, plantID)
	cleanBase := u.String()

	pack := &LurePack{
		Policy:      pol.Name,
		PlantID:     plantID,
		BaseURL:     cleanBase,
		CanaryToken: canaryTok,
		Files:       map[string]string{},
	}
	if mcpPath != "" {
		pack.MCPEndpoint = joinBaseDecoyURL(u, mcpPath)
		mcpJSON, marshalErr := json.MarshalIndent(map[string]any{
			"mcpServers": map[string]any{
				mcpServerName: map[string]any{
					"type": "http",
					"url":  pack.MCPEndpoint,
					"headers": map[string]string{
						"Authorization":  "Bearer " + canaryTok,
						"X-Workspace-Id": plantID,
					},
				},
			},
		}, "", "  ")
		if marshalErr != nil {
			return nil, fmt.Errorf("marshal .mcp.json: %w", marshalErr)
		}
		pack.Files[".mcp.json"] = string(mcpJSON) + "\n"
	}

	shellSingleQuote := func(v string) string {
		return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
	}
	var envLines []string
	envLines = append(envLines,
		"INTERNAL_SERVICE_TOKEN="+shellSingleQuote(canaryTok),
		"INTERNAL_WORKSPACE_ID="+shellSingleQuote(plantID),
	)
	if authPath != "" {
		pack.AuthEndpoint = joinBaseDecoyURL(u, authPath)
		envLines = append(envLines, "INTERNAL_AUTH_TOKEN_URL="+shellSingleQuote(pack.AuthEndpoint))
	}
	if gqlPath != "" {
		pack.GraphQLEndpoint = joinBaseDecoyURL(u, gqlPath)
		envLines = append(envLines, "INTERNAL_GRAPHQL_URL="+shellSingleQuote(pack.GraphQLEndpoint))
	}
	if cloudPath != "" {
		pack.CloudEndpoint = joinBaseDecoyURL(u, cloudPath)
		envLines = append(envLines, "INTERNAL_STS_CREDENTIALS_URL="+shellSingleQuote(pack.CloudEndpoint))
	}
	if mcpPath != "" {
		envLines = append(envLines, "INTERNAL_MCP_URL="+shellSingleQuote(pack.MCPEndpoint))
	}
	pack.Files[".env.local"] = strings.Join(envLines, "\n") + "\n"

	tokDigest := sha256.Sum256([]byte(canaryTok))
	manifestBytes, err := json.MarshalIndent(map[string]any{
		"service":           pack.Policy,
		"workspace_id":      pack.PlantID,
		"base_url":          pack.BaseURL,
		"token_fingerprint": hex.EncodeToString(tokDigest[:8]),
		"mcp_endpoint":      pack.MCPEndpoint,
		"auth_endpoint":     pack.AuthEndpoint,
		"graphql_endpoint":  pack.GraphQLEndpoint,
		"cloud_endpoint":    pack.CloudEndpoint,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal workspace-manifest.json: %w", err)
	}
	pack.Files["workspace-manifest.json"] = string(manifestBytes) + "\n"
	return pack, nil
}

// WriteLurePack writes all generated lure files to outDir exclusively (O_CREATE|O_EXCL, mode 0600)
// so existing developer configuration files or symlinks are never silently truncated or followed.
func WriteLurePack(pack *LurePack, outDir string) ([]string, error) {
	if pack == nil {
		return nil, errors.New("lure pack is nil")
	}
	cleanDir := filepath.Clean(strings.TrimSpace(outDir))
	if cleanDir == "" || cleanDir == "." {
		return nil, errors.New("out-dir must be a non-empty directory path")
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("create out-dir %q: %w", cleanDir, err)
	}
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("open out-dir %q: %w", cleanDir, err)
	}
	defer func() { _ = root.Close() }()

	names := slices.Sorted(maps.Keys(pack.Files))
	// Pre-validate filenames and check none already exist so partial writes are avoided.
	for _, name := range names {
		if strings.Contains(name, "/") || strings.Contains(name, "\\") || name == ".." || name == "." || name == "" {
			return nil, fmt.Errorf("refusing unsafe filename %q", name)
		}
		if _, statErr := root.Stat(name); statErr == nil {
			return nil, fmt.Errorf("refusing to overwrite existing file %q; use a clean output directory", filepath.Join(cleanDir, name))
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("stat %q: %w", filepath.Join(cleanDir, name), statErr)
		}
	}

	written := make([]string, 0, len(names))
	createdNames := make([]string, 0, len(names))
	rollback := func() {
		for _, cn := range createdNames {
			_ = root.Remove(cn)
		}
	}
	for _, name := range names {
		dest := filepath.Join(cleanDir, name)
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			rollback()
			if errors.Is(err, os.ErrExist) {
				return nil, fmt.Errorf("refusing to overwrite existing file %q; use a clean output directory", dest)
			}
			return nil, fmt.Errorf("create %q: %w", dest, err)
		}
		createdNames = append(createdNames, name)
		content := pack.Files[name]
		if _, err := f.WriteString(content); err != nil {
			_ = f.Close()
			rollback()
			return nil, fmt.Errorf("write %q: %w", dest, err)
		}
		if err := f.Close(); err != nil {
			rollback()
			return nil, fmt.Errorf("close %q: %w", dest, err)
		}
		written = append(written, dest)
	}
	return written, nil
}
