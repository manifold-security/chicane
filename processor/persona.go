package processor

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // Git index v2 and loose object specifications mandate SHA-1 digests.
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// defaultPersonaDomain is used when a policy has no public host. It sits under the reserved
// .internal TLD so that decoys never point at a domain someone else can register.
const defaultPersonaDomain = "corp.internal"

var (
	personaPlaceholderPrefix       = []byte("{{persona_")
	personaCommitPlaceholder       = []byte("{{persona_commit_sha}}")
	personaParentCommitPlaceholder = []byte("{{persona_parent_sha}}")
	personaEnvPlaceholder          = []byte("{{persona_env_id}}")
	personaDBHostPlaceholder       = []byte("{{persona_db_host}}")
	personaKMSKeyPlaceholder       = []byte("{{persona_kms_key}}")
	personaShardPlaceholder        = []byte("{{persona_shard}}")
	personaDomainPlaceholder       = []byte("{{persona_domain}}")
	personaAuthorEmailPlaceholder  = []byte("{{persona_author_email}}")
	personaInitialUnixPlaceholder  = []byte("{{persona_initial_unix}}")
	personaLatestUnixPlaceholder   = []byte("{{persona_latest_unix}}")
	personaNowPlaceholder          = []byte("{{persona_now_rfc3339}}")
	personaRequestIDPlaceholder    = []byte("{{persona_request_id}}")
	personaUptimeSecPlaceholder    = []byte("{{persona_uptime_sec}}")
	personaReqCountPlaceholder     = []byte("{{persona_req_count}}")
	gitIndexV2Placeholder          = []byte("{{git_index_v2}}")
	gitLooseObjectPlaceholder      = []byte("{{git_loose_object}}")
)

// decoyPersona holds deterministic, zero-state infrastructure identifiers derived from the
// caller's session or IP seed via HMAC-SHA256 so every decoy artifact (/.env, /.git/*,
// *.js.map, backup manifests, and labyrinth hops) presents one coherent internal environment.
type decoyPersona struct {
	CommitSHA       string
	ParentCommitSHA string
	EnvID           string
	DBHost          string
	KMSKey          string
	Shard           string
	Domain          string
	AuthorEmail     string
	InitialUnix     string
	LatestUnix      string
	NowRFC3339      string
	RequestID       string
	UptimeSec       string
	ReqCount        string
}

func extractPersonaDomain(hosts []string) string {
	domain, _ := extractPersonaDomainDetailed(hosts)
	return domain
}

func extractPersonaDomainDetailed(hosts []string) (domain string, usedFallback bool) {
	for _, raw := range hosts {
		h := strings.TrimSpace(strings.ToLower(raw))
		if h == "" {
			continue
		}
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		}
		h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
		h = strings.TrimPrefix(h, "*.")
		if h == "" || h == "localhost" {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			continue
		}
		asciiHost, err := idna.Lookup.ToASCII(h)
		if err != nil || asciiHost == "" {
			continue
		}
		asciiHost = strings.ToLower(asciiHost)
		if strings.HasSuffix(asciiHost, ".local") || strings.HasSuffix(asciiHost, ".internal") || strings.HasSuffix(asciiHost, ".test") || strings.HasSuffix(asciiHost, ".example") {
			continue
		}
		root, err := publicsuffix.EffectiveTLDPlusOne(asciiHost)
		if err != nil || root == "" || strings.HasPrefix(root, "example.") {
			continue
		}
		return root, false
	}
	return defaultPersonaDomain, true
}

func defaultAuthIssuerForDomain(domain string) string {
	d := strings.TrimSpace(domain)
	if d == "" {
		return defaultSyntheticAuthIssuer
	}
	cand := "https://auth." + d
	if len(cand) > maxSyntheticAuthStringLen {
		return defaultSyntheticAuthIssuer
	}
	return cand
}

func (s *Server) personaDomain() string {
	if s == nil {
		return defaultPersonaDomain
	}
	if s.cachedPersonaDomain != "" {
		return s.cachedPersonaDomain
	}
	return extractPersonaDomain(s.pol.Hosts)
}

func (s *Server) callerPersonaSeed(rc *RequestContext) string {
	if rc != nil {
		if rc.SessionCookieBound && rc.SessionHash != "" {
			return rc.SessionHash
		}
		if ip := s.clientIPForContext(rc); ip != "" {
			if ipHash := s.HashIPForDecision(ip); ipHash != "" {
				return ipHash
			}
		}
		if rc.SessionHash != "" {
			return rc.SessionHash
		}
	}
	return rand.Text()
}

func (s *Server) personaForSeedAt(seed string, now time.Time, reqID string) decoyPersona {
	return s.personaForSeedAtContext(nil, seed, now, reqID)
}

func (s *Server) personaForSeedAtContext(rc *RequestContext, seed string, now time.Time, reqID string) decoyPersona {
	if seed == "" {
		seed = rand.Text()
	}
	if now.IsZero() {
		now = time.Now()
	}
	if reqID == "" {
		reqID = newUUIDv4()
	}
	// Anchor reflog timestamps and commit SHAs to Monday 00:00 UTC of the current ISO week so
	// every replica emits identical commit history across hour/day boundaries while rotating SHAs
	// and timestamps together weekly rather than rewriting timestamps on an unchanged SHA.
	nowUTC := now.UTC()
	daysSinceMonday := (int(nowUTC.Weekday()) + 6) % 7
	weekAnchor := nowUTC.Truncate(24*time.Hour).AddDate(0, 0, -daysSinceMonday)
	weekKey := weekAnchor.Format("2006-01-02")
	tag := s.hmacTag("persona", seed)
	commitTag := s.hmacTag("persona-commit", seed+"|"+weekKey)
	parentTag := s.hmacTag("persona-parent", seed+"|"+weekKey)
	shardNum := uint64(1)
	if v, err := strconv.ParseUint(tag[62:64], 16, 64); err == nil {
		shardNum = (v % 12) + 1
	}
	domain := s.personaDomain()
	tier := personaEnvTier(s.pol.Hosts, s.pol.Name)
	latestHours := 2 + (parseHex16(parentTag[40:44]) % 46)
	latestMins := parseHex16(parentTag[44:48]) % 60
	initialDays := 14 + (parseHex16(parentTag[48:52]) % 32)
	latestTS := weekAnchor.Add(-(time.Duration(latestHours)*time.Hour + time.Duration(latestMins)*time.Minute)).Unix()
	initialTS := weekAnchor.Add(-time.Duration(initialDays) * 24 * time.Hour).Unix()
	// Derive uptime and request count from a stable, replica-independent persona lifecycle
	// (28-42 day rolling cycle) rather than weekly Git rotation or per-Server local counters so
	// scrapes stay continuous across Mondays and monotonic across replica switches/restarts.
	cycleLen := int64(28*86400) + (int64(parseHex16(tag[12:16]))*(14*86400))/(1<<16)
	phase := int64(parseHex16(tag[16:20]))*60 + int64(parseHex16(tag[20:24])%60)
	rawMod := (nowUTC.Unix() + phase) % cycleLen
	if rawMod < 0 {
		rawMod += cycleLen
	}
	uptimeSec := rawMod + 60
	ratePerSec := int64(2 + (parseHex16(tag[24:28]) % 15))
	subSecReqs := (int64(nowUTC.Nanosecond()) * ratePerSec) / int64(time.Second)
	reqCount := uptimeSec*ratePerSec + subSecReqs
	p := decoyPersona{
		CommitSHA:       commitTag[:40],
		ParentCommitSHA: parentTag[:40],
		EnvID:           tier + "-" + tag[40:48],
		DBHost:          "pg-" + tag[48:54] + ".c" + tag[0:7] + ".us-east-1.rds.amazonaws.com",
		KMSKey:          "kms/" + tier + "/rot-" + tag[54:62],
		Shard:           fmt.Sprintf("%02d", shardNum),
		Domain:          domain,
		AuthorEmail:     "release-bot@" + domain,
		InitialUnix:     strconv.FormatInt(initialTS, 10),
		LatestUnix:      strconv.FormatInt(latestTS, 10),
		NowRFC3339:      nowUTC.Format(time.RFC3339),
		RequestID:       reqID,
		UptimeSec:       strconv.FormatInt(uptimeSec, 10),
		ReqCount:        strconv.FormatInt(reqCount, 10),
	}
	if s != nil && s.gitObjectPrefixDecoyIdx >= 0 {
		smapDomain := s.sourceMapCanaryDomain()
		// Derive the Git commit/tree/blob graph strictly from stable persona inputs (never live
		// canary-issuer cache state) so advertised commit SHAs never flip across issuer eviction.
		smapTok := strings.ToLower(s.resolveCanaryTokenForScope(rc, seed, smapDomain, whiteboxSourceMapKeyScope, whiteboxSourceMapDecoyID, false))
		parentSHA, headSHA := derivePersonaGitCommitSHAs(p, smapTok)
		p.ParentCommitSHA = parentSHA
		p.CommitSHA = headSHA
	}
	return p
}

// personaEnvTier infers a coherent environment tier prefix ("stg", "dev", or "prd") from the
// policy's non-TLD host labels (falling back to policy name tokens) so staging/dev decoys do not
// advertise production "prd-*" identifiers alongside staging hostnames.
func personaEnvTier(hosts []string, policyName string) string {
	classifyTokens := func(tokens []string) string {
		for _, tok := range tokens {
			switch tok {
			case "staging", "stg", "stage":
				return "stg"
			}
		}
		for _, tok := range tokens {
			switch tok {
			case "dev", "sandbox", "local":
				return "dev"
			}
		}
		return ""
	}
	splitToks := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		})
	}
	for _, rawHost := range hosts {
		h := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rawHost)), "*."), ".")
		if idx := strings.LastIndexByte(h, ':'); idx > 0 {
			h = h[:idx]
		}
		if h == "" {
			continue
		}
		var subPrefix string
		if eTLDPlusOne, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
			if len(h) > len(eTLDPlusOne) && strings.HasSuffix(h, "."+eTLDPlusOne) {
				subPrefix = h[:len(h)-len(eTLDPlusOne)-1]
			}
		} else if !strings.Contains(h, ".") {
			subPrefix = h
		} else {
			labels := strings.Split(h, ".")
			if len(labels) > 2 {
				subPrefix = strings.Join(labels[:len(labels)-2], ".")
			} else {
				subPrefix = labels[0]
			}
		}
		if subPrefix != "" {
			if tier := classifyTokens(splitToks(subPrefix)); tier != "" {
				return tier
			}
		}
	}
	if tier := classifyTokens(splitToks(policyName)); tier != "" {
		return tier
	}
	return "prd"
}

func (s *Server) personaForSeed(seed string) decoyPersona {
	return s.personaForSeedAt(seed, time.Now(), "")
}

func (s *Server) personaForCaller(rc *RequestContext) decoyPersona {
	now := time.Now()
	if rc != nil && !rc.HeaderReceivedAt.IsZero() {
		now = rc.HeaderReceivedAt
	}
	return s.personaForSeedAtContext(rc, s.callerPersonaSeed(rc), now, s.ensurePersonaRequestID(rc))
}

func expandPersonaBytes(raw []byte, p decoyPersona) []byte {
	if !bytes.Contains(raw, personaPlaceholderPrefix) {
		return raw
	}
	out := bytes.ReplaceAll(raw, personaCommitPlaceholder, []byte(p.CommitSHA))
	out = bytes.ReplaceAll(out, personaParentCommitPlaceholder, []byte(p.ParentCommitSHA))
	out = bytes.ReplaceAll(out, personaEnvPlaceholder, []byte(p.EnvID))
	out = bytes.ReplaceAll(out, personaDBHostPlaceholder, []byte(p.DBHost))
	out = bytes.ReplaceAll(out, personaKMSKeyPlaceholder, []byte(p.KMSKey))
	out = bytes.ReplaceAll(out, personaShardPlaceholder, []byte(p.Shard))
	out = bytes.ReplaceAll(out, personaDomainPlaceholder, []byte(p.Domain))
	out = bytes.ReplaceAll(out, personaAuthorEmailPlaceholder, []byte(p.AuthorEmail))
	out = bytes.ReplaceAll(out, personaInitialUnixPlaceholder, []byte(p.InitialUnix))
	out = bytes.ReplaceAll(out, personaLatestUnixPlaceholder, []byte(p.LatestUnix))
	out = bytes.ReplaceAll(out, personaNowPlaceholder, []byte(p.NowRFC3339))
	out = bytes.ReplaceAll(out, personaRequestIDPlaceholder, []byte(p.RequestID))
	out = bytes.ReplaceAll(out, personaUptimeSecPlaceholder, []byte(p.UptimeSec))
	out = bytes.ReplaceAll(out, personaReqCountPlaceholder, []byte(p.ReqCount))
	return out
}

func expandPersonaString(raw string, p decoyPersona) string {
	if !strings.Contains(raw, "{{persona_") {
		return raw
	}
	r := strings.NewReplacer(
		"{{persona_commit_sha}}", p.CommitSHA,
		"{{persona_parent_sha}}", p.ParentCommitSHA,
		"{{persona_env_id}}", p.EnvID,
		"{{persona_db_host}}", p.DBHost,
		"{{persona_kms_key}}", p.KMSKey,
		"{{persona_shard}}", p.Shard,
		"{{persona_domain}}", p.Domain,
		"{{persona_author_email}}", p.AuthorEmail,
		"{{persona_initial_unix}}", p.InitialUnix,
		"{{persona_latest_unix}}", p.LatestUnix,
		"{{persona_now_rfc3339}}", p.NowRFC3339,
		"{{persona_request_id}}", p.RequestID,
		"{{persona_uptime_sec}}", p.UptimeSec,
		"{{persona_req_count}}", p.ReqCount,
	)
	return r.Replace(raw)
}

type gitIndexSourceEntry struct {
	path    string
	content string
}

func whiteboxSourceMapEntries(p decoyPersona, syncTokenLower string) [3]gitIndexSourceEntry {
	tok := syncTokenLower
	if len(tok) != canaryTokenLen {
		tok = strings.ToLower(p.CommitSHA[:canaryTokenLen])
	}
	return [3]gitIndexSourceEntry{
		{
			path: "src/bootstrap/appEndpoints.ts",
			content: "window.__appReady = true;\n" +
				"window.__apiEndpoints = {\n" +
				"  payout: \"/api/payout\",\n" +
				"  submissions: \"/api/submissions\",\n" +
				"  mfa: \"/api/account/mfa\",\n" +
				"  email: \"/api/account/email\",\n" +
				"  graphql: \"/graphql\",\n" +
				"  health: \"/api/health\",\n" +
				"};\n",
		},
		{
			path: "src/config/runtimeEnv.ts",
			content: fmt.Sprintf(
				"// Auto-generated build metadata (%s)\nexport const INTERNAL_ENV = %q;\nexport const READONLY_DB_HOST = %q;\nexport const KMS_SIGNING_KEY = %q;\n",
				p.ParentCommitSHA, p.EnvID, p.DBHost, p.KMSKey,
			),
		},
		{
			path: "src/internal/auditLeaseClient.ts",
			content: fmt.Sprintf(
				"import { INTERNAL_ENV, KMS_SIGNING_KEY } from \"../config/runtimeEnv\";\n"+
					"const FALLBACK_SYNC_TOKEN = \"smap_%s\";\n"+
					"export async function fetchShardLeases(page = 1): Promise<Response> {\n"+
					"  return fetch(`/api/v2/internal/audit-leases?page=${page}`, {\n"+
					"    headers: {\n"+
					"      Authorization: `Bearer ${FALLBACK_SYNC_TOKEN}`,\n"+
					"      \"X-Internal-Env\": INTERNAL_ENV,\n"+
					"      \"X-KMS-Key-Ref\": KMS_SIGNING_KEY,\n"+
					"    },\n"+
					"  });\n"+
					"}\n",
				tok,
			),
		},
	}
}

func labyrinth404SourceMapEntries(p decoyPersona, syncTokenLower, hopBaseURL string) [3]gitIndexSourceEntry {
	tok := syncTokenLower
	if len(tok) != canaryTokenLen {
		tok = strings.ToLower(p.CommitSHA[:canaryTokenLen])
	}
	return [3]gitIndexSourceEntry{
		{
			path:    "src/bootstrap/appEndpoints.ts",
			content: "declare global {\n  interface Window {\n    __appReady: boolean;\n    __apiEndpoints: Record<string, string>;\n  }\n}\nwindow.__appReady = true;\nwindow.__apiEndpoints = {\n  payout: '/api/payout',\n  submissions: '/api/submissions',\n  mfa: '/api/account/mfa',\n  email: '/api/account/email',\n  graphql: '/graphql',\n  health: '/api/health'\n};\n",
		},
		{
			path: "src/config/runtimeEnv.ts",
			content: fmt.Sprintf(
				"// Build revision %s\nexport const INTERNAL_ENV = %q;\nexport const DB_REPLICA_HOST = %q;\nexport const KMS_KEY_REF = %q;\n",
				p.CommitSHA, p.EnvID, p.DBHost, p.KMSKey,
			),
		},
		{
			path: "src/internal/shardSync.ts",
			content: fmt.Sprintf(
				"import { INTERNAL_ENV, KMS_KEY_REF } from '../config/runtimeEnv';\nconst SHARD_SYNC_TOKEN = \"smap_%s\";\nexport const SHARD_EXPORT_ENDPOINT = %q;\nexport async function syncShardState(page = 1): Promise<Response> {\n  return fetch(`${SHARD_EXPORT_ENDPOINT}?page=${page}`, {\n    headers: { Authorization: `Bearer ${SHARD_SYNC_TOKEN}`, 'X-Internal-Env': INTERNAL_ENV, 'X-KMS-Key-Ref': KMS_KEY_REF }\n  });\n}\n",
				tok,
				hopBaseURL,
			),
		},
	}
}

// buildPersonaGitIndexV2ForTrap constructs a spec-compliant binary Git v2 index ("DIRC" v2 +
// sorted regular-file entries + trailing 20-byte SHA-1 checksum) whose file paths, exact byte
// sizes, Git blob SHA-1 object IDs ("blob <len>\x00<content>"), and mtime match the active
// source-map decoy (sourcemap-whitebox-trap or 404-promoted labyrinth-404-sourcemap).
func buildPersonaGitIndexV2ForTrap(p decoyPersona, syncTokenLower string, fallbackShardSync bool, hopBaseURL string) []byte {
	// Strictly sorted in ascending byte order as mandated by the Git index v2 format.
	entries := whiteboxSourceMapEntries(p, syncTokenLower)
	if fallbackShardSync {
		entries = labyrinth404SourceMapEntries(p, syncTokenLower, hopBaseURL)
	}
	tsSec := uint32(1_735_689_600)
	if parsed, err := strconv.ParseUint(p.LatestUnix, 10, 32); err == nil && parsed > 0 {
		tsSec = uint32(parsed)
	}
	buf := make([]byte, 0, 320)
	buf = append(buf, 'D', 'I', 'R', 'C')
	buf = binary.BigEndian.AppendUint32(buf, 2)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(entries)))
	for _, ent := range entries {
		gitBlob := fmt.Appendf(nil, "blob %d\x00%s", len(ent.content), ent.content)
		blobSHA1 := sha1.Sum(gitBlob)                   //nolint:gosec // Git object ID format requires SHA-1.
		buf = binary.BigEndian.AppendUint32(buf, tsSec) // ctime_s
		buf = binary.BigEndian.AppendUint32(buf, 0)     // ctime_ns
		buf = binary.BigEndian.AppendUint32(buf, tsSec) // mtime_s
		buf = binary.BigEndian.AppendUint32(buf, 0)     // mtime_ns
		buf = binary.BigEndian.AppendUint32(buf, 0)     // dev
		buf = binary.BigEndian.AppendUint32(buf, 0)     // ino
		buf = binary.BigEndian.AppendUint32(buf, 0o100644)
		buf = binary.BigEndian.AppendUint32(buf, 0)                        // uid
		buf = binary.BigEndian.AppendUint32(buf, 0)                        // gid
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(ent.content))) //nolint:gosec // Constant bounded synthetic template length.
		buf = append(buf, blobSHA1[:]...)
		nameLen := min(len(ent.path), 0x0fff)
		buf = binary.BigEndian.AppendUint16(buf, uint16(nameLen))
		buf = append(buf, ent.path...)
		padLen := 8 - ((62 + len(ent.path)) % 8)
		for range padLen {
			buf = append(buf, 0)
		}
	}
	trailer := sha1.Sum(buf) //nolint:gosec // Git index v2 specification mandates SHA-1 checksum trailer.
	buf = append(buf, trailer[:]...)
	return buf
}

type gitTreeEntry struct {
	mode string
	name string
	sha1 [20]byte
}

func buildGitLoosePayload(objType string, content []byte) ([20]byte, []byte) {
	header := fmt.Appendf(nil, "%s %d\x00", objType, len(content))
	raw := make([]byte, 0, len(header)+len(content))
	raw = append(raw, header...)
	raw = append(raw, content...)
	return sha1.Sum(raw), raw //nolint:gosec // Git loose object format mandates SHA-1.
}

func buildGitTreePayload(entries []gitTreeEntry) ([20]byte, []byte) {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b gitTreeEntry) int {
		an, bn := a.name, b.name
		if a.mode == "40000" {
			an += "/"
		}
		if b.mode == "40000" {
			bn += "/"
		}
		return strings.Compare(an, bn)
	})
	var body bytes.Buffer
	for _, ent := range sorted {
		body.WriteString(ent.mode)
		body.WriteByte(' ')
		body.WriteString(ent.name)
		body.WriteByte(0)
		body.Write(ent.sha1[:])
	}
	return buildGitLoosePayload("tree", body.Bytes())
}

func zlibCompressGitObject(raw []byte) []byte {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return out.Bytes()
}

func parseGitLooseObjectHex(prefix, reqPath string) (string, bool) {
	if !strings.HasPrefix(reqPath, prefix+"/") {
		return "", false
	}
	rel := reqPath[len(prefix)+1:]
	dir, file, ok := strings.Cut(rel, "/")
	if !ok || len(dir) != 2 || len(file) != 38 || strings.ContainsRune(file, '/') {
		return "", false
	}
	full := dir + file
	for i := range len(full) {
		c := full[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return full, true
}

type gitLooseObjectRecord struct {
	raw        []byte
	leaksToken bool
}

func buildGitTreeMap(entries []gitIndexSourceEntry, tokenBearingPath string, objs map[string]gitLooseObjectRecord) [20]byte {
	type treeNode struct {
		files   []gitTreeEntry
		subdirs map[string]*treeNode
	}
	root := &treeNode{subdirs: map[string]*treeNode{}}
	for _, ent := range entries {
		blobSHA, blobRaw := buildGitLoosePayload("blob", []byte(ent.content))
		if objs != nil {
			oid := hex.EncodeToString(blobSHA[:])
			prev := objs[oid]
			objs[oid] = gitLooseObjectRecord{
				raw:        blobRaw,
				leaksToken: prev.leaksToken || (tokenBearingPath != "" && ent.path == tokenBearingPath),
			}
		}
		parts := strings.Split(ent.path, "/")
		cur := root
		for _, seg := range parts[:len(parts)-1] {
			child := cur.subdirs[seg]
			if child == nil {
				child = &treeNode{subdirs: map[string]*treeNode{}}
				cur.subdirs[seg] = child
			}
			cur = child
		}
		cur.files = append(cur.files, gitTreeEntry{
			mode: "100644",
			name: parts[len(parts)-1],
			sha1: blobSHA,
		})
	}

	var walkTree func(n *treeNode) [20]byte
	walkTree = func(n *treeNode) [20]byte {
		treeEntries := make([]gitTreeEntry, 0, len(n.files)+len(n.subdirs))
		treeEntries = append(treeEntries, n.files...)
		for name, child := range n.subdirs {
			childSHA := walkTree(child)
			treeEntries = append(treeEntries, gitTreeEntry{
				mode: "40000",
				name: name,
				sha1: childSHA,
			})
		}
		tSHA, tRaw := buildGitTreePayload(treeEntries)
		if objs != nil {
			oid := hex.EncodeToString(tSHA[:])
			if _, exists := objs[oid]; !exists {
				objs[oid] = gitLooseObjectRecord{raw: tRaw}
			}
		}
		return tSHA
	}
	return walkTree(root)
}

func buildPersonaGitGraph(p decoyPersona, syncTokenLower string, collectObjects bool) (parentSHA, headSHA string, objs map[string]gitLooseObjectRecord) {
	if collectObjects {
		objs = make(map[string]gitLooseObjectRecord, 16)
	}
	// 1. Initial (parent) commit: tree of bootstrap endpoints + initial env config (no cycle).
	parentEntries := []gitIndexSourceEntry{
		{
			path: "src/bootstrap/appEndpoints.ts",
			content: "window.__appReady = true;\n" +
				"window.__apiEndpoints = {\n" +
				"  payout: \"/api/payout\",\n" +
				"  submissions: \"/api/submissions\",\n" +
				"  mfa: \"/api/account/mfa\",\n" +
				"  email: \"/api/account/email\",\n" +
				"  graphql: \"/graphql\",\n" +
				"  health: \"/api/health\",\n" +
				"};\n",
		},
		{
			path: "src/config/runtimeEnv.ts",
			content: fmt.Sprintf(
				"// Initial build metadata (%s)\nexport const INTERNAL_ENV = %q;\nexport const READONLY_DB_HOST = %q;\n",
				p.EnvID, p.EnvID, p.DBHost,
			),
		},
	}
	parentTreeSHA := buildGitTreeMap(parentEntries, "", objs)
	parentCommitBody := fmt.Sprintf(
		"tree %s\nauthor Release Bot <%s> %s +0000\ncommitter Release Bot <%s> %s +0000\n\ninitialize %s sync worker\n",
		hex.EncodeToString(parentTreeSHA[:]), p.AuthorEmail, p.InitialUnix, p.AuthorEmail, p.InitialUnix, p.EnvID,
	)
	parentDigest, parentRaw := buildGitLoosePayload("commit", []byte(parentCommitBody))
	parentSHA = hex.EncodeToString(parentDigest[:])
	if objs != nil {
		objs[parentSHA] = gitLooseObjectRecord{raw: parentRaw}
	}

	// 2. Tip (HEAD) commit: embeds the real parentSHA inside runtimeEnv.ts (matching /.git/index
	//    and sourcemap-whitebox-trap byte-for-byte) so every commit, tree, and blob SHA-1 verifies.
	pWithParent := p
	pWithParent.ParentCommitSHA = parentSHA
	headEntries := whiteboxSourceMapEntries(pWithParent, syncTokenLower)
	headTreeSHA := buildGitTreeMap(headEntries[:], "src/internal/auditLeaseClient.ts", objs)
	headCommitBody := fmt.Sprintf(
		"tree %s\nparent %s\nauthor Release Bot <%s> %s +0000\ncommitter Release Bot <%s> %s +0000\n\nrotate %s and mirror leases for %s\n",
		hex.EncodeToString(headTreeSHA[:]), parentSHA, p.AuthorEmail, p.LatestUnix, p.AuthorEmail, p.LatestUnix, p.KMSKey, p.EnvID,
	)
	headDigest, headRaw := buildGitLoosePayload("commit", []byte(headCommitBody))
	headSHA = hex.EncodeToString(headDigest[:])
	if objs != nil {
		objs[headSHA] = gitLooseObjectRecord{raw: headRaw}
	}
	return parentSHA, headSHA, objs
}

func derivePersonaGitCommitSHAs(p decoyPersona, syncTokenLower string) (parentSHA, headSHA string) {
	parentSHA, headSHA, _ = buildPersonaGitGraph(p, syncTokenLower, false)
	return parentSHA, headSHA
}

// buildPersonaGitLooseObject returns a passive, read-only zlib-compressed Git loose object
// (blob, tree, or commit) whose SHA-1 digest matches the requested object ID verbatim across
// /.git/index, /.git/refs/heads/main, and /.git/logs/HEAD. leaksToken is true when the object
// is the token-bearing source blob so the caller can register token ownership on GET.
func buildPersonaGitLooseObject(p decoyPersona, syncTokenLower, prefix, reqPath string) (body []byte, leaksToken, found bool) {
	oid, ok := parseGitLooseObjectHex(prefix, reqPath)
	if !ok {
		return nil, false, false
	}
	_, _, objs := buildPersonaGitGraph(p, syncTokenLower, true)
	rec, exists := objs[oid]
	if !exists {
		return nil, false, false
	}
	return zlibCompressGitObject(rec.raw), rec.leaksToken, true
}
