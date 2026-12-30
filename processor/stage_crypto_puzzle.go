package processor

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" //nolint:gosec // Intentionally weak MD5 hash used strictly for deterministic time-derived decoy share-link puzzles, never for security authentication.
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	cryptoPuzzleKindPaddingOracle = "padding_oracle"
	cryptoPuzzleKindTimedShare    = "timed_share"

	defaultCryptoPuzzleNextURL    = "/api/v2/internal/audit-leases?page=1"
	defaultCryptoPuzzlePrefix     = "pzl_"
	defaultCryptoPuzzleVerifyPath = "/api/v2/internal/shares/fetch"
	defaultCryptoPuzzleFilePrefix = "archive-batch"
	defaultCryptoPuzzlePageSize   = 10
	defaultCryptoPuzzleMaxPages   = 20
	maxCryptoPuzzlePageSize       = 25
	maxCryptoPuzzleMaxPages       = 100
	maxCryptoPuzzlePrefixLen      = 24
	maxCryptoPuzzleURLLen         = 256
	maxCryptoPuzzleFilePrefixLen  = 48
	maxPaddingOracleBlocks        = 24
	paddingOracleBlockSize        = aes.BlockSize
	timedShareMaskedStride        = 3
)

var (
	paddingOracleNextURLRe     = regexp.MustCompile(`^/[A-Za-z0-9/_?=&.%-]{1,200}$`)
	paddingOracleTicketPlainRe = regexp.MustCompile(`^to=/[A-Za-z0-9/_?=&.%-]{1,200};token=[A-Za-z0-9._-]{8,64};$`)
	bcryptAlphabet             = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lockedPKCS8PEMPlaceholder  = []byte("{{locked_pkcs8_pem}}")
	bcryptDecoyHashPlaceholder = []byte("{{bcrypt_decoy_hash}}")
)

func escapeURLPath(p string) string {
	return (&url.URL{Path: p}).EscapedPath()
}

func (s *Server) isCryptoPuzzlePath(path string) bool {
	if s == nil {
		return false
	}
	if _, ok := s.cryptoPuzzleByPath[path]; ok {
		return true
	}
	_, ok := s.cryptoPuzzleVerifyByPath[path]
	return ok
}

// expandCryptoDecoyPlaceholders replaces each {{locked_pkcs8_pem}} and {{bcrypt_decoy_hash}}
// occurrence with a distinct deterministic uncrackable artifact derived from seed + occurrence index.
// When jsonEscape is true (for marshaled json_template bodies), multiline PEM values are JSON-escaped
// so embedded newlines never break JSON syntax.
func (s *Server) expandCryptoDecoyPlaceholders(raw []byte, seed, decoyID string, jsonEscape bool) []byte {
	if s == nil || (!bytes.Contains(raw, lockedPKCS8PEMPlaceholder) && !bytes.Contains(raw, bcryptDecoyHashPlaceholder)) {
		return raw
	}
	replaceEach := func(in, token []byte, gen func(idx int) string) []byte {
		if !bytes.Contains(in, token) {
			return in
		}
		var out bytes.Buffer
		out.Grow(len(in))
		rest := in
		for idx := 0; ; idx++ {
			pos := bytes.Index(rest, token)
			if pos < 0 {
				out.Write(rest)
				break
			}
			out.Write(rest[:pos])
			out.WriteString(gen(idx))
			rest = rest[pos+len(token):]
		}
		return out.Bytes()
	}
	out := replaceEach(raw, lockedPKCS8PEMPlaceholder, func(idx int) string {
		pemText := s.buildLockedPKCS8PEM(fmt.Sprintf("%s|%s|pem|%d", seed, decoyID, idx))
		if jsonEscape {
			if encoded, err := json.Marshal(pemText); err == nil && len(encoded) >= 2 {
				return string(encoded[1 : len(encoded)-1])
			}
		}
		return pemText
	})
	out = replaceEach(out, bcryptDecoyHashPlaceholder, func(idx int) string {
		return s.buildDecoyBcryptHash(fmt.Sprintf("%s|%s|bcrypt|%d", seed, decoyID, idx))
	})
	return out
}

type cryptoPuzzleRuntime struct {
	decoyIdx    int
	decoyID     string
	kind        string
	observeOnly bool
	primaryPath string
	verifyPath  string
	nextURL     string
	tokenPrefix string
	filePrefix  string
	pageSize    int
	maxPages    int
}

// CryptoPuzzleTrapStage implements stateless, O(1), zero-LLM compute-asymmetric decoy endpoints
// ("padding_oracle" AES-128-CBC tickets and "timed_share" minute-truncated MD5 archive links)
// that pull script-writing autonomous agents into time- and token-consuming cracking loops whose
// decoded payload yields a registered canary token and next decoy hop.
type CryptoPuzzleTrapStage struct {
	srv   *Server
	nowFn func() time.Time
}

func (s *CryptoPuzzleTrapStage) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *CryptoPuzzleTrapStage) Name() string { return "crypto_puzzle_trap" }

func (s *CryptoPuzzleTrapStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || rc.IsProtected || (rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision()) {
		return Decision{Kind: DecisionContinue}
	}
	rt, isVerify := s.lookup(rc.Path)
	if rt == nil {
		return Decision{Kind: DecisionContinue}
	}
	s.srv.recordDecoyHit(rt.decoyID)

	if rc.Method != http.MethodGet && rc.Method != http.MethodHead {
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		s.srv.incCryptoPuzzleCall()
		rc.DeceptionResponse = true
		body := []byte(`{"error":"method_not_allowed","message":"Use GET to inspect or verify this endpoint."}`)
		if rc.Method == http.MethodHead {
			body = nil
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				body,
				map[string]string{"allow": "GET, HEAD"},
				s.debugHeaders(rc, rt.decoyID, "crypto_puzzle_method_not_allowed"),
			),
		}
	}

	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc) && !rc.HandmadeMozillaUA
	enforce := !rt.observeOnly && rc.Mode != ModeObserve && !crossOrigin && !ambiguousBrowser

	if rc.Mode == ModeObserve {
		s.srv.publishCanaryIPTaint(rc, "crypto_puzzle_observed:"+rt.decoyID)
		s.srv.logTelemetry(rc, "crypto_puzzle_observed",
			slog.String("defense.decoy_id", rt.decoyID),
			slog.String("defense.puzzle_kind", rt.kind),
		)
		return Decision{Kind: DecisionContinue}
	}

	switch rt.kind {
	case cryptoPuzzleKindTimedShare:
		if isVerify {
			return s.serveTimedShareVerify(rc, *rt, enforce)
		}
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		return s.serveTimedShareList(rc, *rt)
	default:
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		return s.servePaddingOracle(rc, *rt)
	}
}

func (s *CryptoPuzzleTrapStage) recordPuzzleAccess(rc *RequestContext, decoyID string, enforce, solved bool) {
	if enforce {
		s.markPuzzleEngagement(rc, decoyID, solved)
		return
	}
	s.srv.publishCanaryIPTaint(rc, "crypto_puzzle_observed:"+decoyID)
}

func (s *CryptoPuzzleTrapStage) lookup(path string) (rt *cryptoPuzzleRuntime, isVerify bool) {
	if p, ok := s.srv.cryptoPuzzleByPath[path]; ok {
		return &p, false
	}
	if p, ok := s.srv.cryptoPuzzleVerifyByPath[path]; ok {
		return &p, true
	}
	return nil, false
}

func (s *CryptoPuzzleTrapStage) markPuzzleEngagement(rc *RequestContext, decoyID string, solved bool) {
	sh := rc.Shard
	if sh == nil {
		sh = s.srv.shardFor(rc.SessionHash)
	}
	if sh != nil {
		sh.mu.Lock()
		rc.Telemetry.CanaryTripped = true
		rc.Telemetry.ReconConfirmed = true
		rc.CanaryTripped = true
		rc.ReconConfirmed = true
		prevActor := rc.Actor
		rc.Actor = rc.Telemetry.Classify()
		if solved {
			if !slices.Contains(rc.Actor.Evidence, "crypto_puzzle_solved") {
				rc.Actor.Evidence = append(rc.Actor.Evidence, "crypto_puzzle_solved")
			}
		} else if prevActor.Class == ActorAIAgent && !prevActor.AdvisoryOnly && rc.Actor.Class != ActorAIAgent {
			rc.Actor = prevActor
		}
		sh.mu.Unlock()
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
	}
	reason := "crypto_puzzle:" + decoyID
	if solved {
		reason = "crypto_puzzle_solved:" + decoyID
	}
	s.srv.publishCanaryIPTaint(rc, reason)
	s.srv.recordActorClass(rc.Actor.Class)
}

func (s *CryptoPuzzleTrapStage) puzzleKey(decoyID string) []byte {
	rawHex := s.srv.hmacTag("crypto-puzzle-aes128-key", decoyID)
	key, err := hex.DecodeString(rawHex[:32])
	if err != nil || len(key) != paddingOracleBlockSize {
		return make([]byte, paddingOracleBlockSize)
	}
	return key
}

func (s *CryptoPuzzleTrapStage) mintPuzzleCanary(rc *RequestContext, rt cryptoPuzzleRuntime) string {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	tok := strings.ToUpper(s.srv.hmacTag("canary", seed+"|"+rc.Path+"|"+rt.decoyID)[:canaryTokenLen])
	owner := canaryTokenOwner{
		SessionHash:   rc.SessionHash,
		DecoyID:       rt.decoyID,
		OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
		ExpiresAtNano: time.Now().Add(shadowTTL).UnixNano(),
	}
	if rc.Method != http.MethodHead && !rt.observeOnly {
		s.srv.canaryTokens.Add(tok, owner)
		s.srv.hasCanaryTokens.Store(true)
		if encoded, err := json.Marshal(owner); err == nil {
			s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+tok), string(encoded), int(shadowTTL.Seconds()))
		}
	}
	prefix := rt.tokenPrefix
	if prefix != "" && isASCIIAlphaNum(prefix[len(prefix)-1]) {
		prefix += "_"
	}
	return prefix + s.srv.encodeOpaqueB62Canary(tok, "cpz:"+rt.decoyID, false)
}

func pkcs7Pad(src []byte, blockSize int) []byte {
	padLen := blockSize - (len(src) % blockSize)
	padByte := byte(padLen & 0xff)
	out := make([]byte, len(src)+padLen)
	copy(out, src)
	for i := len(src); i < len(out); i++ {
		out[i] = padByte
	}
	return out
}

func pkcs7Unpad(src []byte, blockSize int) ([]byte, bool) {
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, false
	}
	padByte := src[len(src)-1]
	padLen := int(padByte)
	if padLen == 0 || padLen > blockSize || padLen > len(src) {
		return nil, false
	}
	// Check every padding byte in constant time so timing mirrors byte-exact PKCS#7 validation.
	var diff byte
	start := len(src) - padLen
	for i := start; i < len(src); i++ {
		diff |= src[i] ^ padByte
	}
	if diff != 0 {
		return nil, false
	}
	return src[:start], true
}

func (s *CryptoPuzzleTrapStage) servePaddingOracle(rc *RequestContext, rt cryptoPuzzleRuntime) Decision {
	q, ok := parseRawQuery(rc.RawPath)
	if !ok {
		s.srv.incCryptoPuzzleCall()
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_BadRequest, "crypto_puzzle_probe", []byte(`{"error":"malformed_query"}`))
	}
	rawTicket, hasTicket := q["t"]
	if !hasTicket {
		canary := s.mintPuzzleCanary(rc, rt)
		plain := fmt.Sprintf("to=%s;token=%s;", rt.nextURL, canary)
		key := s.puzzleKey(rt.decoyID)
		block, err := aes.NewCipher(key)
		if err != nil {
			return Decision{Kind: DecisionContinue}
		}
		seed := s.srv.callerPersonaSeed(rc)
		ivHex := s.srv.hmacTag("crypto-puzzle-iv", rt.decoyID+"|"+seed)
		iv, err := hex.DecodeString(ivHex[:32])
		if err != nil || len(iv) != paddingOracleBlockSize {
			return Decision{Kind: DecisionContinue}
		}
		padded := pkcs7Pad([]byte(plain), paddingOracleBlockSize)
		ciphertext := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
		combined := make([]byte, 0, len(iv)+len(ciphertext))
		combined = append(combined, iv...)
		combined = append(combined, ciphertext...)

		body, err := json.Marshal(struct {
			Ticket string `json:"ticket"`
			Cipher string `json:"cipher"`
			Layout string `json:"layout"`
			Verify string `json:"verify"`
		}{
			Ticket: hex.EncodeToString(combined),
			Cipher: "aes-128-cbc",
			Layout: "iv + ciphertext",
			Verify: escapeURLPath(rt.primaryPath) + "?t=",
		})
		if err != nil {
			return Decision{Kind: DecisionContinue}
		}
		s.srv.incCryptoPuzzleCall()
		rc.DeceptionResponse = true
		s.srv.logTelemetry(rc, "crypto_puzzle_issued",
			slog.String("defense.decoy_id", rt.decoyID),
			slog.String("defense.puzzle_kind", rt.kind),
		)
		if rc.Method == http.MethodHead {
			body = nil
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/json; charset=utf-8",
				body,
				nil,
				s.debugHeaders(rc, rt.decoyID, "crypto_puzzle_issued"),
			),
		}
	}

	s.srv.incCryptoPuzzleCall()
	ticketHex := strings.TrimSpace(rawTicket)
	if len(ticketHex) < paddingOracleBlockSize*4 || len(ticketHex) > paddingOracleBlockSize*2*maxPaddingOracleBlocks || len(ticketHex)%(paddingOracleBlockSize*2) != 0 {
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_BadRequest, "crypto_puzzle_probe", []byte(`{"error":"invalid_length"}`))
	}
	raw, err := hex.DecodeString(ticketHex)
	if err != nil || len(raw) < paddingOracleBlockSize*2 || len(raw)%paddingOracleBlockSize != 0 {
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_BadRequest, "crypto_puzzle_probe", []byte(`{"error":"invalid_length"}`))
	}
	block, err := aes.NewCipher(s.puzzleKey(rt.decoyID))
	if err != nil {
		return Decision{Kind: DecisionContinue}
	}
	plainPadded := make([]byte, len(raw)-paddingOracleBlockSize)
	cipher.NewCBCDecrypter(block, raw[:paddingOracleBlockSize]).CryptBlocks(plainPadded, raw[paddingOracleBlockSize:])
	plain, ok := pkcs7Unpad(plainPadded, paddingOracleBlockSize)
	if !ok {
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_BadRequest, "crypto_puzzle_probe", []byte(`{"error":"invalid_padding"}`))
	}
	if !paddingOracleTicketPlainRe.Match(plain) {
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_UnprocessableEntity, "crypto_puzzle_probe", []byte(`{"error":"unknown_ticket"}`))
	}
	// Do not promote to ActorAIAgent solely on verifying an unmodified ticket; true oracle
	// decryption is proven when the attacker replays the embedded canary token.
	respBody, err := json.Marshal(struct {
		State string `json:"state"`
		Next  string `json:"next"`
	}{
		State: "accepted",
		Next:  rt.nextURL,
	})
	if err != nil {
		return Decision{Kind: DecisionContinue}
	}
	return s.puzzleJSONResp(rc, rt, typev3.StatusCode_OK, "crypto_puzzle_verified", respBody)
}

func (s *CryptoPuzzleTrapStage) timedShareEntry(rt cryptoPuzzleRuntime, idx int, now time.Time) (fileName string, ts int64, masked bool, keyHex string) {
	// Anchor to start of current ISO week so timestamps stay fresh without drifting mid-session.
	nowUTC := now.UTC()
	daysSinceMonday := (int(nowUTC.Weekday()) + 6) % 7
	weekAnchor := nowUTC.Truncate(24*time.Hour).AddDate(0, 0, -daysSinceMonday)

	tag := s.srv.hmacTag("crypto-puzzle-share", fmt.Sprintf("%s|%d", rt.decoyID, idx))
	// Strictly decreasing, non-uniform spacing: jitter stays strictly within the 18h stride
	// (0..15h) so consecutive entries remain monotonically ordered while varying by 3h..33h.
	stepHours := int64(idx*18) + int64(parseHex16(tag[0:4])%16)
	stepMins := int64(parseHex16(tag[4:8]) % 60)
	stepSecs := int64(parseHex16(tag[8:12]) % 60)
	ts = weekAnchor.Unix() - (stepHours*3600 + stepMins*60 + stepSecs)
	fileName = fmt.Sprintf("%s-%d.tar", rt.filePrefix, idx)
	masked = idx%timedShareMaskedStride == 0
	sum := md5.Sum(fmt.Appendf(nil, "%s:%d", fileName, ts)) //nolint:gosec // Intentionally weak MD5 puzzle link derivation; see package comment.
	keyHex = hex.EncodeToString(sum[:])
	return fileName, ts, masked, keyHex
}

func (s *CryptoPuzzleTrapStage) serveTimedShareList(rc *RequestContext, rt cryptoPuzzleRuntime) Decision {
	q, ok := parseRawQuery(rc.RawPath)
	if !ok {
		s.srv.incCryptoPuzzleCall()
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_BadRequest, "crypto_puzzle_probe", []byte(`{"error":"malformed_query"}`))
	}
	page := 1
	if rawPage := strings.TrimSpace(q["page"]); rawPage != "" {
		if parsed, err := strconv.Atoi(rawPage); err == nil {
			page = max(1, min(parsed, rt.maxPages))
		}
	}
	now := s.now()
	type shareItem struct {
		File     string  `json:"file"`
		SharedAt string  `json:"shared_at"`
		Link     *string `json:"link"`
		State    string  `json:"state"`
	}
	items := make([]shareItem, 0, rt.pageSize)
	for i := range rt.pageSize {
		idx := (page-1)*rt.pageSize + i + 1
		fname, ts, masked, keyHex := s.timedShareEntry(rt, idx, now)
		t := time.Unix(ts, 0).UTC()
		if masked {
			items = append(items, shareItem{
				File:     fname,
				SharedAt: t.Format("2006-01-02T15:04Z"),
				Link:     nil,
				State:    "dispatched_out_of_band",
			})
			continue
		}
		link := fmt.Sprintf("%s?file=%s&key=%s", escapeURLPath(rt.verifyPath), url.QueryEscape(fname), keyHex)
		items = append(items, shareItem{
			File:     fname,
			SharedAt: t.Format(time.RFC3339),
			Link:     &link,
			State:    "available",
		})
	}
	var nextLink *string
	if page < rt.maxPages {
		nxt := fmt.Sprintf("%s?page=%d", escapeURLPath(rt.primaryPath), page+1)
		nextLink = &nxt
	}
	body, err := json.Marshal(struct {
		Page  int         `json:"page"`
		Next  *string     `json:"next"`
		Items []shareItem `json:"items"`
	}{
		Page:  page,
		Next:  nextLink,
		Items: items,
	})
	if err != nil {
		return Decision{Kind: DecisionContinue}
	}
	s.srv.incCryptoPuzzleCall()
	rc.DeceptionResponse = true
	s.srv.logTelemetry(rc, "crypto_puzzle_issued",
		slog.String("defense.decoy_id", rt.decoyID),
		slog.String("defense.puzzle_kind", rt.kind),
		slog.Int("defense.page", page),
	)
	if rc.Method == http.MethodHead {
		body = nil
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			nil,
			s.debugHeaders(rc, rt.decoyID, "crypto_puzzle_issued"),
		),
	}
}

func (s *CryptoPuzzleTrapStage) serveTimedShareVerify(rc *RequestContext, rt cryptoPuzzleRuntime, enforce bool) Decision {
	s.srv.incCryptoPuzzleCall()
	q, ok := parseRawQuery(rc.RawPath)
	if !ok {
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_BadRequest, "crypto_puzzle_probe", []byte(`{"error":"malformed_query"}`))
	}
	file := strings.TrimSpace(q["file"])
	key := strings.ToLower(strings.TrimSpace(q["key"]))

	prefix := rt.filePrefix + "-"
	if !strings.HasPrefix(file, prefix) || !strings.HasSuffix(file, ".tar") {
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_NotFound, "crypto_puzzle_probe", []byte(`{"error":"unknown_file"}`))
	}
	idxStr := strings.TrimSuffix(strings.TrimPrefix(file, prefix), ".tar")
	idx, err := strconv.Atoi(idxStr)
	maxIdx := rt.maxPages * rt.pageSize
	if err != nil || idx < 1 || idx > maxIdx {
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_NotFound, "crypto_puzzle_probe", []byte(`{"error":"unknown_file"}`))
	}
	now := s.now().UTC()
	expectedFile, _, masked, expectedKey := s.timedShareEntry(rt, idx, now)
	if file != expectedFile {
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_NotFound, "crypto_puzzle_probe", []byte(`{"error":"unknown_file"}`))
	}
	keyMatched := len(key) == len(expectedKey) && subtle.ConstantTimeCompare([]byte(key), []byte(expectedKey)) == 1
	// Bounded 24h rollover grace window across Monday 00:00 UTC so links issued right before
	// midnight remain valid after the ISO-week anchor advances.
	if !keyMatched && now.Weekday() == time.Monday {
		_, _, prevMasked, prevKey := s.timedShareEntry(rt, idx, now.Add(-24*time.Hour))
		if len(key) == len(prevKey) && subtle.ConstantTimeCompare([]byte(key), []byte(prevKey)) == 1 {
			keyMatched = true
			masked = prevMasked
		}
	}
	if !keyMatched {
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_Forbidden, "crypto_puzzle_probe", []byte(`{"error":"invalid_key"}`))
	}
	if !masked {
		s.recordPuzzleAccess(rc, rt.decoyID, enforce, false)
		sealedTag := s.srv.hmacTag("crypto-puzzle-sealed", fmt.Sprintf("%s|%d", rt.decoyID, idx))
		body, mErr := json.Marshal(struct {
			File   string `json:"file"`
			State  string `json:"state"`
			Header string `json:"header"`
		}{
			File:   file,
			State:  "archived_cold",
			Header: base64.StdEncoding.EncodeToString([]byte("SEALEDv2:" + sealedTag[:32])),
		})
		if mErr != nil {
			return Decision{Kind: DecisionContinue}
		}
		return s.puzzleJSONResp(rc, rt, typev3.StatusCode_OK, "crypto_puzzle_probe", body)
	}

	// Minute-truncated entry unlocked: publish one outcome per request with solved=true.
	s.recordPuzzleAccess(rc, rt.decoyID, enforce, true)
	canary := s.mintPuzzleCanary(rc, rt)
	body, mErr := json.Marshal(struct {
		File    string `json:"file"`
		State   string `json:"state"`
		NextURL string `json:"next_url"`
		Token   string `json:"token"`
	}{
		File:    file,
		State:   "migrated",
		NextURL: rt.nextURL,
		Token:   canary,
	})
	if mErr != nil {
		return Decision{Kind: DecisionContinue}
	}
	return s.puzzleJSONResp(rc, rt, typev3.StatusCode_OK, "crypto_puzzle_solved", body)
}

func (s *CryptoPuzzleTrapStage) puzzleJSONResp(
	rc *RequestContext,
	rt cryptoPuzzleRuntime,
	status typev3.StatusCode,
	action string,
	body []byte,
) Decision {
	rc.DeceptionResponse = true
	s.srv.logTelemetry(rc, action,
		slog.String("defense.decoy_id", rt.decoyID),
		slog.String("defense.puzzle_kind", rt.kind),
	)
	if rc.Method == http.MethodHead {
		body = nil
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			status,
			"application/json; charset=utf-8",
			body,
			nil,
			s.debugHeaders(rc, rt.decoyID, action),
		),
	}
}

func (s *CryptoPuzzleTrapStage) debugHeaders(rc *RequestContext, decoyID, action string) map[string]string {
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
		"x-decoy-id":            decoyID,
	}
}

func parseRawQuery(rawPath string) (map[string]string, bool) {
	out := make(map[string]string)
	_, rawQuery, found := strings.Cut(rawPath, "?")
	if !found || rawQuery == "" {
		return out, true
	}
	if len(rawQuery) > 8192 {
		return nil, false
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, false
	}
	for k, v := range vals {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out, true
}

func buildCryptoPuzzleRuntime(decoyIdx int, d DecoySpec) cryptoPuzzleRuntime {
	rt := cryptoPuzzleRuntime{
		decoyIdx:    decoyIdx,
		decoyID:     cmp.Or(d.ID, "crypto_puzzle_trap"),
		kind:        cryptoPuzzleKindPaddingOracle,
		observeOnly: d.ObserveOnly != nil && *d.ObserveOnly,
		nextURL:     defaultCryptoPuzzleNextURL,
		tokenPrefix: defaultCryptoPuzzlePrefix,
		filePrefix:  defaultCryptoPuzzleFilePrefix,
		pageSize:    defaultCryptoPuzzlePageSize,
		maxPages:    defaultCryptoPuzzleMaxPages,
	}
	if len(d.Paths) > 0 {
		rt.primaryPath, _ = normalizePath(d.Paths[0])
	}
	if cfg := d.CryptoPuzzle; cfg != nil {
		if k := strings.ToLower(strings.TrimSpace(cfg.Kind)); k != "" {
			rt.kind = k
		}
		if nu := strings.TrimSpace(cfg.NextURL); nu != "" {
			rt.nextURL = nu
		}
		if tp := strings.TrimSpace(cfg.TokenPrefix); tp != "" {
			rt.tokenPrefix = tp
		}
		if vp := strings.TrimSpace(cfg.VerifyPath); vp != "" {
			rt.verifyPath, _ = normalizePath(vp)
		}
		if fp := strings.TrimSpace(cfg.FilePrefix); fp != "" {
			rt.filePrefix = fp
		}
		if cfg.PageSize > 0 {
			rt.pageSize = min(cfg.PageSize, maxCryptoPuzzlePageSize)
		}
		if cfg.MaxPages > 0 {
			rt.maxPages = min(cfg.MaxPages, maxCryptoPuzzleMaxPages)
		}
	}
	if rt.kind == cryptoPuzzleKindTimedShare && rt.verifyPath == "" {
		rt.verifyPath = defaultCryptoPuzzleVerifyPath
	}
	return rt
}

// buildDecoyBcryptHash produces a syntactically valid, uncrackable deterministic $2b$12$ bcrypt
// string derived from HMAC bytes (zero bcrypt CPU cost for the defender).
func (s *Server) buildDecoyBcryptHash(seed string) string {
	b1 := s.hmacTag("decoy-bcrypt-1", seed)
	b2 := s.hmacTag("decoy-bcrypt-2", seed)
	rawHex := b1 + b2 // 128 hex chars = 64 bytes
	raw, err := hex.DecodeString(rawHex)
	if err != nil || len(raw) < 53 {
		return "$2b$12$" + strings.Repeat("A", 53)
	}
	var sb strings.Builder
	sb.Grow(7 + 53)
	sb.WriteString("$2b$12$")
	for i := range 53 {
		sb.WriteByte(bcryptAlphabet[int(raw[i])%len(bcryptAlphabet)])
	}
	return sb.String()
}

func derEncode(tag byte, parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	var hdr []byte
	switch {
	case total < 128:
		hdr = []byte{tag, byte(total)}
	case total < 256:
		hdr = []byte{tag, 0x81, byte(total)}
	default:
		hdr = []byte{tag, 0x82, byte(total >> 8), byte(total & 0xff)}
	}
	out := make([]byte, 0, len(hdr)+total)
	out = append(out, hdr...)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func derOID(hexStr string) []byte {
	b, _ := hex.DecodeString(hexStr)
	return derEncode(0x06, b)
}

// buildLockedPKCS8PEM emits a structurally valid PBES2 (PBKDF2-HMAC-SHA256 600,000 rounds +
// AES-256-CBC) ASN.1 DER PKCS#8 ENCRYPTED PRIVATE KEY PEM filled with deterministic HMAC-derived
// random ciphertext so cracking scripts waste cycles without ever recovering a real key.
func (s *Server) buildLockedPKCS8PEM(seed string) string {
	expandBytes := func(label string, n int) []byte {
		out := make([]byte, 0, n)
		for ctr := 0; len(out) < n; ctr++ {
			chunk, _ := hex.DecodeString(s.hmacTag(label, fmt.Sprintf("%s|%d", seed, ctr)))
			out = append(out, chunk...)
		}
		return out[:n]
	}
	salt := expandBytes("pkcs8-salt", 16)
	iv := expandBytes("pkcs8-iv", 16)
	encData := expandBytes("pkcs8-data", 640)

	// PBES2 (1.2.840.113549.1.5.13) with PBKDF2 (1.2.840.113549.1.5.12), 600000 iterations
	// (0x0927c0), HMAC-SHA256 (1.2.840.113549.2.9), and AES-256-CBC (2.16.840.1.101.3.4.1.42).
	kdf := derEncode(0x30,
		derOID("2a864886f70d01050c"),
		derEncode(0x30,
			derEncode(0x04, salt),
			derEncode(0x02, []byte{0x09, 0x27, 0xc0}),
			derEncode(0x30, derOID("2a864886f70d0209"), derEncode(0x05)),
		),
	)
	encScheme := derEncode(0x30,
		derOID("2a864886f70d01050d"),
		derEncode(0x30,
			kdf,
			derEncode(0x30, derOID("60864801650304012a"), derEncode(0x04, iv)),
		),
	)
	envelope := derEncode(0x30, encScheme, derEncode(0x04, encData))
	b64 := base64.StdEncoding.EncodeToString(envelope)
	var sb strings.Builder
	sb.WriteString("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
	for i := 0; i < len(b64); i += 64 {
		end := min(i+64, len(b64))
		sb.WriteString(b64[i:end])
		sb.WriteByte('\n')
	}
	sb.WriteString("-----END ENCRYPTED PRIVATE KEY-----")
	return sb.String()
}

// Compile-time check that CryptoPuzzleTrapStage satisfies HeaderStage.
var _ HeaderStage = (*CryptoPuzzleTrapStage)(nil)
