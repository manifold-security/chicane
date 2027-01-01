package processor

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	payloadClusterMaxSignals     = 16384
	payloadClusterWindow         = 24 * time.Hour
	payloadClusterScanLimitBytes = 64 << 10
	payloadHighEntropyRunMin     = 512
	payloadEntropyThresholdBits  = 3.5
	payloadTemplateMinBytes      = 64
	payloadTemplateMaxTarget     = 4096
	payloadTemplateMaxBody       = 2048
	maxSharedNATJA4PerIP         = 6
	maxTrackedIPJA4Entries       = 16384
	sharedNATIPWindow            = 2 * time.Hour
)

var (
	reNormIPv4   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reNormUUID   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reNormHexRun = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	reNormDigits = regexp.MustCompile(`\b\d{4,}\b`)
)

// PayloadClusterResult describes cross-session / cross-network campaign correlation derived from
// either an identical high-entropy encoded payload blob or a normalized exploit template.
type PayloadClusterResult struct {
	ClusterID       string
	Rule            string // "payload_blob" or "exploit_template"
	DistinctSources int
	CrossNetwork    bool
}

type payloadClusterEntry struct {
	clusterID string
	sources   map[string]time.Time // sourceKey (ipHash or sessionHash) -> last seen
	lastSeen  time.Time
}

type ipJA4DiversityEntry struct {
	ja4s     map[string]time.Time
	lastSeen time.Time
}

// payloadCampaignTracker correlates distributed agent fleets and botnets across distinct IPs/ASNs
// when they replay identical high-entropy encoded payloads or identical normalized exploit
// templates, while separately tracking per-IP JA4 diversity to detect shared CGNAT/VPN exits.
type payloadCampaignTracker struct {
	mu          sync.Mutex
	signals     *simplelru.LRU[string, *payloadClusterEntry]
	ipJA4       *simplelru.LRU[string, *ipJA4DiversityEntry]
	maxClusters int
}

func newPayloadCampaignTracker() *payloadCampaignTracker {
	sigs, err := simplelru.NewLRU[string, *payloadClusterEntry](payloadClusterMaxSignals, nil)
	if err != nil {
		panic("newPayloadCampaignTracker signals: " + err.Error())
	}
	ipj, err := simplelru.NewLRU[string, *ipJA4DiversityEntry](maxTrackedIPJA4Entries, nil)
	if err != nil {
		panic("newPayloadCampaignTracker ipJA4: " + err.Error())
	}
	return &payloadCampaignTracker{
		signals:     sigs,
		ipJA4:       ipj,
		maxClusters: payloadClusterMaxSignals,
	}
}

// RecordIPJA4 records an observed (ipHash, ja4Hash) pair and reports whether the IP has crossed
// the shared-NAT threshold (>= 6 distinct TLS clients within the diversity window).
func (t *payloadCampaignTracker) RecordIPJA4(ipHash, ja4Hash string, now time.Time) bool {
	if t == nil || ipHash == "" || ja4Hash == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ent, ok := t.ipJA4.Get(ipHash)
	if !ok || now.Sub(ent.lastSeen) > sharedNATIPWindow {
		ent = &ipJA4DiversityEntry{
			ja4s:     make(map[string]time.Time, 8),
			lastSeen: now,
		}
		t.ipJA4.Add(ipHash, ent)
	}
	ent.lastSeen = now
	for k, seen := range ent.ja4s {
		if now.Sub(seen) > sharedNATIPWindow {
			delete(ent.ja4s, k)
		}
	}
	if len(ent.ja4s) < maxSharedNATJA4PerIP+4 {
		ent.ja4s[ja4Hash] = now
	}
	return len(ent.ja4s) >= maxSharedNATJA4PerIP
}

// IsSharedNATIP reports whether ipHash has exhibited enough distinct TLS fingerprints to indicate
// a shared corporate NAT, mobile carrier CGNAT, or public VPN exit.
func (t *payloadCampaignTracker) IsSharedNATIP(ipHash string, now time.Time) bool {
	if t == nil || ipHash == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ent, ok := t.ipJA4.Get(ipHash)
	if !ok || now.Sub(ent.lastSeen) > sharedNATIPWindow {
		return false
	}
	active := 0
	for _, seen := range ent.ja4s {
		if now.Sub(seen) <= sharedNATIPWindow {
			active++
		}
	}
	return active >= maxSharedNATJA4PerIP
}

// ObserveRequest inspects a bounded target + body for high-entropy encoded payload runs and
// normalized exploit templates, recording sourceKey under any matching campaign cluster.
func (t *payloadCampaignTracker) ObserveRequest(method, rawTarget string, body []byte, sourceKey, networkScope string, now time.Time) (PayloadClusterResult, bool) {
	if t == nil || sourceKey == "" {
		return PayloadClusterResult{}, false
	}
	targetScan := rawTarget
	if len(targetScan) > payloadClusterScanLimitBytes {
		targetScan = targetScan[:payloadClusterScanLimitBytes]
	}
	bodyScan := body
	if len(bodyScan) > payloadClusterScanLimitBytes {
		bodyScan = bodyScan[:payloadClusterScanLimitBytes]
	}

	// Rule 1 (global cross-network): exact SHA-256 of requests containing a >= 512-char
	// high-entropy encoded run (base64 / base64url / hex / percent-encoded).
	if hasHighEntropyEncodedRun(targetScan) || hasHighEntropyEncodedRunBytes(bodyScan) {
		h := sha256.New()
		_, _ = h.Write([]byte(strings.ToUpper(method)))
		_, _ = h.Write([]byte{'\n'})
		_, _ = h.Write([]byte(targetScan))
		_, _ = h.Write([]byte{'\n'})
		_, _ = h.Write(bodyScan)
		digest := hex.EncodeToString(h.Sum(nil))[:16]
		sigKey := "payload:" + digest
		return t.recordSignal(sigKey, "payload_blob", "cl_p_"+digest[:12], sourceKey, true, now), true
	}

	// Rule 2 (network/ASN scoped): normalized exploit template for longer non-trivial probes.
	if networkScope != "" {
		if tplDigest, ok := normalizedExploitTemplateDigest(method, targetScan, bodyScan); ok {
			sigKey := "tpl:" + networkScope + ":" + tplDigest
			return t.recordSignal(sigKey, "exploit_template", "cl_t_"+tplDigest[:12], sourceKey, false, now), true
		}
	}
	return PayloadClusterResult{}, false
}

func (t *payloadCampaignTracker) recordSignal(sigKey, rule, clusterID, sourceKey string, crossNetwork bool, now time.Time) PayloadClusterResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	ent, ok := t.signals.Get(sigKey)
	if !ok || now.Sub(ent.lastSeen) > payloadClusterWindow {
		ent = &payloadClusterEntry{
			clusterID: clusterID,
			sources:   make(map[string]time.Time, 8),
			lastSeen:  now,
		}
		t.signals.Add(sigKey, ent)
	}
	ent.lastSeen = now
	for k, ts := range ent.sources {
		if now.Sub(ts) > payloadClusterWindow {
			delete(ent.sources, k)
		}
	}
	if len(ent.sources) < 64 {
		ent.sources[sourceKey] = now
	}
	return PayloadClusterResult{
		ClusterID:       ent.clusterID,
		Rule:            rule,
		DistinctSources: len(ent.sources),
		CrossNetwork:    crossNetwork,
	}
}

func isEncodedPayloadByte(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		b == '+' || b == '/' || b == '=' || b == '-' || b == '_' || b == '%'
}

func shannonEntropyBits(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	inv := 1.0 / float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		ent -= p * math.Log2(p)
	}
	return ent
}

func hasHighEntropyEncodedRun(s string) bool {
	if len(s) < payloadHighEntropyRunMin {
		return false
	}
	return hasHighEntropyEncodedRunBytes([]byte(s))
}

func hasHighEntropyEncodedRunBytes(data []byte) bool {
	if len(data) < payloadHighEntropyRunMin {
		return false
	}
	i := 0
	for i < len(data) {
		if !isEncodedPayloadByte(data[i]) {
			i++
			continue
		}
		start := i
		for i < len(data) && isEncodedPayloadByte(data[i]) {
			i++
		}
		if i-start >= payloadHighEntropyRunMin {
			if shannonEntropyBits(data[start:i]) >= payloadEntropyThresholdBits {
				return true
			}
		}
	}
	return false
}

func normalizedExploitTemplateDigest(method, rawTarget string, body []byte) (string, bool) {
	if len(rawTarget) > payloadTemplateMaxTarget {
		rawTarget = rawTarget[:payloadTemplateMaxTarget]
	}
	if len(body) > payloadTemplateMaxBody {
		body = body[:payloadTemplateMaxBody]
	}
	combined := strings.ToUpper(strings.TrimSpace(method)) + " " + rawTarget
	if len(body) > 0 {
		combined += "\n" + string(body)
	}
	if len(combined) < payloadTemplateMinBytes {
		return "", false
	}
	norm := reNormUUID.ReplaceAllString(combined, "<UUID>")
	norm = reNormIPv4.ReplaceAllString(norm, "<IP>")
	norm = reNormHexRun.ReplaceAllString(norm, "<HEX>")
	norm = reNormDigits.ReplaceAllString(norm, "<NUM>")
	if len(norm) < payloadTemplateMinBytes {
		return "", false
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:8]), true
}

func (s *Server) observePayloadCluster(rc *RequestContext) {
	if s == nil || s.payloadCampaign == nil || rc == nil || rc.IsStatic || rc.KYAVerified || rc.MonitorBypassed {
		return
	}
	sourceKey := rc.SessionHash
	ip := s.clientIPForContext(rc)
	netScope := rc.ClientASN
	if ip != "" {
		ipHash := s.HashIPForDecision(ip)
		if ipHash != "" {
			if !s.payloadCampaign.IsSharedNATIP(ipHash, time.Now()) {
				sourceKey = ipHash
			}
			if netScope == "" {
				// Bucket by /16 or IPv6 /48-like prefix hash when ASN is unavailable.
				netScope = ipNetworkScopeKey(ip)
			}
		}
	}
	res, ok := s.payloadCampaign.ObserveRequest(rc.Method, rc.RawPath, rc.RawBody, sourceKey, netScope, time.Now())
	if !ok {
		return
	}
	rc.PayloadClusterID = res.ClusterID
	rc.PayloadClusterRule = res.Rule
}

func ipNetworkScopeKey(ip string) string {
	if idx := strings.LastIndexByte(ip, '.'); idx > 0 {
		if idx2 := strings.LastIndexByte(ip[:idx], '.'); idx2 > 0 {
			return "v4:" + ip[:idx2]
		}
	}
	if strings.ContainsRune(ip, ':') {
		parts := strings.Split(ip, ":")
		if len(parts) >= 3 {
			return "v6:" + strings.Join(parts[:3], ":")
		}
	}
	return ""
}
