package processor

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/netip"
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
	if _, exists := ent.ja4s[ja4Hash]; exists || len(ent.ja4s) < maxSharedNATJA4PerIP+4 {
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

	// Rule 1 (global cross-network): hash the matched >= 512-char high-entropy encoded run itself
	// so identical encoded exploit payloads correlate even when wrapper JSON/query params differ.
	if blobRun, okBlob := findHighEntropyEncodedRun(targetScan, bodyScan); okBlob {
		sum := sha256.Sum256(blobRun)
		digest := hex.EncodeToString(sum[:8])
		sigKey := "payload:" + digest
		return t.recordSignal(sigKey, "payload_blob", "cl_p_"+digest[:12], sourceKey, true, now), true
	}

	// Rule 2 (network/ASN scoped): normalized exploit template for non-trivial probes where
	// normalization stripped at least one dynamic parameter (IP/UUID/hex/numeric token),
	// binding the cluster ID to networkScope so unrelated ASNs never collide.
	if networkScope != "" {
		if tplDigest, ok := normalizedExploitTemplateDigest(method, targetScan, bodyScan, networkScope); ok {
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
	if _, exists := ent.sources[sourceKey]; exists || len(ent.sources) < 64 {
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

func findHighEntropyEncodedRun(target string, body []byte) ([]byte, bool) {
	if run, ok := firstHighEntropyEncodedRunBytes([]byte(target)); ok {
		return run, true
	}
	return firstHighEntropyEncodedRunBytes(body)
}

func hasHighEntropyEncodedRunBytes(data []byte) bool {
	_, ok := firstHighEntropyEncodedRunBytes(data)
	return ok
}

func firstHighEntropyEncodedRunBytes(data []byte) ([]byte, bool) {
	if len(data) < payloadHighEntropyRunMin {
		return nil, false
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
			seg := data[start:i]
			if shannonEntropyBits(seg) >= payloadEntropyThresholdBits {
				return seg, true
			}
		}
	}
	return nil, false
}

func normalizedExploitTemplateDigest(method, rawTarget string, body []byte, networkScope string) (string, bool) {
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
	if norm == combined || len(norm) < payloadTemplateMinBytes {
		return "", false
	}
	sum := sha256.Sum256([]byte(networkScope + "\n" + norm))
	return hex.EncodeToString(sum[:8]), true
}

func (s *Server) observePayloadCluster(rc *RequestContext) {
	if s == nil || s.payloadCampaign == nil || rc == nil || rc.payloadClusterObserved || rc.IsStatic || rc.KYAVerified || rc.MonitorBypassed {
		return
	}
	rc.payloadClusterObserved = true
	sourceKey := rc.SessionHash
	ip := s.clientIPForContext(rc)
	netScope := rc.ClientASN
	if ip != "" {
		exactIPHash := s.HashExactIPForDecision(ip)
		ipHash := s.HashIPForDecision(ip)
		if ipHash != "" {
			if exactIPHash == "" || !s.payloadCampaign.IsSharedNATIP(exactIPHash, time.Now()) {
				sourceKey = ipHash
			}
			if netScope == "" {
				netScope = ipNetworkScopeKey(ip)
			}
		}
	}
	// Only correlate normalized exploit templates on requests that already carry an independent
	// probe/deception/anomaly signal so benign API traffic with numeric IDs or UUIDs never clusters.
	suspiciousForTemplate := rc.CanaryTripped ||
		rc.ReconConfirmed ||
		rc.DeceptionResponse ||
		rc.UploadSuspicious ||
		rc.SSRFSuspicious ||
		rc.WireUAMismatch != "" ||
		rc.HasEnforcedCanaryIPTaint()
	tplScope := ""
	if suspiciousForTemplate {
		tplScope = netScope
	}
	res, ok := s.payloadCampaign.ObserveRequest(rc.Method, rc.RawPath, rc.RawBody, sourceKey, tplScope, time.Now())
	if !ok {
		return
	}
	if res.Rule == "exploit_template" && res.DistinctSources < 2 {
		return
	}
	rc.PayloadClusterID = res.ClusterID
	rc.PayloadClusterRule = res.Rule
	rc.PayloadClusterDistinctSources = res.DistinctSources
}

func ipNetworkScopeKey(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 16).Masked().String()
	}
	return netip.PrefixFrom(addr, 48).Masked().String()
}
