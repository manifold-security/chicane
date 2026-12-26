package processor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJA4StackSignatureIgnoresTransportALPNAndTLS13Resumption(t *testing.T) {
	// Browser switching QUIC/HTTP3 -> TCP/HTTP2 -> TCP/HTTP1.1, or resuming TLS 1.3 with
	// pre_shared_key (changing JA4_c extensions while keeping JA4_b cipher list), must never
	// count as a TLS stack mutation.
	h3 := "q13d1516h3_8daaf6152771_999999999999"
	h2 := "t13d1516h2_8daaf6152771_02713d6af862"
	h2Resumed := "t13d1517h2_8daaf6152771_aaaaaaaaaaaa"
	h1 := "t13d1516h1_8daaf6152771_02713d6af862"
	curl := "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6"

	assert.Equal(t, ja4StackKey{transport: 'q', sig: "8daaf6152771"}, ja4StackSignature(h3))
	assert.Equal(t, ja4StackKey{transport: 't', sig: "8daaf6152771"}, ja4StackSignature(h2))
	assert.Equal(t, ja4StackSignature(h2), ja4StackSignature(h2Resumed))
	assert.Equal(t, ja4StackSignature(h2), ja4StackSignature(h1))
	assert.NotEqual(t, ja4StackSignature(h2), ja4StackSignature(curl))

	var set ja4StackSet
	mut, inc, first := set.record(ja4StackSignature(h3))
	assert.Equal(t, 0, mut)
	assert.False(t, inc)
	assert.False(t, first)
	mut, inc, first = set.record(ja4StackSignature(h2))
	assert.Equal(t, 0, mut)
	assert.False(t, inc)
	assert.False(t, first)
	mut, inc, first = set.record(ja4StackSignature(h2Resumed))
	assert.Equal(t, 0, mut)
	assert.False(t, inc)
	assert.False(t, first)
	mut, inc, first = set.record(ja4StackSignature(h1))
	assert.Equal(t, 0, mut)
	assert.False(t, inc)
	assert.False(t, first)

	// Genuine same-transport TLS stack swap -> 1 mutation, reported as first mutation once.
	mut, inc, first = set.record(ja4StackSignature(curl))
	assert.Equal(t, 1, mut)
	assert.True(t, inc)
	assert.True(t, first)
	// First baseline on a separate transport ('d') does not increase mutation count.
	mut, inc, first = set.record(ja4StackKey{transport: 'd', sig: "111111111111"})
	assert.Equal(t, 1, mut)
	assert.False(t, inc)
	assert.False(t, first)
	// Out-of-order repeat of earlier stack does not inflate mutation count or set mutIncreased.
	mut, inc, first = set.record(ja4StackSignature(h2))
	assert.Equal(t, 1, mut)
	assert.False(t, inc)
	assert.False(t, first)

	// PreviewIfTracked must neither mutate stored state nor extend taint expiry.
	t0 := time.Now()
	store := newJA4IPMutationStore(16, 10*time.Second)
	store.RecordTainted("ip1", ja4StackSignature(h2), t0)
	assert.Equal(t, 1, store.PreviewIfTracked("ip1", ja4StackSignature(curl), t0.Add(9*time.Second)))
	assert.Equal(t, 0, store.PreviewIfTracked("ip1", ja4StackSignature(h2), t0.Add(9*time.Second)))
	assert.Equal(t, 0, store.PreviewIfTracked("ip1", ja4StackSignature(curl), t0.Add(11*time.Second)))
}

func TestJA4MutationTarpitEscalationSlowDripAndDeadEnd429(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	const (
		ja4A = "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6"
		ja4B = "t13d1711h2_5b57614c22b0_ab7e3b40a677"
		ja4C = "t13d1516h2_8daaf6152771_02713d6af862"
	)

	policyYAML := `name: ja4-tarpit-demo
hosts:
  - trap.example.test
session:
  cookie_name: sid
  trust_ingress_ja4: true
rules:
  - id: flag-mutated-client
    when: 'ja4_mutated && ja4_mutations >= 1 && path == "/api/check"'
    action: observe
    actor_type: ai_agent
decoys:
  - id: json-drip-labyrinth
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/shards
    labyrinth:
      hop_paths:
        - /api/v2/internal/shards
      tarpit_base_ms: 50
      tarpit_max_ms: 500
      tarpit_start_page: 2
      tarpit_ja4_mutation_ms: 120
      drip_bytes_per_sec: 5
      drip_min_bytes_per_sec: 3
      drip_ja4_step_bytes_per_sec: 1
      drip_max_duration_ms: 600
      dead_end_page: 3
      dead_end_status: 429
      dead_end_message: "Shard export quota exceeded; retry later."
  - id: autoindex-429-labyrinth
    type: paginated_labyrinth
    paths:
      - /archive/
    labyrinth:
      format: html_autoindex
      dead_end_page: 2
      dead_end_status: 429
      dead_end_message: "Archive download rate limit reached; retry later."
`
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "policy.yaml")
	must.NoError(os.WriteFile(polPath, []byte(policyYAML), 0o600))
	pol, err := LoadPolicy(polPath)
	must.NoError(err)

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})

	// 1. Benign shared NAT IP sending distinct JA4s on a normal route (never hit a decoy) -> 0 mutations.
	for _, ja4 := range []string{ja4A, ja4B, ja4C} {
		rc, dec := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/pricing",
			map[string]string{"host": "trap.example.test", "user-agent": "Mozilla/5.0", "x-ja4": ja4},
			true,
			HTTPRequestOptions{ClientIP: "203.0.113.10", ClientIPResolved: true},
		)
		is.Equal(0, rc.JA4Mutations)
		is.Equal(HTTPActionContinue, dec.Action)
	}

	// 2. Cookieless attacker hits labyrinth page 1 with JA4 A -> seeds tainted IP tracker;
	//    page 1 < tarpit_start_page (2), so tarpit delay is 0, initial drip rate is 5 B/s.
	rc1, dec1 := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/v2/internal/shards",
		map[string]string{"host": "trap.example.test", "user-agent": "curl/8.5.0", "x-ja4": ja4A},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.77", ClientIPResolved: true},
	)
	must.Equal(HTTPActionImmediate, dec1.Action)
	must.NotNil(dec1.Immediate)
	is.Equal(http.StatusOK, dec1.Immediate.StatusCode)
	is.Equal(0, rc1.JA4Mutations)
	is.Zero(dec1.Immediate.DeceptionDelay)
	is.Equal(5, dec1.Immediate.DripBytesPerSec)
	is.Equal(600*time.Millisecond, dec1.Immediate.DripMaxDuration)

	// 3. Same cookieless attacker swaps UA AND mutates TLS fingerprint to JA4 B, restarting at page 1:
	//    tarpit_ja4_mutation_ms engages even before tarpit_start_page (120ms), and drip drops 5 -> 4 B/s.
	rc2, dec2 := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/v2/internal/shards",
		map[string]string{"host": "trap.example.test", "user-agent": "python-requests/2.32.0", "x-ja4": ja4B},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.77", ClientIPResolved: true},
	)
	must.Equal(HTTPActionImmediate, dec2.Action)
	must.NotNil(dec2.Immediate)
	is.Equal(1, rc2.JA4Mutations)
	is.Equal(120*time.Millisecond, dec2.Immediate.DeceptionDelay)
	is.Equal(4, dec2.Immediate.DripBytesPerSec)
	is.Equal(int64(1), srv.stats.JA4MutationDetections.Load())

	// 4. Same attacker mutates again to JA4 C and hits page 3 (dead_end_status: 429):
	//    delay = 50*(3-2+1) + 2*120 = 340ms; drip drops to floor 3 B/s; returns 429 + Retry-After.
	rc3, dec3 := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/v2/internal/shards?page=3",
		map[string]string{"host": "trap.example.test", "user-agent": "Go-http-client/2.0", "x-ja4": ja4C},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.77", ClientIPResolved: true},
	)
	must.Equal(HTTPActionImmediate, dec3.Action)
	must.NotNil(dec3.Immediate)
	is.Equal(2, rc3.JA4Mutations)
	is.Equal(http.StatusTooManyRequests, dec3.Immediate.StatusCode)
	is.Equal("30", dec3.Immediate.Headers["retry-after"])
	is.Equal(340*time.Millisecond, dec3.Immediate.DeceptionDelay)
	is.Equal(3, dec3.Immediate.DripBytesPerSec)
	is.NotContains(strings.ToLower(string(dec3.Immediate.Body)), "tarpit")

	// 5. Clean cookie-bound session behind the SAME tainted NAT IP stays authoritative (0 mutations)
	//    and does NOT trigger the ja4_mutated CEL rule!
	rcNATNeighbor, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/check",
		map[string]string{"host": "trap.example.test", "cookie": "sid=clean-nat-victim", "user-agent": "Mozilla/5.0", "x-ja4": ja4C},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.77", ClientIPResolved: true},
	)
	is.Equal(0, rcNATNeighbor.JA4Mutations)
	is.NotEqual(ActorAIAgent, rcNATNeighbor.Actor.Class)

	// 6. Cookieless request from that tainted IP sees ja4_mutated and ja4_mutations in CEL.
	rcCEL, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/check",
		map[string]string{"host": "trap.example.test", "user-agent": "Mozilla/5.0", "x-ja4": ja4C},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.77", ClientIPResolved: true},
	)
	is.Equal(2, rcCEL.JA4Mutations)
	is.Equal(ActorAIAgent, rcCEL.Actor.Class)

	// 7. Cookie-bound session rotating IPs while mutating JA4 still detects mutation via SessionTelemetry.
	_, _ = srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/home",
		map[string]string{"host": "trap.example.test", "cookie": "sid=cookie-sess-1", "user-agent": "Mozilla/5.0", "x-ja4": ja4A},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.201", ClientIPResolved: true},
	)
	rcRot, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/check",
		map[string]string{"host": "trap.example.test", "cookie": "sid=cookie-sess-1", "user-agent": "Mozilla/5.0", "x-ja4": ja4B},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.202", ClientIPResolved: true},
	)
	is.Equal(1, rcRot.JA4Mutations)
	is.Equal(ActorAIAgent, rcRot.Actor.Class)

	// 7b. Cookie-bound session with recorded mutation retains ja4_mutations even when ingress omits JA4.
	rcNoJA4, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/check",
		map[string]string{"host": "trap.example.test", "cookie": "sid=cookie-sess-1", "user-agent": "Mozilla/5.0"},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.202", ClientIPResolved: true},
	)
	is.Equal(1, rcNoJA4.JA4Mutations)
	is.Equal(ActorAIAgent, rcNoJA4.Actor.Class)

	// 7c. Unverified IP (VerifiedClientIPSet=true with empty VerifiedClientIP) must fail closed on IP tracking.
	rcUnverified, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/check",
		map[string]string{"host": "trap.example.test", "x-forwarded-for": "198.51.100.77", "user-agent": "Mozilla/5.0", "x-ja4": ja4C},
		true,
		HTTPRequestOptions{VerifiedClientIP: "", VerifiedClientIPSet: true},
	)
	is.Equal(0, rcUnverified.JA4Mutations)

	// 8. HTML autoindex dead-end 429 returns Retry-After header and zero honeypot tells.
	_, dec429 := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/archive/shard-a/shard-b/",
		map[string]string{"host": "trap.example.test", "cookie": "sid=cookie-sess-1", "user-agent": "curl/8.5.0", "x-ja4": ja4B},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.202", ClientIPResolved: true},
	)
	must.Equal(HTTPActionImmediate, dec429.Action)
	must.NotNil(dec429.Immediate)
	is.Equal(http.StatusTooManyRequests, dec429.Immediate.StatusCode)
	is.Equal("30", dec429.Immediate.Headers["retry-after"])
	is.NotContains(strings.ToLower(string(dec429.Immediate.Body)), "tarpit")
}

func TestLabyrinthJA4AndDripPolicyValidation(t *testing.T) {
	must := require.New(t)
	basePol := PolicySubset{
		Name:  "drip-validate",
		Hosts: []string{"trap.example.test"},
	}
	basePol.Session.CookieName = "sid"

	// drip_bytes_per_sec without drip_max_duration_ms must fail.
	p1 := basePol
	p1.Decoys = []DecoySpec{{
		ID: "d1", Type: "paginated_labyrinth", Paths: []string{"/d1"},
		Labyrinth: &LabyrinthConfig{DripBytesPerSec: 5},
	}}
	must.ErrorContains(p1.Validate(), "drip_max_duration_ms")

	// drip_min_bytes_per_sec > drip_bytes_per_sec must fail.
	p2 := basePol
	p2.Decoys = []DecoySpec{{
		ID: "d2", Type: "paginated_labyrinth", Paths: []string{"/d2"},
		Labyrinth: &LabyrinthConfig{DripBytesPerSec: 5, DripMinBytesPerSec: 6, DripMaxDurationMs: 500},
	}}
	must.ErrorContains(p2.Validate(), "drip_min_bytes_per_sec")

	// tarpit_ja4_mutation_ms without tarpit_base_ms must fail.
	p3 := basePol
	p3.Decoys = []DecoySpec{{
		ID: "d3", Type: "paginated_labyrinth", Paths: []string{"/d3"},
		Labyrinth: &LabyrinthConfig{TarpitJA4MutationMs: 200},
	}}
	must.ErrorContains(p3.Validate(), "tarpit_ja4_mutation_ms")

	// Orphan drip_max_duration_ms without drip_bytes_per_sec must fail.
	p4 := basePol
	p4.Decoys = []DecoySpec{{
		ID: "d4", Type: "paginated_labyrinth", Paths: []string{"/d4"},
		Labyrinth: &LabyrinthConfig{DripMaxDurationMs: 500},
	}}
	must.ErrorContains(p4.Validate(), "drip_bytes_per_sec")

	// Unsupported dead_end_status (426) must fail.
	p5 := basePol
	p5.Decoys = []DecoySpec{{
		ID: "d5", Type: "paginated_labyrinth", Paths: []string{"/d5"},
		Labyrinth: &LabyrinthConfig{DeadEndPage: 2, DeadEndStatus: http.StatusUpgradeRequired},
	}}
	must.ErrorContains(p5.Validate(), "dead_end_status")
}

func TestWriteDrippedBodyAndReaderBoundsCancellationAndShedding(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol := &PolicySubset{Name: "drip-io", Hosts: []string{"trap.example.test"}}
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	payload := []byte(`{"status":"ok","items":[1,2,3,4,5,6,7,8,9,10]}`)

	// 1. WriteDrippedBody paces writes and flushes remainder cleanly at maxDuration.
	rec := httptest.NewRecorder()
	t0 := time.Now()
	err := srv.WriteDrippedBody(t.Context(), rec, payload, 10, 150*time.Millisecond)
	elapsed := time.Since(t0)
	must.NoError(err)
	is.Equal(payload, rec.Body.Bytes())
	is.GreaterOrEqual(elapsed, 110*time.Millisecond)
	is.Less(elapsed, 600*time.Millisecond)

	// 2. Context cancellation aborts immediately without blocking for maxDuration.
	cancelCtx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(35 * time.Millisecond)
		cancel()
	}()
	rec2 := httptest.NewRecorder()
	t1 := time.Now()
	err = srv.WriteDrippedBody(cancelCtx, rec2, payload, 5, 2*time.Second)
	must.ErrorIs(err, context.Canceled)
	is.Less(time.Since(t1), 300*time.Millisecond)

	// 3. Saturated dripSem sheds immediately at wire speed and increments DripStreamsShed.
	for range maxConcurrentDripStreams {
		srv.dripSem <- struct{}{}
	}
	rec3 := httptest.NewRecorder()
	t2 := time.Now()
	err = srv.WriteDrippedBody(t.Context(), rec3, payload, 2, 2*time.Second)
	must.NoError(err)
	is.Equal(payload, rec3.Body.Bytes())
	is.Less(time.Since(t2), 50*time.Millisecond)
	is.Equal(int64(1), srv.stats.DripStreamsShed.Load())
	for range maxConcurrentDripStreams {
		<-srv.dripSem
	}

	// 4. Neighboring rates > 20 B/s pace at distinct intervals rather than collapsing onto 20 B/s.
	c38, i38 := dripChunkSchedule(38)
	c39, i39 := dripChunkSchedule(39)
	is.Equal(2, c38)
	is.Equal(2, c39)
	is.Greater(i38, i39)

	// 5. NewDrippedReader returns complete payload within maxDuration and releases its semaphore slot.
	rdr, active := srv.NewDrippedReader(t.Context(), payload, 10, 140*time.Millisecond)
	is.True(active)
	t3 := time.Now()
	got, readErr := io.ReadAll(rdr)
	must.NoError(readErr)
	must.NoError(rdr.Close())
	is.Equal(payload, got)
	is.GreaterOrEqual(time.Since(t3), 100*time.Millisecond)
	is.Empty(srv.dripSem)
}
