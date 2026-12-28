package processor

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractObjectEnumTemplate(t *testing.T) {
	t.Parallel()

	cases := []struct {
		path     string
		wantTmpl string
		wantOK   bool
	}{
		{path: "/api/v1/invoices/1001", wantTmpl: "/api/v1/invoices/{id}", wantOK: true},
		{path: "/api/v2/users/550e8400-e29b-41d4-a716-446655440000/orders", wantTmpl: "/api/v2/users/{id}/orders", wantOK: true},
		{path: "/api/records/507f1f77bcf86cd799439011", wantTmpl: "/api/records/{id}", wantOK: true},
		{path: "/api/invoices/inv_8f3a92c1", wantTmpl: "/api/invoices/{id}", wantOK: true},
		{path: "/api/orders/01ARZ3NDEKTSV4RRFFQ69G5FAV", wantTmpl: "/api/orders/{id}", wantOK: true},
		// Non-IDs that must NOT trigger template extraction:
		{path: "/", wantOK: false},
		{path: "/1001", wantOK: false},
		{path: "/api/v1/users", wantOK: false},
		{path: "/docs/getting-started", wantOK: false},
		{path: "/blog/2026/my-post-title", wantOK: false},
	}
	for _, tc := range cases {
		tmpl, _, ok := extractObjectEnumTemplate(tc.path)
		assert.Equal(t, tc.wantOK, ok, "path=%s", tc.path)
		if tc.wantOK {
			assert.Equal(t, tc.wantTmpl, tmpl, "path=%s", tc.path)
		}
	}
}

func TestObjectEnumerationConfigValidation(t *testing.T) {
	t.Parallel()

	badCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "settings without enabled",
			yaml: `
name: bad-oe-disabled
hosts: ["app.example.test"]
session: { cookie_name: sid, hash_salt: 0123456789abcdef0123456789abcdef }
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
object_enumeration:
  min_distinct_ids: 10
`,
			wantErr: "object_enumeration settings require object_enumeration.enabled: true",
		},
		{
			name: "phantom action without phantom_origin.enabled",
			yaml: `
name: bad-oe-phantom
hosts: ["app.example.test"]
session: { cookie_name: sid, hash_salt: 0123456789abcdef0123456789abcdef }
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
object_enumeration:
  enabled: true
  action: phantom
`,
			wantErr: `object_enumeration.action "phantom" requires phantom_origin.enabled: true`,
		},
		{
			name: "min_distinct_ids below minimum",
			yaml: `
name: bad-oe-min
hosts: ["app.example.test"]
session: { cookie_name: sid, hash_salt: 0123456789abcdef0123456789abcdef }
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
object_enumeration:
  enabled: true
  min_distinct_ids: 2
`,
			wantErr: "object_enumeration.min_distinct_ids",
		},
		{
			name: "explicit zero min_distinct_ids rejected",
			yaml: `
name: bad-oe-zero
hosts: ["app.example.test"]
session: { cookie_name: sid, hash_salt: 0123456789abcdef0123456789abcdef }
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
object_enumeration:
  enabled: true
  min_distinct_ids: 0
`,
			wantErr: "object_enumeration.min_distinct_ids",
		},
		{
			name: "credential_ids_per_hour without credential_header",
			yaml: `
name: bad-oe-hourly-header
hosts: ["app.example.test"]
session: { cookie_name: sid, hash_salt: 0123456789abcdef0123456789abcdef }
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
object_enumeration:
  enabled: true
  credential_ids_per_hour: 200
`,
			wantErr: "object_enumeration.credential_ids_per_hour requires session.credential_header",
		},
		{
			name: "explicit zero credential_ids_per_hour rejected",
			yaml: `
name: bad-oe-hourly-zero
hosts: ["app.example.test"]
session: { cookie_name: sid, hash_salt: 0123456789abcdef0123456789abcdef, credential_header: Authorization }
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
object_enumeration:
  enabled: true
  credential_ids_per_hour: 0
`,
			wantErr: "object_enumeration.credential_ids_per_hour",
		},
		{
			name: "unknown YAML field rejected",
			yaml: `
name: bad-oe-key
hosts: ["app.example.test"]
session: { cookie_name: sid, hash_salt: 0123456789abcdef0123456789abcdef }
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
object_enumeration:
  enabled: true
  bogus_field: 1
`,
			wantErr: "unknown field",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParsePolicyBytes([]byte(tc.yaml))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestObjectEnumerationDetectionAndContainment(t *testing.T) {
	t.Parallel()

	pol, err := ParsePolicyBytes([]byte(`
name: idor-guard-site
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
  credential_header: Authorization
routing:
  static_prefixes: ["/static/"]
  api_prefixes: ["/api/"]
  protected_writes:
    - method: POST
      path: /api/v1/orders
      require_form_render: false
phantom_origin:
  enabled: true
  ttl_seconds: 600
object_enumeration:
  enabled: true
  action: phantom
  min_distinct_ids: 5
  window_seconds: 60
  ttl_seconds: 600
  exempt_prefixes: ["/api/public/"]
`))
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Repeatedly fetching the SAME invoice ID must NOT trigger object_enumeration.
	sameIDHdrs := map[string]string{
		"user-agent":      "Mozilla/5.0",
		"cookie":          "sid=same-id-user",
		"x-forwarded-for": "198.51.100.11",
	}
	for range 10 {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/invoices/1001", sameIDHdrs, true)
		require.Equal(t, HTTPActionContinue, dec.Action)
		srv.EvaluateHTTPResponse(rc, http.StatusOK)
		assert.False(t, rc.ObjectEnumerationFlagged)
	}

	// 2. Exempt prefix (/api/public/) and non-200 responses must NOT trigger object_enumeration.
	exemptHdrs := map[string]string{
		"user-agent":      "Mozilla/5.0",
		"cookie":          "sid=exempt-user",
		"x-forwarded-for": "198.51.100.12",
	}
	for i := 1; i <= 7; i++ {
		rcEx, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/public/items/%d", i), exemptHdrs, true)
		srv.EvaluateHTTPResponse(rcEx, http.StatusOK)
		assert.False(t, rcEx.ObjectEnumerationFlagged)

		rc404, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", 5000+i), exemptHdrs, true)
		srv.EvaluateHTTPResponse(rc404, http.StatusNotFound)
		assert.False(t, rc404.ObjectEnumerationFlagged)

		rc204, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", 6000+i), exemptHdrs, true)
		srv.EvaluateHTTPResponse(rc204, http.StatusNoContent)
		assert.False(t, rc204.ObjectEnumerationFlagged)
	}

	// 3. Cookie-bound session enumerating 5 distinct 200-OK invoices -> ActionPhantom cutoff on next GET!
	scraperHdrs := map[string]string{
		"user-agent":      "python-httpx/0.28.1",
		"cookie":          "sid=idor-scraper-1",
		"x-forwarded-for": "198.51.100.20",
	}
	for i := 1; i <= 5; i++ {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", 1000+i), scraperHdrs, true)
		require.Equal(t, HTTPActionContinue, dec.Action)
		srv.EvaluateHTTPResponse(rc, http.StatusOK)
		if i < 5 {
			assert.False(t, rc.ObjectEnumerationFlagged)
		} else {
			assert.True(t, rc.ObjectEnumerationFlagged)
			assert.Equal(t, 5, rc.ObjectEnumerationCount)
		}
	}
	// Next real GET from the scraper is immediately cut off by Phantom Origin!
	rcCut, decCut := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/invoices/1006", scraperHdrs, true)
	require.Equal(t, HTTPActionImmediate, decCut.Action)
	assert.True(t, rcCut.PhantomRouted)

	// Benign customer still reaches origin uninterrupted.
	benignHdrs := map[string]string{
		"user-agent":      "Mozilla/5.0",
		"cookie":          "sid=benign-customer",
		"x-forwarded-for": "198.51.100.21",
	}
	rcBenign, decBenign := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/invoices/1006", benignHdrs, true)
	assert.Equal(t, HTTPActionContinue, decBenign.Action)
	assert.False(t, rcBenign.PhantomRouted)

	// 4. Stolen API key rotating cookies & IPs across every request still crosses min_distinct_ids on
	// ScopeCredential and gets cut off with ActionPhantom!
	const stolenKey = "Bearer sk-live-stolen-idor-key"
	for i := 1; i <= 5; i++ {
		rotHdrs := map[string]string{
			"user-agent":      "curl/8.7.1",
			"cookie":          fmt.Sprintf("sid=rot-%d", i),
			"authorization":   stolenKey,
			"x-forwarded-for": fmt.Sprintf("203.0.113.%d", i),
		}
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", 2000+i), rotHdrs, true)
		require.Equal(t, HTTPActionContinue, dec.Action)
		srv.EvaluateHTTPResponse(rc, http.StatusOK)
		if i == 5 {
			assert.True(t, rc.ObjectEnumerationFlagged)
		}
	}
	rcCredCut, decCredCut := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/invoices/2006", map[string]string{
		"user-agent":      "Mozilla/5.0",
		"authorization":   stolenKey,
		"x-forwarded-for": "203.0.113.99",
	}, true)
	require.Equal(t, HTTPActionImmediate, decCredCut.Action)
	assert.True(t, rcCredCut.PhantomRouted)
	require.NotNil(t, rcCredCut.ActiveDecision)
	assert.Equal(t, ScopeCredential, rcCredCut.ActiveDecision.Scope)

	// 5. Cookieless session without credential is observe-only (NAT-safe: never auto-quarantines shared NAT IP+UA).
	cookielessHdrs := map[string]string{
		"user-agent":      "curl/8.7.1",
		"x-forwarded-for": "198.51.100.88",
	}
	for i := 1; i <= 5; i++ {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", 3000+i), cookielessHdrs, true)
		require.Equal(t, HTTPActionContinue, dec.Action)
		srv.EvaluateHTTPResponse(rc, http.StatusOK)
		if i == 5 {
			assert.True(t, rc.ObjectEnumerationFlagged)
		}
	}
	// Neither GET nor protected POST is quarantined for cookieless shared-NAT fallback.
	rcCLGet, decCLGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/invoices/3006", cookielessHdrs, true)
	assert.Equal(t, HTTPActionContinue, decCLGet.Action)
	assert.False(t, rcCLGet.PhantomRouted)
	rcCLPost, decCLPost := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/orders", cookielessHdrs, true)
	assert.Equal(t, HTTPActionContinue, decCLPost.Action)
	assert.False(t, rcCLPost.ShadowRouted)

	scrape := srv.PrometheusMetrics()
	assert.Contains(t, scrape, `extproc_signals_total{policy="idor-guard-site",signal="object_enumeration"} 3`)

	// 6. Sliding bucket keeps most-recent distinct IDs when full so sustained enumeration re-fires after cooldown.
	tracker := newObjectEnumTracker(ObjectEnumerationConfig{
		Enabled:        true,
		MinDistinctIDs: 5,
		WindowSeconds:  10,
	}, nil)
	for i := uint64(1); i <= 12; i++ {
		tracker.record("s:sustained", "/api/v1/invoices/{id}", i, int64(i)*1000)
	}
	// At t=16000ms (past initial 10s cooldown from firing at t=5000ms), IDs 7..12 (6 IDs) are still inside [6000..16000].
	fired, count := tracker.record("s:sustained", "/api/v1/invoices/{id}", 13, 16_000)
	assert.True(t, fired, "sustained enumeration must keep newest IDs and re-fire after cooldown")
	assert.GreaterOrEqual(t, count, 5)
}

// A stolen token that reads one record a minute from a new address each time never fills the short
// window, so only the hourly count per credential sees it.
func TestObjectEnumerationSlowCredential(t *testing.T) {
	t.Parallel()

	const hourlyLimit = 6

	pol, err := ParsePolicyBytes([]byte(`
name: slow-idor-site
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
  credential_header: Authorization
routing:
  api_prefixes: ["/api/"]
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
phantom_origin:
  enabled: true
object_enumeration:
  enabled: true
  action: phantom
  min_distinct_ids: 5
  window_seconds: 60
  credential_ids_per_hour: 6
`))
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// read fetches one record at a given time and reports whether it was flagged.
	read := func(hdrs map[string]string, id int, at time.Time) bool {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", id), hdrs, true)
		require.Equal(t, HTTPActionContinue, dec.Action)
		srv.evaluateObjectEnumerationResponse(rc, http.StatusOK, at)

		return rc.ObjectEnumerationFlagged
	}
	withToken := func(token string, i int) map[string]string {
		return map[string]string{
			"user-agent":      "Mozilla/5.0",
			"authorization":   "Bearer " + token,
			"x-forwarded-for": fmt.Sprintf("203.0.113.%d", i),
		}
	}
	// The stolen token's last read lands on now, so its cut-off is still in force afterwards.
	start := time.Now().Add(-hourlyLimit * time.Minute)

	// 1. The same few records over and over, as a dashboard does, never reach the limit.
	for i := range 3 * hourlyLimit {
		assert.False(t, read(withToken("dashboard", 1), i%3, start.Add(time.Duration(i)*time.Minute)))
	}

	// 2. A session without a token is not counted by the hour.
	noToken := map[string]string{
		"user-agent":      "Mozilla/5.0",
		"cookie":          "sid=slow-reader",
		"x-forwarded-for": "198.51.100.30",
	}
	for i := range 2 * hourlyLimit {
		assert.False(t, read(noToken, 100+i, start.Add(time.Duration(i)*time.Minute)))
	}

	// 3. The stolen token is flagged on the record that reaches the limit, then cut off.
	for i := 1; i <= hourlyLimit; i++ {
		flagged := read(withToken("stolen", i), 200+i, start.Add(time.Duration(i)*time.Minute))
		assert.Equal(t, i == hourlyLimit, flagged, "record %d", i)
	}

	rcCut, decCut := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/invoices/299", withToken("stolen", 99), true)
	require.Equal(t, HTTPActionImmediate, decCut.Action)
	assert.True(t, rcCut.PhantomRouted)
	require.NotNil(t, rcCut.ActiveDecision)
	assert.Equal(t, ScopeCredential, rcCut.ActiveDecision.Scope)

	// 4. Other tokens keep reaching the origin.
	assert.False(t, read(withToken("dashboard", 1), 1, time.Now()))
}

// Made-up tokens cost an attacker one request each, so they must not push out a token that keeps reading.
func TestObjectEnumerationTokenFlood(t *testing.T) {
	t.Parallel()

	const (
		hourlyLimit = 6
		tmpl        = "/api/v1/invoices/{id}"
	)
	tr := newHourlyEnumTracker(ObjectEnumerationConfig{Enabled: true, CredentialIDsPerHour: hourlyLimit}, nil)
	nowMs := time.Now().UnixMilli()

	fired, count := tr.record("c:stolen", tmpl, 1, nowMs)
	for id := uint64(2); id <= hourlyLimit; id++ {
		require.False(t, fired)
		nowMs += time.Minute.Milliseconds()
		fired, count = tr.record("c:stolen", tmpl, id, nowMs)

		for i := range 2 * maxTrackedObjectEnumKeys {
			tr.record(fmt.Sprintf("c:made-up-%d-%d", id, i), tmpl, 1, nowMs)
		}
	}
	assert.True(t, fired)
	assert.Equal(t, hourlyLimit, count)

	kept := 0
	for i := range tr.shards {
		kept += len(tr.shards[i].buckets)
	}
	assert.LessOrEqual(t, kept, maxTrackedObjectEnumKeys)
}

// A token whose reads are spread over replicas stays under the limit on each one, so only the count
// they share in Valkey sees it.
func TestObjectEnumerationSharedCount(t *testing.T) {
	t.Parallel()

	const hourlyLimit = 6

	startReplica := func(t *testing.T, addr string, logs slog.Handler) *Server {
		t.Helper()
		pol, err := ParsePolicyBytes([]byte(`
name: shared-idor-site
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
  credential_header: Authorization
routing:
  api_prefixes: ["/api/"]
decoys: [{ id: d1, type: text_template, paths: ["/.env"], body: "x\n" }]
phantom_origin:
  enabled: true
object_enumeration:
  enabled: true
  action: phantom
  credential_ids_per_hour: 6
`))
		require.NoError(t, err)

		srv := NewServer(pol, slog.New(logs), Options{Mode: ModeShadow, RedisAddr: addr})
		t.Cleanup(func() { _ = srv.Close() })
		warmStubRedis(t, srv)

		return srv
	}
	hdrs := map[string]string{"user-agent": "Mozilla/5.0", "authorization": "Bearer stolen"}

	read := func(srv *Server, id int) string {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", id), hdrs, true)
		srv.evaluateObjectEnumerationResponse(rc, http.StatusOK, time.Now())

		return rc.CredentialHash
	}
	// isCut reads only the replica's own decisions, which is where the cut-off starts.
	isCut := func(srv *Server, credential string) bool {
		_, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeCredential, Value: credential}}, time.Now())

		return ok
	}
	const wait, tick = 2 * time.Second, 10 * time.Millisecond

	t.Run("reads split over replicas add up", func(t *testing.T) {
		t.Parallel()

		stub := startAttackWaveRESP2Stub(t)
		repA, repB := startReplica(t, stub.addr, slog.DiscardHandler), startReplica(t, stub.addr, slog.DiscardHandler)

		var credential string
		for i := range hourlyLimit / 2 {
			credential = read(repA, 1000+i)
		}
		countKey := func() string {
			for _, k := range stub.zkeys() {
				if strings.Contains(k, credential) {
					return k
				}
			}

			return ""
		}
		require.Eventually(t, func() bool { return stub.zcard(countKey()) == hourlyLimit/2 }, wait, tick)

		// The same records again on the other replica are not new.
		for i := range hourlyLimit / 2 {
			read(repB, 1000+i)
		}
		for i := range hourlyLimit/2 - 1 {
			read(repB, 2000+i)
		}
		require.Eventually(t, func() bool { return stub.zcard(countKey()) == hourlyLimit-1 }, wait, tick)
		assert.False(t, isCut(repB, credential))

		read(repB, 3000)
		require.Eventually(t, func() bool { return isCut(repB, credential) }, wait, tick)
		assert.True(t, stub.hasString(repB.decisions.redisKey(ScopeCredential, credential)), "peers read the cut-off from Valkey")

		// Valkey holds no record IDs or routes, and forgets the count on its own.
		assert.NotContains(t, countKey(), "invoices")
		for _, member := range stub.zmembers(countKey()) {
			assert.Len(t, member, enumTagLen)
		}
		assert.Positive(t, stub.pttlMs(countKey()))
	})

	t.Run("each replica counts alone while Valkey fails", func(t *testing.T) {
		t.Parallel()

		stub := startAttackWaveRESP2Stub(t)
		stub.failWrites.Store(true)
		srv := startReplica(t, stub.addr, slog.DiscardHandler)

		var credential string
		for i := range hourlyLimit {
			credential = read(srv, 1000+i)
		}
		require.Eventually(t, func() bool { return isCut(srv, credential) }, wait, tick)
		assert.Positive(t, srv.hourlyEnum.droppedReads())
	})

	t.Run("a replica cuts off even when another one has reported the token", func(t *testing.T) {
		t.Parallel()

		stub := startAttackWaveRESP2Stub(t)
		srv := startReplica(t, stub.addr, slog.DiscardHandler)
		credential := read(srv, 1000)

		// The other replica may only observe, or its cut-off may never have reached Valkey.
		tmpl, _, ok := extractObjectEnumTemplate("/api/v1/invoices/1000")
		require.True(t, ok)
		reported := srv.hourlyEnum.alertPrefix + credential + ":" + srv.enumTemplateHash(tmpl)
		require.NoError(t, srv.redis.client.Set(t.Context(), reported, "1", time.Minute).Err())

		for i := range hourlyLimit - 1 {
			read(srv, 2000+i)
		}
		require.Eventually(t, func() bool { return isCut(srv, credential) }, wait, tick)
	})

	t.Run("the log names the configured route and never the path", func(t *testing.T) {
		t.Parallel()

		var logs bytes.Buffer
		stub := startAttackWaveRESP2Stub(t)
		srv := startReplica(t, stub.addr, slog.NewJSONHandler(&logs, nil))

		for i := range hourlyLimit {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/api/v1/invoices/%d", 1000+i), hdrs, true)
			rc.ProtectedRoute = "/api/v1/invoices/{id}"
			srv.evaluateObjectEnumerationResponse(rc, http.StatusOK, time.Now())
		}
		require.NoError(t, srv.Close()) // finishes the queued reads

		var events []string
		for line := range strings.Lines(logs.String()) {
			if strings.Contains(line, "object_enumeration_detected") {
				events = append(events, line)
			}
		}
		require.Len(t, events, 1)
		assert.Contains(t, events[0], `"http.path":"/api/v1/invoices/{id}"`)
	})

	t.Run("sharing pauses while dropped counts cannot be deleted", func(t *testing.T) {
		t.Parallel()

		stub := startAttackWaveRESP2Stub(t)
		stub.failScripts.Store(true)
		m := startReplica(t, stub.addr, slog.DiscardHandler).hourlyEnum
		m.Close() // the worker owns the table
		expiresMs := time.Now().Add(enumMirrorKeyTTL).UnixMilli()
		for i := range maxTrackedObjectEnumKeys {
			m.tracked[fmt.Sprintf("made-up-%d", i)] = enumSlot{reads: 1, expiresMs: expiresMs}
		}

		m.flush([]hourlyEnumRead{{credential: "one-more"}})
		assert.True(t, m.backoffUntil.After(time.Now()))
	})

	t.Run("a full table keeps the tokens that read most", func(t *testing.T) {
		t.Parallel()

		m := &hourlyEnumMirror{tracked: map[string]enumSlot{}}
		nowMs := time.Now().UnixMilli()
		track := func(credential string, count int) int {
			return len(m.track([]hourlyEnumRead{{credential: credential}}, []int{count}, nowMs))
		}

		require.Zero(t, track("stolen", 2))
		dropped := 0
		for i := range 3 * maxTrackedObjectEnumKeys {
			dropped += track(fmt.Sprintf("made-up-%d", i), 1)
		}

		assert.Contains(t, m.tracked, hourlyEnumRead{credential: "stolen"}.key())
		assert.Len(t, m.tracked, maxTrackedObjectEnumKeys)
		assert.Equal(t, 2*maxTrackedObjectEnumKeys+1, dropped, "every dropped count is freed in Valkey")
	})
}
