package processor

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPayloadCampaignClusteringAndCGNATGuard(t *testing.T) {
	tr := newPayloadCampaignTracker()
	now := time.Now()

	// 1. CGNAT guard flips once a single IP presents >= 6 distinct TLS JA4 clients.
	for i := range maxSharedNATJA4PerIP - 1 {
		assert.False(t, tr.RecordIPJA4("ip-nat", "ja4-"+string(rune('a'+i)), now))
	}
	assert.True(t, tr.RecordIPJA4("ip-nat", "ja4-sixth", now))
	assert.True(t, tr.IsSharedNATIP("ip-nat", now))
	assert.False(t, tr.IsSharedNATIP("ip-single", now))

	// 2. High-entropy encoded blob (>= 512 chars, >= 3.5 bits/char) correlates across any network.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var blob strings.Builder
	for i := range 600 {
		blob.WriteByte(alphabet[(i*37+13)%len(alphabet)])
	}
	body := []byte(`{"payload":"` + blob.String() + `"}`)

	res1, ok1 := tr.ObserveRequest(http.MethodPost, "/api/eval", body, "ip-a", "AS100", now)
	require.True(t, ok1)
	assert.Equal(t, "payload_blob", res1.Rule)
	assert.True(t, res1.CrossNetwork)
	assert.Equal(t, 1, res1.DistinctSources)

	res2, ok2 := tr.ObserveRequest(http.MethodPost, "/api/eval", body, "ip-b", "AS200", now.Add(time.Minute))
	require.True(t, ok2)
	assert.Equal(t, res1.ClusterID, res2.ClusterID)
	assert.Equal(t, 2, res2.DistinctSources)

	// Low-entropy repeated string must NOT trigger high-entropy blob rule.
	lowEnt := []byte(`{"pad":"` + strings.Repeat("A", 600) + `"}`)
	assert.False(t, hasHighEntropyEncodedRunBytes(lowEnt))

	// 3. Normalized exploit template correlates same network despite changing IP/UUID/numbers.
	reqA := "/api/v1/render?cb=198.51.100.10&id=550e8400-e29b-41d4-a716-446655440000&nonce=987654&cmd=cat+/etc/passwd"
	reqB := "/api/v1/render?cb=203.0.113.42&id=11111111-2222-3333-4444-555555555555&nonce=123456&cmd=cat+/etc/passwd"
	tRes1, tok1 := tr.ObserveRequest(http.MethodGet, reqA, nil, "ip-c1", "AS300", now)
	require.True(t, tok1)
	assert.Equal(t, "exploit_template", tRes1.Rule)
	tRes2, tok2 := tr.ObserveRequest(http.MethodGet, reqB, nil, "ip-c2", "AS300", now.Add(time.Minute))
	require.True(t, tok2)
	assert.Equal(t, tRes1.ClusterID, tRes2.ClusterID)
	assert.Equal(t, 2, tRes2.DistinctSources)
}

func TestProgressiveDeceptionTimingScalesAndRespectsCapAndSessionLimit(t *testing.T) {
	pol := &PolicySubset{
		Name:  "progressive-tarpit-test",
		Hosts: []string{"app.example.test"},
		DeceptionTiming: DeceptionTimingConfig{
			Progressive:             true,
			BaseMs:                  100,
			GrowthMs:                400,
			MaxDelayMs:              5000,
			FloorMs:                 150,
			JitterFraction:          0.25,
			MaxConcurrentPerSession: 2,
		},
		Decoys: []DecoySpec{
			{
				ID:          "env",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain",
				Body:        "K={{canary_token}}\n",
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "progressive-tarpit-salt-0123456789ab"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	hdrs := map[string]string{
		"host":       "app.example.test",
		"cookie":     "session_id=agent-slow",
		"user-agent": "python-httpx/0.28",
	}
	var first, tenth time.Duration
	for i := range 10 {
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", hdrs, true)
		require.Equal(t, HTTPActionImmediate, dec.Action)
		d := dec.Immediate.DeceptionDelay
		assert.GreaterOrEqual(t, d, 150*time.Millisecond, "must stay at or above floor_ms")
		assert.LessOrEqual(t, d, 5000*time.Millisecond, "must stay at or below max_delay_ms")
		if i == 0 {
			first = d
		}
		if i == 9 {
			tenth = d
		}
	}
	assert.Greater(t, tenth, first, "progressive delay must grow logarithmically with depth")

	// Reject floor_ms >= max_delay_ms or max_delay_ms > 23000.
	bad := *pol
	bad.DeceptionTiming.MaxDelayMs = 25000
	require.Error(t, bad.Validate())

	// Presence-aware YAML decoder rejects explicit max_concurrent_per_session: 0.
	zeroPath := filepath.Join(t.TempDir(), "zero_conc.yaml")
	require.NoError(t, os.WriteFile(zeroPath, []byte(`
name: zero-conc
hosts: ["app.example.test"]
session: { cookie_name: sid }
deception_timing:
  progressive: true
  max_concurrent_per_session: 0
`), 0o600))
	_, loadErr := LoadPolicy(zeroPath)
	require.Error(t, loadErr)
	assert.Contains(t, loadErr.Error(), "max_concurrent_per_session")
}

func TestEnvoyGRPCAdapterObservesPayloadCluster(t *testing.T) {
	pol := &PolicySubset{
		Name:  "grpc-cluster-test",
		Hosts: []string{"app.example.test"},
		Decoys: []DecoySpec{
			{
				ID:          "env",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain",
				Body:        "K={{canary_token}}\n",
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "grpc-cluster-test-salt-0123456789ab"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// Deterministic 560-char high-entropy encoded payload delivered across two different IPs over gRPC ext_proc.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var blob strings.Builder
	for i := range 560 {
		blob.WriteByte(alphabet[(i*37+i/7)%len(alphabet)])
	}
	target := "/api/search?p=" + blob.String()

	sendReq := func(ip string) {
		stream := &stubExtProcStream{
			ctx: t.Context(),
			reqs: []*extprocv3.ProcessingRequest{
				{
					Request: &extprocv3.ProcessingRequest_RequestHeaders{
						RequestHeaders: &extprocv3.HttpHeaders{
							EndOfStream: true,
							Headers: &corev3.HeaderMap{
								Headers: []*corev3.HeaderValue{
									{Key: ":method", RawValue: []byte("GET")},
									{Key: ":path", RawValue: []byte(target)},
									{Key: ":authority", RawValue: []byte("app.example.test")},
									{Key: "x-envoy-external-address", RawValue: []byte(ip)},
									{Key: "user-agent", RawValue: []byte("python-httpx/0.28")},
								},
							},
						},
					},
				},
			},
		}
		require.NoError(t, srv.Process(stream))
	}

	sendReq("45.33.32.156")
	sendReq("198.51.100.77")

	res, ok := srv.payloadCampaign.ObserveRequest(http.MethodGet, target, nil, "probe-third", "", time.Now())
	require.True(t, ok)
	assert.Equal(t, "payload_blob", res.Rule)
	assert.Equal(t, 3, res.DistinctSources, "both Envoy gRPC ext_proc requests must be recorded in payload cluster")
}
