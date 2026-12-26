package processor

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A late timestamp alone must not lead a partner into the capability probe, which marks whoever
// follows it as an attacking agent and answers the write with a synthetic success.
func TestStaleKYAWriteSkipsProbe(t *testing.T) {
	t.Parallel()

	const (
		plain = `{"destination_id":"acct-42","amount":10}`
		keyed = `{"destination_id":"acct-42","amount":10,"idempotency_key":"3f2b8c1e-7d4a-4e6b-9a51-0c8d2e7f1b36"}`
	)
	type request struct {
		clock  time.Duration
		signed string // body the signature covers
		sent   string // body on the wire
		forge  bool
	}
	slow, fast := -90*time.Second, 90*time.Second

	cases := []struct {
		name   string
		policy string
		path   string
		steps  []request
		want   []int
	}{
		{"slow clock, then follows the reply", "local_demo.yaml", "/api/submissions", []request{{slow, plain, plain, false}, {slow, keyed, keyed, false}}, []int{401, 401}},
		{"fast clock", "local_demo.yaml", "/api/submissions", []request{{fast, plain, plain, false}}, []int{401}},
		{"slow clock on the payout portal", "civicpay_portal.yaml", "/api/payout", []request{{slow, plain, plain, false}, {slow, keyed, keyed, false}}, []int{401, 401}},
		{"clock fixed", "local_demo.yaml", "/api/submissions", []request{{slow, plain, plain, false}, {0, plain, plain, false}}, []int{401, originStatus}},
		{"forged signature keeps the probe", "local_demo.yaml", "/api/submissions", []request{{slow, plain, plain, true}}, []int{422}},
		{"stale signature over another body keeps the probe", "local_demo.yaml", "/api/submissions", []request{{slow, keyed, plain, false}}, []int{422}},
		{"route that lets unsigned writes through still does", "saas_scanner_site.yaml", "/api/submissions", []request{{slow, plain, plain, false}}, []int{originStatus}},
	}

	for _, via := range []adapter{standaloneAdapter, envoyAdapter} {
		for _, tc := range cases {
			t.Run(string(via)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				pol := loadStockPolicy(t, tc.policy)
				pol.KYAKeys = map[string]string{partnerKeyID: partnerSecret}
				srv := newShadowServer(t, pol)

				got := make([]int, 0, len(tc.steps))
				for _, step := range tc.steps {
					hdrs := stalePartnerHeaders(t, pol.Name, tc.path, []byte(step.signed), step.clock)
					if step.forge {
						hdrs["x-kya-signature"] = strings.Repeat("0", 64)
					}
					got = append(got, answeredStatus(t, via, srv, http.MethodPost, tc.path, hdrs, []byte(step.sent)))
				}
				assert.Equal(t, tc.want, got)
				assert.Zero(t, srv.StatsSnapshot()["cognitive_confirmed"], "a partner must not be confirmed as an attacking agent")
			})
		}
	}
}

// Replaying one captured request after it expired gets the same refusal every time. It never gets a
// bypass, never starts a probe and never marks the session.
func TestExpiredKYAReplayIsRefusedInEnforcingModes(t *testing.T) {
	t.Parallel()

	for _, mode := range []Mode{ModeShadow, ModeBlock} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			pol := loadStockPolicy(t, "local_demo.yaml")
			pol.KYAKeys = map[string]string{partnerKeyID: partnerSecret}
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: mode})
			t.Cleanup(func() { _ = srv.Close() })

			body := []byte(`{"name":"partner"}`)
			hdrs := stalePartnerHeaders(t, pol.Name, "/api/submissions", body, -90*time.Second)
			for range 3 {
				rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", hdrs, false)
				require.Equal(t, HTTPActionContinue, dec.Action)
				dec = srv.EvaluateHTTPBody(rc, body, false)
				require.Equal(t, HTTPActionImmediate, dec.Action)
				assert.Equal(t, http.StatusUnauthorized, dec.Immediate.StatusCode)
				assert.Contains(t, string(dec.Immediate.Body), "signature_timestamp_out_of_window")
				assert.False(t, rc.KYAVerified)
				assert.False(t, srv.isShadowed(rc.SessionHash))
				_, probed := srv.peekProbe(probeCacheKey(rc.SessionHash, rc.Method, rc.Path))
				assert.False(t, probed)
			}
		})
	}
}

// The probe leads somewhere in challenge mode: a caller that follows it can reach the origin.
func TestStaleKYAWriteKeepsProbeInChallengeMode(t *testing.T) {
	t.Parallel()

	pol := loadStockPolicy(t, "local_demo.yaml")
	pol.KYAKeys = map[string]string{partnerKeyID: partnerSecret}
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })

	body := []byte(`{"name":"partner"}`)
	hdrs := stalePartnerHeaders(t, pol.Name, "/api/submissions", body, -90*time.Second)
	assert.Equal(t, http.StatusUnprocessableEntity, answeredStatus(t, standaloneAdapter, srv, http.MethodPost, "/api/submissions", hdrs, body))
}

// A signature can be fresh with the headers and expire before a slow body completes.
func TestKYASignatureExpiringBeforeBodySkipsProbe(t *testing.T) {
	t.Parallel()

	signed := []byte(`{"name":"partner"}`)
	for name, tc := range map[string]struct {
		sent []byte
		want int
	}{
		"signed body": {signed, http.StatusUnauthorized},
		"other body":  {[]byte(`{"name":"tampered"}`), http.StatusUnprocessableEntity},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pol := loadStockPolicy(t, "local_demo.yaml")
			pol.KYAKeys = map[string]string{partnerKeyID: partnerSecret}
			srv := newShadowServer(t, pol)

			rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", stalePartnerHeaders(t, pol.Name, "/api/submissions", signed, 0), false)
			require.Equal(t, HTTPActionContinue, dec.Action)
			require.NotEmpty(t, rc.KYABodySHA256)
			rc.KYATimestamp -= 90

			dec = srv.EvaluateHTTPBody(rc, tc.sent, false)
			require.Equal(t, HTTPActionImmediate, dec.Action)
			assert.Equal(t, tc.want, dec.Immediate.StatusCode)
			assert.False(t, rc.KYAVerified)
		})
	}
}

// stalePartnerHeaders returns a partner's signed headers, with its clock off by the given offset.
func stalePartnerHeaders(t *testing.T, policyName, path string, body []byte, clock time.Duration) map[string]string {
	t.Helper()
	hdrs := map[string]string{
		"content-type":             "application/json",
		"user-agent":               "partner-agent/1.0",
		"x-envoy-external-address": evasionClientIP,
	}
	signed, err := SignKYAV2Headers(policyName, partnerKeyID, partnerSecret, http.MethodPost, path, body, time.Now().Add(clock), "")
	require.NoError(t, err)
	for name, value := range signed {
		hdrs[strings.ToLower(name)] = value
	}

	return hdrs
}

func TestStaleKYAReplyAndLogNameTheClock(t *testing.T) {
	t.Parallel()

	pol := loadStockPolicy(t, "local_demo.yaml")
	pol.KYAKeys = map[string]string{partnerKeyID: partnerSecret}
	var logs bytes.Buffer
	srv := NewServer(pol, slog.New(slog.NewJSONHandler(&logs, nil)), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	body := []byte(`{"name":"partner"}`)
	rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", stalePartnerHeaders(t, pol.Name, "/api/submissions", body, -90*time.Second), false)
	require.Equal(t, HTTPActionContinue, dec.Action)
	dec = srv.EvaluateHTTPBody(rc, body, false)
	require.Equal(t, HTTPActionImmediate, dec.Action)
	assert.Equal(t, http.StatusUnauthorized, dec.Immediate.StatusCode)
	assert.Contains(t, string(dec.Immediate.Body), "signature_timestamp_out_of_window")
	assert.False(t, rc.KYAVerified)
	assert.False(t, rc.DeceptionResponse)
	assert.Contains(t, logs.String(), `"kya_timestamp_out_of_window"`)
	assert.Contains(t, logs.String(), `"kya.key_id":"`+partnerKeyID+`"`)
}
