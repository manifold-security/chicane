package guardapp

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/stretchr/testify/require"
)

func TestProxyStreamingTimeout(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "test-hash-salt-at-least-32-bytes-long")
	t.Setenv("EXTPROC_CDN_ATTESTATION_SECRET", "test-attestation-secret-1234567890")
	t.Setenv("POLICY_PATH", "../policies/local_demo.yaml")
	t.Setenv("EXTPROC_MODE", "observe")
	logger := slog.New(slog.DiscardHandler)

	for _, tc := range []struct {
		name, timeout  string
		writeTimeout   time.Duration
		cancelClient   bool
		waitForHeaders bool
	}{
		{"default", "", 60 * time.Second, true, false},
		{"long stream", "2m", 125 * time.Second, true, false},
		{"deadline during stream", "500ms", 60 * time.Second, false, false},
		{"deadline before headers", "500ms", 60 * time.Second, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PROXY_UPSTREAM_TIMEOUT", tc.timeout)
			cfg, err := config.Load()
			require.NoError(t, err)
			router, _, err := InitRouter(&cfg, logger, Options{})
			require.NoError(t, err)
			defer func() { _ = router.Close() }()

			const event = "data: ready\n\n"
			stopped := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !tc.waitForHeaders {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, event)
					_ = http.NewResponseController(w).Flush()
				}
				select {
				case <-r.Context().Done():
					close(stopped)
				case <-time.After(10 * time.Second):
				}
			}))
			defer origin.Close()
			u, err := url.Parse(origin.URL)
			require.NoError(t, err)
			srv, err := newProxyServer(&cfg, router, u, logger)
			require.NoError(t, err)
			require.Equal(t, tc.writeTimeout, srv.WriteTimeout)
			front := httptest.NewUnstartedServer(nil)
			front.Config = srv
			front.Start()
			defer front.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/events", nil)
			require.NoError(t, err)
			resp, err := front.Client().Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			if tc.waitForHeaders {
				require.Equal(t, http.StatusGatewayTimeout, resp.StatusCode)
			} else {
				require.Equal(t, http.StatusOK, resp.StatusCode)
				got := make([]byte, len(event))
				_, err = io.ReadFull(resp.Body, got)
				require.NoError(t, err)
				require.Equal(t, event, string(got))
				if tc.cancelClient {
					cancel()
				}
			}
			select {
			case <-stopped:
			case <-time.After(3 * time.Second):
				t.Fatal("origin request was not canceled")
			}
			if !tc.cancelClient && !tc.waitForHeaders {
				// Headers are committed. The proxy must interrupt the stream instead of appending a JSON 504.
				rest, readErr := io.ReadAll(resp.Body)
				require.ErrorIs(t, readErr, io.ErrUnexpectedEOF)
				require.Empty(t, rest)
			}
		})
	}
}
