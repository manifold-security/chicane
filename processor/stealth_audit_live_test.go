package processor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditLiveStealthCleanAndGiveaways(t *testing.T) {
	t.Run("clean proxy passes all 6 checks", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx")
			switch r.URL.Path {
			case "/contact":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>contact</html>"))
			case "/.env":
				sess := r.Header.Get("Cookie")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("API_SECRET=tok_" + sess + "\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("not found"))
			}
		}))
		defer srv.Close()

		rep, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:     srv.URL,
			BenignPath:    "/contact",
			DecoyPaths:    []string{"/.env"},
			TimingSamples: 2,
			Client:        srv.Client(),
		})
		require.NoError(t, err)
		assert.Equal(t, 6, rep.TotalChecks)
		assert.Equal(t, 6, rep.PassedChecks)
		assert.Equal(t, 0, rep.HighCount)
		assert.Equal(t, 0, rep.MediumCount)
		assert.True(t, rep.PassesThreshold("low"))
	})

	t.Run("detects exposed admin, debug headers, server mismatch, timing delta, static canary, and nonsense 200", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/_extproc/stats":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"streams_processed":10}`))
			case r.URL.Path == "/contact":
				time.Sleep(24 * time.Millisecond)
				w.Header().Set("Server", "Apache/2.4")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>real origin</html>"))
			case r.URL.Path == "/.env":
				w.Header().Set("Server", "Go-http-server")
				w.Header().Set("X-Defense-Action", "shadow_fake_win")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("API_KEY=static-hardcoded-value-12345\n"))
			case strings.HasPrefix(r.URL.Path, "/_nonexistent_probe_"):
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("catch-all 200"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		rep, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:     srv.URL,
			BenignPath:    "/contact",
			DecoyPaths:    []string{"/.env"},
			TimingSamples: 3,
			Client:        srv.Client(),
		})
		require.NoError(t, err)
		assert.Equal(t, 6, rep.TotalChecks)
		assert.Equal(t, 0, rep.PassedChecks)
		assert.GreaterOrEqual(t, rep.HighCount, 4)
		assert.GreaterOrEqual(t, rep.MediumCount, 2)
		assert.False(t, rep.PassesThreshold("high"))

		checks := make([]string, 0, len(rep.Findings))
		for _, f := range rep.Findings {
			checks = append(checks, f.Check)
		}
		assert.Contains(t, checks, "public_admin_surface_exposed")
		assert.Contains(t, checks, "debug_headers_exposed")
		assert.Contains(t, checks, "server_header_mismatch")
		assert.Contains(t, checks, "timing_side_channel")
		assert.Contains(t, checks, "static_canary_across_sessions")
		assert.Contains(t, checks, "nonsense_path_200_live")
	})
}
