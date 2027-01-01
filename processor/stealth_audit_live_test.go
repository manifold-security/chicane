package processor

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditLiveStealthCleanAndGiveaways(t *testing.T) {
	t.Run("clean proxy passes all 7 checks with custom session cookie", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx")
			switch r.URL.Path {
			case "/contact":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>contact</html>"))
			case "/.env":
				sess := "anon"
				if c, cErr := r.Cookie("__Host-chicane-sid"); cErr == nil && c.Value != "" {
					sess = c.Value
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("API_SECRET=tok_" + sess + "\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("not found"))
			}
		}))
		defer srv.Close()

		rep, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:         srv.URL,
			BenignPath:        "/contact",
			DecoyPaths:        []string{"/.env"},
			SessionCookieName: "__Host-chicane-sid",
			TimingSamples:     2,
			Client:            srv.Client(),
		})
		require.NoError(t, err)
		assert.Equal(t, 7, rep.TotalChecks)
		assert.Equal(t, 7, rep.PassedChecks)
		assert.Equal(t, 0, rep.HighCount)
		assert.Equal(t, 0, rep.MediumCount)
		assert.True(t, rep.PassesThreshold("low"))
	})

	t.Run("detects exposed admin, debug headers, server mismatch, timing delta, static canary despite changing timestamp, and nonsense 200", func(t *testing.T) {
		tick := 0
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
				tick++
				w.Header().Set("Server", "Go-http-server")
				w.Header().Set("X-Defense-Action", "shadow_fake_win")
				w.WriteHeader(http.StatusOK)
				badJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
					base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin_canary_user"}`)) + ".sig123456"
				_, _ = w.Write([]byte("REQ_SEQ=" + string(rune('0'+tick)) + "\nAPI_KEY=static-hardcoded-value-12345\nTOKEN=" + badJWT + "\n"))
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
		assert.Equal(t, 7, rep.TotalChecks)
		assert.Equal(t, 0, rep.PassedChecks)
		assert.GreaterOrEqual(t, rep.HighCount, 5)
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
		assert.Contains(t, checks, "live_hidden_deception_tell")
		assert.Contains(t, checks, "nonsense_path_200_live")
	})

	t.Run("rejects target URL with path prefix or userinfo and skips un-evaluated checks on 404 decoys", func(t *testing.T) {
		_, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL: "https://user:supersecret@example.com",
		})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "supersecret")

		_, err = AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL: "https://example.com/subpath",
		})
		require.Error(t, err)

		srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/contact" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv404.Close()

		rep, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:  srv404.URL,
			BenignPath: "/contact",
			DecoyPaths: []string{"/.env"},
			Client:     srv404.Client(),
		})
		require.NoError(t, err)
		// Admin, debug_headers, live_hidden_deception_tell (scans fetched non-2xx responses too),
		// and nonsense_path_200_live ran; parity, timing, and rotation were skipped.
		assert.Equal(t, 4, rep.TotalChecks)
		assert.Equal(t, 4, rep.PassedChecks)
		assert.Len(t, rep.SkippedSurfaces, 3)
	})

	t.Run("detects static quoted JSON secrets and 401/403 Chicane admin endpoints", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx")
			switch r.URL.Path {
			case "/_extproc/activity":
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"activity_disabled","message":"Set EXTPROC_ADMIN_TOKEN"}`))
			case "/_extproc/canaries":
				w.Header().Set("WWW-Authenticate", `Bearer realm="extproc-admin"`)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			case "/contact":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>ok</html>"))
			case "/openapi.json":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"api_key":"static-json-secret-987654"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		rep, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:     srv.URL,
			BenignPath:    "/contact",
			DecoyPaths:    []string{"/openapi.json"},
			TimingSamples: 2,
			Client:        srv.Client(),
		})
		require.NoError(t, err)

		var adminSurfaces []string
		checks := make([]string, 0, len(rep.Findings))
		for _, f := range rep.Findings {
			checks = append(checks, f.Check)
			if f.Check == "public_admin_surface_exposed" {
				adminSurfaces = append(adminSurfaces, f.Surfaces...)
			}
		}
		assert.Contains(t, checks, "public_admin_surface_exposed")
		assert.Contains(t, adminSurfaces, "/_extproc/activity")
		assert.Contains(t, adminSurfaces, "/_extproc/canaries")
		assert.Contains(t, checks, "static_canary_across_sessions")
	})

	t.Run("ignores OpenAPI tokenUrl metadata, catches partial static credential and /_extproc/intel, rejects bad cookie name", func(t *testing.T) {
		_, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:         "http://127.0.0.1:8080",
			SessionCookieName: "bad/cookie",
		})
		require.Error(t, err)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx")
			switch r.URL.Path {
			case "/_extproc/intel":
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"intel_export_disabled","message":"Set EXTPROC_ADMIN_TOKEN"}`))
			case "/contact":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			case "/openapi.json":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"components":{"securitySchemes":{"oauth":{"flows":{"clientCredentials":{"tokenUrl":"https://auth.example.com/oauth/token"}}}}}}`))
			case "/.env":
				sess := "anon"
				if c, cErr := r.Cookie("session_id"); cErr == nil && c.Value != "" {
					sess = c.Value
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("API_TOKEN=rot_" + sess + "\nDB_PASSWORD=hardcoded-static-pass-999\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		// OpenAPI tokenUrl alone must NOT trigger static_canary_across_sessions.
		repSpec, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:     srv.URL,
			BenignPath:    "/contact",
			DecoyPaths:    []string{"/openapi.json"},
			TimingSamples: 2,
			Client:        srv.Client(),
		})
		require.NoError(t, err)
		specChecks := make([]string, 0, len(repSpec.Findings))
		var adminSurfaces []string
		for _, f := range repSpec.Findings {
			specChecks = append(specChecks, f.Check)
			if f.Check == "public_admin_surface_exposed" {
				adminSurfaces = append(adminSurfaces, f.Surfaces...)
			}
		}
		assert.NotContains(t, specChecks, "static_canary_across_sessions")
		assert.Contains(t, adminSurfaces, "/_extproc/intel")

		// Partial rotation (rotating API_TOKEN + static DB_PASSWORD) MUST trigger static_canary_across_sessions.
		repEnv, err := AuditLiveStealth(context.Background(), LiveStealthAuditOptions{
			TargetURL:     srv.URL,
			BenignPath:    "/contact",
			DecoyPaths:    []string{"/.env"},
			TimingSamples: 2,
			Client:        srv.Client(),
		})
		require.NoError(t, err)
		envChecks := make([]string, 0, len(repEnv.Findings))
		for _, f := range repEnv.Findings {
			envChecks = append(envChecks, f.Check)
		}
		assert.Contains(t, envChecks, "static_canary_across_sessions")
	})
}
