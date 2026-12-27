package processor

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var secretRe = regexp.MustCompile(`[0-9A-Za-z]{20,}`)

// TestShippedFrameworkTrapPacks loads each framework pack on its own, checks that every path it claims serves a
// decoy, and checks that routes the framework or its development tools really serve stay untouched.
func TestShippedFrameworkTrapPacks(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pack       string
		probes     []string
		realRoutes []string
	}{
		{
			pack:       "rails_traps.yaml",
			probes:     []string{"/config/database.yml", "/config/master.key", "/log/production.log"},
			realRoutes: []string{"/", "/assets/application.js", "/rails/info/properties", "/rails/active_storage/blobs/1"},
		},
		{
			pack:       "django_traps.yaml",
			probes:     []string{"/settings.py", "/local_settings.py"},
			realRoutes: []string{"/", "/admin/login/", "/static/admin/css/base.css", "/settings/", "/__debug__/"},
		},
		{
			pack:       "laravel_traps.yaml",
			probes:     []string{"/.env", "/storage/logs/laravel.log"},
			realRoutes: []string{"/", "/index.php", "/storage/avatars/1.png", "/telescope", "/_ignition/health-check"},
		},
		{
			pack:       "wordpress_traps.yaml",
			probes:     []string{"/wp-config.php.bak", "/wp-content/mysql.sql"},
			realRoutes: []string{"/", "/wp-login.php", "/wp-admin/install.php", "/xmlrpc.php", "/wp-json/wp/v2/users", "/wp-content/uploads/a.png"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.pack, func(t *testing.T) {
			t.Parallel()

			raw, err := os.ReadFile(filepath.Join("..", "policies", "packs", tc.pack))
			require.NoError(t, err)
			tmp := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(tmp, "packs"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(tmp, "packs", tc.pack), raw, 0o600))
			pol := loadPolicyFromTempYAML(t, tmp, `
name: framework-pack
hosts: ["app.example.test"]
imports:
  - packs/`+tc.pack+`
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
`)
			srv := NewServer(pol, nil, Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })
			ua := map[string]string{"user-agent": "curl/8.7.1"}

			var claimed []string
			for _, d := range pol.Decoys {
				claimed = append(claimed, d.Paths...)
			}
			assert.Subset(t, claimed, tc.probes)
			for _, p := range claimed {
				rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, ua, true)
				require.Equal(t, HTTPActionImmediate, dec.Action, "expected a decoy for %s", p)
				assert.Equal(t, http.StatusOK, dec.Immediate.StatusCode, p)
				assert.True(t, rc.CanaryTripped, p)
				body := string(dec.Immediate.Body)
				assert.NotContains(t, body, "{{", p)
				seen := map[string]bool{}
				for _, secret := range secretRe.FindAllString(body, -1) {
					assert.False(t, seen[secret], "%s repeats one secret", p)
					seen[secret] = true
				}
			}
			for _, p := range tc.realRoutes {
				rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, ua, true)
				assert.NotEqual(t, HTTPActionImmediate, dec.Action, "real route %s must pass", p)
				assert.False(t, rc.CanaryTripped, p)
			}
		})
	}
}
