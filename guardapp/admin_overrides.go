package guardapp

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/manifold-security/chicane/processor"
)

type adminAuthorizer func(w http.ResponseWriter, r *http.Request, disabledCode, endpointPath string) bool

// registerOverrides adds the two things an operator can change from the dashboard. Both always need
// the admin token, even with --ui-no-auth.
//
//	PUT, DELETE /_extproc/watch-only                         stop trapping, or start again
//	PUT, DELETE /_extproc/allowed/{visitor}?policy={policy}  let one visitor through, or stop
func registerOverrides(mux *http.ServeMux, router *processor.Router, authorize adminAuthorizer) {
	handle := func(pattern string, change func(r *http.Request) (map[string]any, error)) {
		_, endpointPath, _ := strings.Cut(pattern, " ")
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !authorize(w, r, "overrides_disabled", endpointPath) {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			result, err := change(r)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				result = map[string]any{"error": "invalid_override", "message": err.Error()}
			}
			_ = json.NewEncoder(w).Encode(result)
		})
	}

	handle("PUT /_extproc/watch-only", func(*http.Request) (map[string]any, error) {
		dropped, err := router.StartWatchOnly()
		return map[string]any{"watch_only": true, "mirror_dropped": dropped}, err
	})
	handle("DELETE /_extproc/watch-only", func(*http.Request) (map[string]any, error) {
		dropped, err := router.StopWatchOnly()
		return map[string]any{"watch_only": false, "mirror_dropped": dropped}, err
	})
	handle("PUT /_extproc/allowed/{visitor}", func(r *http.Request) (map[string]any, error) {
		until, dropped, err := router.AllowVisitor(r.URL.Query().Get("policy"), r.PathValue("visitor"))
		return map[string]any{"allowed_until": until.UTC().Format(time.RFC3339), "mirror_dropped": dropped}, err
	})
	handle("DELETE /_extproc/allowed/{visitor}", func(r *http.Request) (map[string]any, error) {
		dropped, err := router.DisallowVisitor(r.URL.Query().Get("policy"), r.PathValue("visitor"))
		return map[string]any{"mirror_dropped": dropped}, err
	})
}
