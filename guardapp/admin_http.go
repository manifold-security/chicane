package guardapp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/guardapp/ui"
	"github.com/manifold-security/chicane/internal/secretfile"
	"github.com/manifold-security/chicane/processor"
)

func newHealthMux(ready *atomic.Bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("draining"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	})
	return mux
}

type adminServerOptions struct {
	// AllowUnauthLoopbackActivity permits unauthenticated GET /_extproc/activity ONLY when
	// EXTPROC_ADMIN_TOKEN is unset AND the bound admin listener address is a loopback IP.
	// Defaults to false (fail-closed) for serve, forward-auth, proxy, and honeypot.
	AllowUnauthLoopbackActivity bool
	// OnAdminBound, when non-nil, is called with the actual bound admin TCP address after
	// all listeners succeed and before primary serving starts.
	OnAdminBound func(boundAdminAddr string)
	// RelayAddr optionally binds a dedicated HTTP listener that serves ONLY POST /_extproc/relay
	// and GET /healthz (never /metrics, /ui, /_extproc/intel, or /taxii2/) for Vercel/PaaS relays.
	RelayAddr string
	// Setup, when non-nil, serves the guided setup page and its endpoints.
	Setup *setupServer
}

func isLoopbackListenerAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil {
		return false
	}
	return tcpAddr.IP.IsLoopback()
}

func isLoopbackRequestHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	host := h
	if strings.ContainsRune(h, ':') {
		if splitHost, _, err := net.SplitHostPort(h); err == nil {
			host = splitHost
		} else {
			host = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		}
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func isLoopbackOriginAllowed(r *http.Request) bool {
	if !isLoopbackRequestHost(r.Host) {
		return false
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !isLoopbackRequestHost(u.Host) {
			return false
		}
	}
	return true
}

func newAdminAndHealthServers(
	cfg *config.Config,
	router *processor.Router,
	ready *atomic.Bool,
	logger *slog.Logger,
) (net.Listener, *http.Server, net.Listener, *http.Server, error) {
	return newAdminAndHealthServersWithOptions(cfg, router, ready, logger, adminServerOptions{})
}

func newAdminAndHealthServersWithOptions(
	cfg *config.Config,
	router *processor.Router,
	ready *atomic.Bool,
	logger *slog.Logger,
	adminOpts adminServerOptions,
) (net.Listener, *http.Server, net.Listener, *http.Server, error) {
	adminToken, err := secretfile.Read("EXTPROC_ADMIN_TOKEN")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	adminToken = strings.TrimSpace(adminToken)
	adminLis, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("listen admin %q: %w", cfg.AdminAddr, err)
	}
	var healthLis net.Listener
	if strings.TrimSpace(cfg.HealthAddr) != "" {
		healthLis, err = net.Listen("tcp", cfg.HealthAddr)
		if err != nil {
			return nil, nil, nil, nil, errors.Join(fmt.Errorf("listen health %q: %w", cfg.HealthAddr, err), adminLis.Close())
		}
	}

	mux := newHealthMux(ready)
	// /metrics and /_extproc/stats stay unauthenticated for Prometheus scrapers and local
	// operational checks; EXTPROC_ADMIN_ADDR defaults to loopback (127.0.0.1:9090), and
	// container/Kubernetes deployments binding non-loopback (e.g. :9090) rely on NetworkPolicy
	// to isolate the admin port. Sensitive endpoints below (/canaries, /intel) require
	// Bearer EXTPROC_ADMIN_TOKEN regardless of bind address.
	metricsHandler := router.MetricsHandler()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		router.RefreshCanaryArmedMetrics()
		metricsHandler.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /_extproc/stats", func(w http.ResponseWriter, _ *http.Request) {
		payload, err := json.Marshal(router.StatsSnapshot())
		if err != nil {
			logger.Error("marshal extproc stats failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(payload); err != nil {
			logger.Warn("write extproc stats response failed", "err", err)
		}
	})
	var adminTokenSum [sha256.Size]byte
	if adminToken != "" {
		adminTokenSum = sha256.Sum256([]byte(adminToken))
	}
	authorizeAdmin := func(w http.ResponseWriter, r *http.Request, disabledCode, endpointPath string) bool {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if adminToken == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `{"error":%q,"message":"Set EXTPROC_ADMIN_TOKEN or EXTPROC_ADMIN_TOKEN_FILE to authorize %s."}`, disabledCode, endpointPath)
			return false
		}
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		scheme, presented, ok := strings.Cut(authz, " ")
		presentedSum := sha256.Sum256([]byte(strings.TrimSpace(presented)))
		if !ok || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(presentedSum[:], adminTokenSum[:]) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", `Bearer realm="extproc-admin"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Valid Bearer EXTPROC_ADMIN_TOKEN required."}`))
			return false
		}
		return true
	}
	allowUnauthLoopbackActivity := adminOpts.AllowUnauthLoopbackActivity && adminToken == "" && isLoopbackListenerAddr(adminLis.Addr())
	uiHandler := ui.Handler()
	if adminOpts.Setup != nil {
		uiHandler = ui.HandlerWithSetupLink()
		adminOpts.Setup.register(mux, authorizeAdmin, allowUnauthLoopbackActivity)
	}
	mux.Handle("GET /ui", uiHandler)
	mux.Handle("GET /ui/", uiHandler)
	mux.HandleFunc("GET /_extproc/activity", func(w http.ResponseWriter, r *http.Request) {
		loopbackBypass := allowUnauthLoopbackActivity && isLoopbackOriginAllowed(r)
		if !loopbackBypass && !authorizeAdmin(w, r, "activity_disabled", "/_extproc/activity") {
			return
		}
		payload, err := json.Marshal(router.LiveActivitySnapshot())
		if err != nil {
			logger.Error("marshal extproc activity failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(payload); err != nil {
			logger.Warn("write extproc activity response failed", "err", err)
		}
	})
	mux.HandleFunc("GET /_extproc/canaries", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "canary_inventory_disabled", "/_extproc/canaries") {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		payload, err := json.Marshal(router.CanaryInventorySnapshot(r.Context()))
		if err != nil {
			logger.Error("marshal extproc canaries failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(payload); err != nil {
			logger.Warn("write extproc canaries response failed", "err", err)
		}
	})
	mux.HandleFunc("GET /_extproc/intel", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "intel_export_disabled", "/_extproc/intel") {
			return
		}
		q, queryErr := url.ParseQuery(r.URL.RawQuery)
		if queryErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_query","message":"Malformed query string."}`))
			return
		}
		var format string
		switch strings.ToLower(strings.TrimSpace(q.Get("format"))) {
		case "", "json":
			format = "json"
		case "cloudflare":
			format = "cloudflare"
		case "aws-waf":
			format = "aws-waf"
		case "envoy-rbac":
			format = "envoy-rbac"
		case "crowdsec":
			format = "crowdsec"
		case "stix":
			format = "stix"
		case "nginx-geo":
			format = "nginx-geo"
		case "haproxy":
			format = "haproxy"
		case "nftables":
			format = "nftables"
		case "txt":
			format = "txt"
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_format","message":"format must be json, cloudflare, aws-waf, envoy-rbac, crowdsec, stix, nginx-geo, haproxy, nftables, or txt."}`))
			return
		}
		var minConf string
		switch strings.ToLower(strings.TrimSpace(q.Get("min_confidence"))) {
		case "":
			minConf = ""
		case "medium":
			minConf = "medium"
		case "high":
			minConf = "high"
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_min_confidence","message":"min_confidence must be medium or high."}`))
			return
		}
		var minHits int64
		if rawHits := strings.TrimSpace(q.Get("min_hits")); rawHits != "" {
			parsed, parseErr := strconv.ParseInt(rawHits, 10, 64)
			if parseErr != nil || parsed < 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_min_hits","message":"min_hits must be a positive integer."}`))
				return
			}
			minHits = parsed
		}
		includeRawIP := true
		if rawInc := strings.TrimSpace(q.Get("include_raw_ip")); rawInc != "" {
			parsed, parseErr := strconv.ParseBool(rawInc)
			if parseErr != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_include_raw_ip","message":"include_raw_ip must be true or false."}`))
				return
			}
			includeRawIP = parsed
		}
		if !includeRawIP && format != "json" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_include_raw_ip","message":"include_raw_ip=false is only supported with format=json."}`))
			return
		}
		luredOnly := false
		if rawLured := strings.TrimSpace(q.Get("lured_only")); rawLured != "" {
			parsed, parseErr := strconv.ParseBool(rawLured)
			if parseErr != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_lured_only","message":"lured_only must be true or false."}`))
				return
			}
			luredOnly = parsed
		}
		snapCtx, snapCancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer snapCancel()
		snap := router.AttackerIntelSnapshotContext(snapCtx, processor.AttackerIntelQuery{
			Policy:        strings.TrimSpace(q.Get("policy")),
			MinConfidence: minConf,
			MinHits:       minHits,
			IncludeRawIP:  includeRawIP,
			LuredOnly:     luredOnly,
		})
		var payloadIOCs []processor.PayloadIOCReport
		if format == "stix" {
			payloadIOCs = router.PayloadIOCSnapshot()
		}
		ct, payload, err := processor.FormatAttackerIntelWithIOCs(snap, payloadIOCs, format)
		if err != nil {
			if errors.Is(err, processor.ErrIntelSnapshotIncomplete) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error":   "intel_snapshot_incomplete",
					"message": err.Error(),
				})
				return
			}
			if errors.Is(err, processor.ErrIntelExportTooLarge) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error":   "intel_export_too_large",
					"message": err.Error(),
				})
				return
			}
			logger.Error("format extproc intel failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(payload); err != nil {
			logger.Warn("write extproc intel response failed", "err", err)
		}
	})
	writeTAXIIJSON := func(w http.ResponseWriter, body any, firstAdded, lastAdded string) {
		w.Header().Set("Content-Type", processor.TAXIIMediaType())
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if firstAdded != "" {
			w.Header().Set("X-TAXII-Date-Added-First", firstAdded)
		}
		if lastAdded != "" {
			w.Header().Set("X-TAXII-Date-Added-Last", lastAdded)
		}
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(body); err != nil {
			logger.Warn("write taxii response failed", "err", err)
		}
	}
	mux.HandleFunc("GET /taxii2/", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "taxii_disabled", "/taxii2/") {
			return
		}
		writeTAXIIJSON(w, processor.TAXIIDiscoveryPayload(), "", "")
	})
	mux.HandleFunc("GET /taxii2/api/", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "taxii_disabled", "/taxii2/api/") {
			return
		}
		writeTAXIIJSON(w, processor.TAXIIAPIRootPayload(), "", "")
	})
	mux.HandleFunc("GET /taxii2/api/collections/", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "taxii_disabled", "/taxii2/api/collections/") {
			return
		}
		writeTAXIIJSON(w, map[string]any{"collections": processor.TAXIICollections()}, "", "")
	})
	mux.HandleFunc("GET /taxii2/api/collections/{id}/", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "taxii_disabled", "/taxii2/api/collections/") {
			return
		}
		col, ok := processor.TAXIICollectionByID(r.PathValue("id"))
		if !ok {
			processor.WriteTAXIIError(w, http.StatusNotFound, "Not Found", "Unknown TAXII collection.")
			return
		}
		writeTAXIIJSON(w, col, "", "")
	})
	serveTAXIIObjects := func(manifest bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !authorizeAdmin(w, r, "taxii_disabled", "/taxii2/api/collections/") {
				return
			}
			colID := r.PathValue("id")
			if _, ok := processor.TAXIICollectionByID(colID); !ok {
				processor.WriteTAXIIError(w, http.StatusNotFound, "Not Found", "Unknown TAXII collection.")
				return
			}
			luredOnly := colID == "attackers-lured"
			if rawLured := strings.TrimSpace(r.URL.Query().Get("lured_only")); rawLured != "" {
				parsed, err := strconv.ParseBool(rawLured)
				if err != nil {
					processor.WriteTAXIIError(w, http.StatusBadRequest, "Bad Request", "lured_only must be true or false.")
					return
				}
				luredOnly = luredOnly || parsed
			}
			snapCtx, snapCancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer snapCancel()
			snap := router.AttackerIntelSnapshotContext(snapCtx, processor.AttackerIntelQuery{
				IncludeRawIP: true,
				LuredOnly:    luredOnly,
			})
			var payloadIOCs []processor.PayloadIOCReport
			if !luredOnly {
				payloadIOCs = router.PayloadIOCSnapshot()
			}
			env, firstAdded, lastAdded, statusCode, errMsg := processor.BuildTAXIIObjectsEnvelope(snap, payloadIOCs, r, manifest)
			if statusCode != http.StatusOK {
				processor.WriteTAXIIError(w, statusCode, http.StatusText(statusCode), errMsg)
				return
			}
			writeTAXIIJSON(w, env, firstAdded, lastAdded)
		}
	}
	mux.HandleFunc("GET /taxii2/api/collections/{id}/objects/", serveTAXIIObjects(false))
	mux.HandleFunc("GET /taxii2/api/collections/{id}/manifest/", serveTAXIIObjects(true))
	relayCfg, relayCfgErr := loadRelayConfig()
	if relayCfgErr != nil {
		return nil, nil, nil, nil, errors.Join(relayCfgErr, adminLis.Close(), closeIfNonNil(healthLis))
	}
	mux.HandleFunc("POST /_extproc/relay", newRelayHandler(router, relayCfg, logger))
	mux.HandleFunc("POST /_extproc/decisions", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "decision_ingest_disabled", "/_extproc/decisions") {
			return
		}
		const maxDecisionBodyBytes = 1 << 20
		body, readErr := io.ReadAll(io.LimitReader(r.Body, maxDecisionBodyBytes+1))
		if readErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"read_failed","message":"Failed to read request body."}`))
			return
		}
		if len(body) > maxDecisionBodyBytes {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte(`{"error":"body_too_large","message":"Request body exceeds 1 MiB limit."}`))
			return
		}
		var req struct {
			Policy    json.RawMessage             `json:"policy,omitempty"`
			Decisions []processor.IPDecisionInput `json:"decisions"`
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_json","message":"Expected JSON object with decisions array."}`))
			return
		}
		var targetPolicy string
		if len(req.Policy) > 0 {
			if strings.TrimSpace(string(req.Policy)) == "null" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_policy","message":"policy must be a string or omitted, not null."}`))
				return
			}
			if err := json.Unmarshal(req.Policy, &targetPolicy); err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_policy","message":"policy must be a string."}`))
				return
			}
		}
		maxDecisionBatch := 4096
		if rawMax := strings.TrimSpace(os.Getenv("EXTPROC_DECISION_MAX_BATCH")); rawMax != "" {
			parsedMax, parseErr := strconv.Atoi(rawMax)
			if parseErr != nil || parsedMax < 1 || parsedMax > 4096 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"invalid_server_config","message":"EXTPROC_DECISION_MAX_BATCH must be an integer between 1 and 4096."}`))
				return
			}
			maxDecisionBatch = parsedMax
		}
		if len(req.Decisions) == 0 || len(req.Decisions) > maxDecisionBatch {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "invalid_batch",
				"message": fmt.Sprintf("decisions must contain between 1 and %d entries.", maxDecisionBatch),
			})
			return
		}
		var allowPrefixes []netip.Prefix
		if rawAllow := strings.TrimSpace(os.Getenv("EXTPROC_DECISION_ALLOWLIST_CIDRS")); rawAllow != "" {
			parsedAllow, parseErr := processor.ParseAllowlistPrefixes(strings.Split(rawAllow, ","))
			if parseErr != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"invalid_server_config","message":"EXTPROC_DECISION_ALLOWLIST_CIDRS contains an invalid IP or CIDR."}`))
				return
			}
			allowPrefixes = parsedAllow
		}
		if len(allowPrefixes) > 0 {
			for i, item := range req.Decisions {
				if addr, aErr := processor.ParseExactHostIP(item.IP); aErr == nil {
					if processor.AllowlistContainsAddr(allowPrefixes, addr) {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"error":   "allowlisted_ip",
							"index":   i,
							"message": "decision IP matches EXTPROC_DECISION_ALLOWLIST_CIDRS; refusing to block allowlisted infrastructure.",
						})
						return
					}
				}
			}
		}
		published := 0
		mirrorDropped := 0
		for i, item := range req.Decisions {
			n, dropped, pubErr := router.PublishIPDecision(targetPolicy, item)
			if pubErr != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":          "invalid_decision",
					"index":          i,
					"published":      published,
					"mirror_dropped": mirrorDropped,
					"message":        pubErr.Error(),
				})
				return
			}
			published += n
			mirrorDropped += dropped
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accepted":       len(req.Decisions),
			"published":      published,
			"mirror_dropped": mirrorDropped,
		})
	})
	mux.HandleFunc("GET /_extproc/shields", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "route_shields_disabled", "/_extproc/shields") {
			return
		}
		q, queryErr := url.ParseQuery(r.URL.RawQuery)
		if queryErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_query","message":"Malformed query string."}`))
			return
		}
		shields, err := router.ListRouteShields(strings.TrimSpace(q.Get("policy")))
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "invalid_policy",
				"message": err.Error(),
			})
			return
		}
		if shields == nil {
			shields = []processor.RouteShield{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"shields": shields,
		})
	})
	mux.HandleFunc("POST /_extproc/shields", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "route_shields_disabled", "/_extproc/shields") {
			return
		}
		const maxShieldBodyBytes = 64 << 10
		body, readErr := io.ReadAll(io.LimitReader(r.Body, maxShieldBodyBytes+1))
		if readErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"read_failed","message":"Failed to read request body."}`))
			return
		}
		if len(body) > maxShieldBodyBytes {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte(`{"error":"body_too_large","message":"Request body exceeds 64 KiB limit."}`))
			return
		}
		var req struct {
			Policy     string                    `json:"policy,omitempty"`
			ID         string                    `json:"id,omitempty"`
			PathPrefix string                    `json:"path_prefix"`
			Methods    []string                  `json:"methods,omitempty"`
			Mode       processor.RouteShieldMode `json:"mode"`
			Reason     string                    `json:"reason,omitempty"`
			Source     string                    `json:"source,omitempty"`
			TTLSeconds *int64                    `json:"ttl_seconds,omitempty"`
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_json","message":"Expected JSON route shield object."}`))
			return
		}
		shield, published, mirrorDropped, err := router.SetRouteShield(req.Policy, processor.RouteShieldInput{
			ID:         req.ID,
			PathPrefix: req.PathPrefix,
			Methods:    req.Methods,
			Mode:       req.Mode,
			Reason:     req.Reason,
			Source:     req.Source,
			TTLSeconds: req.TTLSeconds,
		})
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "invalid_shield",
				"message": err.Error(),
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"published":      published,
			"mirror_dropped": mirrorDropped,
			"shield":         shield,
		})
	})
	mux.HandleFunc("DELETE /_extproc/shields", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeAdmin(w, r, "route_shields_disabled", "/_extproc/shields") {
			return
		}
		q, queryErr := url.ParseQuery(r.URL.RawQuery)
		if queryErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_query","message":"Malformed query string."}`))
			return
		}
		policyName := strings.TrimSpace(q.Get("policy"))
		shieldID := strings.TrimSpace(q.Get("id"))
		pathPrefix := strings.TrimSpace(q.Get("path_prefix"))
		if r.Body != nil {
			const maxDelBodyBytes = 16 << 10
			body, readErr := io.ReadAll(io.LimitReader(r.Body, maxDelBodyBytes+1))
			if readErr != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"read_failed","message":"Failed to read request body."}`))
				return
			}
			if len(body) > maxDelBodyBytes {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write([]byte(`{"error":"body_too_large","message":"Request body exceeds 16 KiB limit."}`))
				return
			}
			if len(bytes.TrimSpace(body)) > 0 {
				var req struct {
					Policy     string `json:"policy,omitempty"`
					ID         string `json:"id,omitempty"`
					PathPrefix string `json:"path_prefix,omitempty"`
				}
				dec := json.NewDecoder(strings.NewReader(string(body)))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_json","message":"Expected JSON object with id or path_prefix."}`))
					return
				}
				bodyPolicy := strings.TrimSpace(req.Policy)
				bodyID := strings.TrimSpace(req.ID)
				bodyPath := strings.TrimSpace(req.PathPrefix)
				if (policyName != "" && bodyPolicy != "" && policyName != bodyPolicy) ||
					(shieldID != "" && bodyID != "" && shieldID != bodyID) ||
					(pathPrefix != "" && bodyPath != "" && pathPrefix != bodyPath) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"conflicting_selectors","message":"Query parameters and JSON body specify conflicting shield selectors."}`))
					return
				}
				policyName = cmp.Or(policyName, bodyPolicy)
				shieldID = cmp.Or(shieldID, bodyID)
				pathPrefix = cmp.Or(pathPrefix, bodyPath)
			}
		}
		removed, mirrorDropped, err := router.DeleteRouteShield(policyName, shieldID, pathPrefix)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "invalid_shield",
				"message": err.Error(),
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"removed":        removed,
			"mirror_dropped": mirrorDropped,
		})
	})
	adminSrv := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	var healthSrvHTTP *http.Server
	if healthLis != nil {
		healthSrvHTTP = &http.Server{
			Addr:              cfg.HealthAddr,
			Handler:           newHealthMux(ready),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    1 << 14,
		}
	}
	return adminLis, adminSrv, healthLis, healthSrvHTTP, nil
}

func shutdownHTTPServer(srv *http.Server, name string, timeout time.Duration, logger *slog.Logger) {
	if srv == nil {
		return
	}
	sctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		logger.Warn(name+" server graceful shutdown failed; forcing close", "err", err)
		if cerr := srv.Close(); cerr != nil {
			logger.Warn(name+" server forced close failed", "err", cerr)
		}
	}
}

func runWithAdmin(
	cfg *config.Config,
	router *processor.Router,
	primaryLis net.Listener,
	logger *slog.Logger,
	serve func() error,
	shutdown func(),
) error {
	return runWithAdminOptions(cfg, router, primaryLis, logger, adminServerOptions{}, serve, shutdown)
}

func runWithAdminOptions(
	cfg *config.Config,
	router *processor.Router,
	primaryLis net.Listener,
	logger *slog.Logger,
	adminOpts adminServerOptions,
	serve func() error,
	shutdown func(),
) error {
	var ready atomic.Bool
	ready.Store(true)

	adminLis, adminSrv, healthLis, healthSrvHTTP, err := newAdminAndHealthServersWithOptions(cfg, router, &ready, logger, adminOpts)
	if err != nil {
		return errors.Join(err, primaryLis.Close())
	}
	effRelayAddr := cmp.Or(strings.TrimSpace(adminOpts.RelayAddr), strings.TrimSpace(os.Getenv("EXTPROC_RELAY_ADDR")))
	var relayLis net.Listener
	var relaySrv *http.Server
	if effRelayAddr != "" {
		rCfg, rCfgErr := loadRelayConfig()
		if rCfgErr != nil {
			return errors.Join(rCfgErr, adminLis.Close(), closeIfNonNil(healthLis), primaryLis.Close())
		}
		relayLis, relaySrv, err = newDedicatedRelayServer(effRelayAddr, router, rCfg, logger)
		if err != nil {
			return errors.Join(err, adminLis.Close(), closeIfNonNil(healthLis), primaryLis.Close())
		}
	}
	if adminOpts.OnAdminBound != nil {
		adminOpts.OnAdminBound(adminLis.Addr().String())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var httpErrMu sync.Mutex
	var httpErr error
	recordHTTPErr := func(err error) {
		httpErrMu.Lock()
		httpErr = errors.Join(httpErr, err)
		httpErrMu.Unlock()
		stop()
	}

	shutdownDone := make(chan struct{})
	var httpWG sync.WaitGroup
	httpWG.Go(func() {
		if err := adminSrv.Serve(adminLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			recordHTTPErr(fmt.Errorf("serve admin http: %w", err))
		}
	})
	if healthSrvHTTP != nil {
		httpWG.Go(func() {
			if err := healthSrvHTTP.Serve(healthLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				recordHTTPErr(fmt.Errorf("serve health http: %w", err))
			}
		})
	}
	if relaySrv != nil {
		httpWG.Go(func() {
			if err := relaySrv.Serve(relayLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				recordHTTPErr(fmt.Errorf("serve relay http: %w", err))
			}
		})
	}
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		stop()
		ready.Store(false)
		shutdown()
		shutdownHTTPServer(adminSrv, "admin", 3*time.Second, logger)
		shutdownHTTPServer(healthSrvHTTP, "health", 3*time.Second, logger)
		shutdownHTTPServer(relaySrv, "relay", 3*time.Second, logger)
	}()

	serveErr := serve()
	stop()
	<-shutdownDone
	httpWG.Wait()

	httpErrMu.Lock()
	defer httpErrMu.Unlock()
	return errors.Join(serveErr, httpErr)
}

func closeIfNonNil(c io.Closer) error {
	if c == nil {
		return nil
	}
	return c.Close()
}
