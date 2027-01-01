package guardapp

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/guardapp/guidedsetup"
	"github.com/manifold-security/chicane/guardapp/ui"
	"github.com/manifold-security/chicane/processor"
)

const (
	setupHeader       = "X-Chicane-Setup"
	maxSetupBodyBytes = 32 << 10
	maxSetupPlans     = 8
	setupDownloadName = "chicane-policy.yaml"
)

type setupConfig struct {
	out string // as given on the command line
	abs string
}

// newSetupConfig validates the --setup flags. It returns nil when setup is off.
func newSetupConfig(enabled bool, out string, cfg *config.Config, opts *Options) (*setupConfig, error) {
	out = strings.TrimSpace(out)
	if !enabled {
		if out != "" {
			return nil, errors.New("--setup-out requires --setup")
		}
		return nil, nil
	}
	mode, err := processor.ParseMode(cfg.Mode)
	if err != nil {
		return nil, fmt.Errorf("parse mode: %w", err)
	}
	if mode != processor.ModeObserve {
		return nil, fmt.Errorf("--setup only works in observe mode, but the mode is %s; use --mode observe or drop --setup", mode)
	}
	if len(cfg.ExtraPolicyPaths) > 0 {
		return nil, errors.New("--setup only works with a single policy; unset EXTRA_POLICY_PATHS or drop --setup")
	}
	if p := strings.TrimSpace(cfg.PolicyPath); p != "" {
		return nil, fmt.Errorf("--setup builds on the built-in starter policy and cannot change your own policy file %q; drop --policy and POLICY_PATH, or drop --setup", p)
	}
	if opts.DefaultContainerPolicyPath != "" || opts.DefaultLocalPolicyPath != "" {
		def := opts.resolveDefaultPolicyPath()
		if _, err := os.Stat(def); err == nil {
			return nil, fmt.Errorf("--setup builds on the built-in starter policy and cannot change the default policy file %q", def)
		}
	}
	opts.preferFallbackPolicy = true

	sc := &setupConfig{out: out}
	if out == "" {
		return sc, nil
	}
	if ext := strings.ToLower(filepath.Ext(out)); ext != ".yaml" && ext != ".yml" {
		return nil, fmt.Errorf("--setup-out %q must end in .yaml or .yml", out)
	}
	if sc.abs, err = filepath.Abs(out); err != nil {
		return nil, fmt.Errorf("--setup-out %q: %w", out, err)
	}
	if _, err := os.Lstat(sc.abs); err == nil {
		return nil, fmt.Errorf("--setup-out %q already exists and guided setup will not overwrite it; choose a new file name", out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("--setup-out %q: %w", out, err)
	}
	if fi, err := os.Stat(filepath.Dir(sc.abs)); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("--setup-out %q: directory %q does not exist", out, filepath.Dir(sc.abs))
	}
	return sc, nil
}

type setupServer struct {
	cfg     *setupConfig
	learner *guidedsetup.Learner
	planner *guidedsetup.Planner
	command string
	logger  *slog.Logger

	mu      sync.Mutex
	plans   []cachedPlan
	written *[sha256.Size]byte
}

type cachedPlan struct {
	id   string
	plan *guidedsetup.Plan
}

func newSetupServer(sc *setupConfig, cfg *config.Config, upstream *url.URL, binary string, uiNoAuth bool, relayAddr string, logger *slog.Logger) (*setupServer, error) {
	l := guidedsetup.NewLearner()
	pl, err := guidedsetup.NewPlanner(l, []byte(embeddedStarterProxyPolicyYAML))
	if err != nil {
		return nil, fmt.Errorf("init guided setup: %w", err)
	}
	return &setupServer{
		cfg:     sc,
		learner: l,
		planner: pl,
		command: setupRestartCommand(sc, cfg, upstream, binary, uiNoAuth, relayAddr),
		logger:  logger,
	}, nil
}

func setupRestartCommand(sc *setupConfig, cfg *config.Config, upstream *url.URL, binary string, uiNoAuth bool, relayAddr string) string {
	up := *upstream
	up.User = nil
	var args []string
	if cfg.ProxyPreserveHost {
		args = append(args, "PROXY_PRESERVE_HOST=true")
	}
	if cfg.ProxyTrustedProxy {
		args = append(args, "PROXY_TRUSTED_PROXY=true")
	}
	add := func(flag, val string) {
		if val = strings.TrimSpace(val); val != "" {
			args = append(args, flag, shellQuote(val))
		}
	}
	args = append(args, shellQuote(binary), "proxy")
	add("--upstream", up.String())
	add("--listen", cfg.ProxyListenAddr)
	add("--admin", cfg.AdminAddr)
	add("--relay-addr", relayAddr)
	add("--server-header", cfg.ProxyServerHeader)
	add("--policy", cmp.Or(sc.out, setupDownloadName))
	add("--mode", string(processor.ModeShadow))
	if uiNoAuth {
		args = append(args, "--ui-no-auth")
	}
	cmd := strings.Join(args, " ")
	// Keep a salt the operator already configured. Setting both forms is an error.
	if os.Getenv("EXTPROC_HASH_SALT") != "" || os.Getenv("EXTPROC_HASH_SALT_FILE") != "" {
		return cmd
	}
	return `export EXTPROC_HASH_SALT="$(openssl rand -hex 32)"` + "\n" + cmd
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *setupServer) observe(rc *processor.RequestContext, resp *http.Response, reqLen int64) {
	h := rc.Headers
	ip := cmp.Or(rc.VerifiedClientIP, h["x-envoy-external-address"])
	respLen := resp.ContentLength
	if respLen <= 0 {
		respLen, _ = strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	}
	s.learner.Observe(guidedsetup.Observation{
		Method:         rc.Method,
		Host:           h["host"],
		Path:           rc.Path,
		SuspiciousPath: rc.SuspiciousPath,
		ClientIP:       ip,
		UserAgent:      h["user-agent"],
		Cookie:         h["cookie"],
		Authorization:  h["authorization"] != "",
		APIKey:         h["x-api-key"] != "",
		ReqContentType: h["content-type"],
		ReqLength:      reqLen,
		FromOwnPage:    fromOwnPage(h),
		Status:         resp.StatusCode,
		SetCookies:     resp.Header.Values("Set-Cookie"),
		RespType:       resp.Header.Get("Content-Type"),
		RespLength:     respLen,
	})
}

func fromOwnPage(h map[string]string) bool {
	if h["sec-fetch-site"] == "same-origin" {
		return true
	}
	ref := h["referer"]
	if ref == "" || len(ref) > 2048 {
		return false
	}
	u, err := url.Parse(ref)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, h["host"])
}

type adminAuthorizer func(w http.ResponseWriter, r *http.Request, disabledCode, endpointPath string) bool

func (s *setupServer) register(mux *http.ServeMux, authorize adminAuthorizer, allowBypass bool) {
	gate := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bypass := allowBypass && isLoopbackOriginAllowed(r)
			if !bypass && !authorize(w, r, "setup_disabled", "/_extproc/setup") {
				return
			}
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodPost {
				if bypass && !isSameOriginPost(r) {
					writeSetupError(w, http.StatusForbidden, "cross_origin", "Requests must come from the setup page on this same address and port.")
					return
				}
				if r.Header.Get(setupHeader) != "1" {
					writeSetupError(w, http.StatusForbidden, "missing_header", "The "+setupHeader+": 1 header is required.")
					return
				}
				if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
					writeSetupError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.")
					return
				}
			}
			next(w, r)
		}
	}
	mux.Handle("GET /ui/setup", ui.SetupHandler())
	mux.HandleFunc("GET /_extproc/setup", gate(s.handleState))
	mux.HandleFunc("POST /_extproc/setup/preview", gate(s.handlePreview))
	mux.HandleFunc("POST /_extproc/setup/approve", gate(s.handleApprove))
}

// isSameOriginPost requires an Origin header naming exactly this scheme, host and port.
func isSameOriginPost(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		return false
	}
	u, err := url.Parse(origins[0])
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if u.Scheme != scheme {
		return false
	}
	got, want := originAuthority(u.Host, scheme), originAuthority(r.Host, scheme)
	return got != "" && got == want
}

func originAuthority(hostport, scheme string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.Trim(hostport, "[]"), "80"
		if scheme == "https" {
			port = "443"
		}
	}
	if host == "" || port == "" {
		return ""
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func writeSetupJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeSetupError(w http.ResponseWriter, status int, code, msg string) {
	writeSetupJSON(w, status, map[string]string{"error": code, "message": msg})
}

type setupState struct {
	guidedsetup.Snapshot
	Plan string `json:"plan"`
	Out  string `json:"out,omitempty"`
}

type setupRequest struct {
	Plan string `json:"plan,omitempty"`
	guidedsetup.Selection
}

type setupResult struct {
	YAML     string `json:"yaml"`
	Path     string `json:"path,omitempty"`
	Filename string `json:"filename,omitempty"`
	Command  string `json:"command,omitempty"`
}

func (s *setupServer) handleState(w http.ResponseWriter, _ *http.Request) {
	plan := s.planner.Plan()
	id := rand.Text()
	s.mu.Lock()
	s.plans = append(s.plans, cachedPlan{id: id, plan: plan})
	if len(s.plans) > maxSetupPlans {
		s.plans = append([]cachedPlan(nil), s.plans[len(s.plans)-maxSetupPlans:]...)
	}
	s.mu.Unlock()
	writeSetupJSON(w, http.StatusOK, setupState{Snapshot: plan.Snapshot(), Plan: id, Out: s.cfg.out})
}

func (s *setupServer) build(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSetupBodyBytes))
	if err != nil {
		if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
			writeSetupError(w, http.StatusRequestEntityTooLarge, "body_too_large", "Request body is too large.")
		} else {
			writeSetupError(w, http.StatusBadRequest, "read_failed", "Could not read the request.")
		}
		return nil, false
	}
	var req setupRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		writeSetupError(w, http.StatusBadRequest, "invalid_json", "Expected a JSON object listing proposal ids.")
		return nil, false
	}

	var plan *guidedsetup.Plan
	if req.Plan == "" {
		plan = s.planner.Plan()
	} else {
		s.mu.Lock()
		for _, c := range s.plans {
			if c.id == req.Plan {
				plan = c.plan
				break
			}
		}
		s.mu.Unlock()
	}
	var out []byte
	err = guidedsetup.ErrStale
	if plan != nil {
		out, err = plan.Build(req.Selection)
	}
	if err == nil {
		return out, true
	}
	if selErr, ok := errors.AsType[*guidedsetup.SelectionError](err); ok {
		writeSetupError(w, http.StatusUnprocessableEntity, "invalid_selection", selErr.Msg)
	} else if errors.Is(err, guidedsetup.ErrStale) {
		writeSetupError(w, http.StatusConflict, "stale", "The proposals changed while you were reviewing. Check the list and try again.")
	} else {
		s.logger.Error("build guided setup policy failed", "err", err)
		writeSetupError(w, http.StatusInternalServerError, "build_failed", "Could not build a valid policy: "+err.Error())
	}
	return nil, false
}

func (s *setupServer) handlePreview(w http.ResponseWriter, r *http.Request) {
	if out, ok := s.build(w, r); ok {
		writeSetupJSON(w, http.StatusOK, setupResult{YAML: string(out)})
	}
}

func (s *setupServer) handleApprove(w http.ResponseWriter, r *http.Request) {
	out, ok := s.build(w, r)
	if !ok {
		return
	}
	res := setupResult{YAML: string(out), Filename: setupDownloadName, Command: s.command}
	if s.cfg.abs != "" {
		if err := s.write(out); err != nil {
			if errors.Is(err, errSetupOutExists) {
				writeSetupError(w, http.StatusConflict, "file_exists", s.cfg.out+" already exists or was changed outside guided setup. Move it away and approve again.")
				return
			}
			s.logger.Error("write guided setup policy failed", "path", s.cfg.abs, "err", err)
			writeSetupError(w, http.StatusInternalServerError, "write_failed", "Could not write "+s.cfg.out+". Check that Chicane can write to that directory.")
			return
		}
		s.logger.Info("guided setup wrote policy", "path", s.cfg.abs)
		res.Path, res.Filename = s.cfg.abs, filepath.Base(s.cfg.abs)
	}
	writeSetupJSON(w, http.StatusOK, res)
}

var errSetupOutExists = errors.New("output file exists")

// write stores the policy, replacing only a file this process wrote and nobody changed.
func (s *setupServer) write(out []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dest := s.cfg.abs
	claimed := false
	fi, err := os.Lstat(dest)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// Claim the name so a file created meanwhile is never replaced.
		f, cerr := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-chosen --setup-out path
		if errors.Is(cerr, os.ErrExist) {
			return errSetupOutExists
		}
		if cerr != nil {
			return cerr
		}
		_ = f.Close()
		claimed = true
	case err != nil:
		return err
	case s.written == nil || !fi.Mode().IsRegular():
		return errSetupOutExists
	default:
		prev, rerr := readBoundedInputFile(dest, "--setup-out", 1<<20)
		if rerr != nil || sha256.Sum256(prev) != *s.written {
			return errSetupOutExists
		}
	}
	if err := writeOwnerOnlyAtomic(dest, out); err != nil {
		if claimed {
			_ = os.Remove(dest)
		}
		return err
	}
	sum := sha256.Sum256(out)
	s.written = &sum
	return nil
}
