package guardapp

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/guardapp/policylearn"
	"github.com/manifold-security/chicane/processor"
)

const learnInterval = 5 * time.Second

type learnConfig struct {
	out string // as given on the command line
	abs string
}

// newLearnConfig validates --learn. It returns nil when learning is off.
func newLearnConfig(out string, cfg *config.Config, opts *Options) (*learnConfig, error) {
	out = strings.TrimSpace(out)
	if out == "" {
		return nil, nil
	}
	mode, err := processor.ParseMode(cfg.Mode)
	if err != nil {
		return nil, fmt.Errorf("parse mode: %w", err)
	}
	if mode != processor.ModeObserve {
		return nil, fmt.Errorf("--learn only works in observe mode, but the mode is %s; use --mode observe or drop --learn", mode)
	}
	if len(cfg.ExtraPolicyPaths) > 0 {
		return nil, errors.New("--learn only works with a single policy; unset EXTRA_POLICY_PATHS or drop --learn")
	}
	if p := strings.TrimSpace(cfg.PolicyPath); p != "" {
		return nil, fmt.Errorf("--learn builds on the built-in starter policy and cannot change your own policy file %q; drop --policy and POLICY_PATH, or drop --learn", p)
	}
	if opts.DefaultContainerPolicyPath != "" || opts.DefaultLocalPolicyPath != "" {
		def := opts.resolveDefaultPolicyPath()
		if _, err := os.Stat(def); err == nil {
			return nil, fmt.Errorf("--learn builds on the built-in starter policy and cannot change the default policy file %q", def)
		}
	}
	opts.preferFallbackPolicy = true

	lc := &learnConfig{out: out}
	if ext := strings.ToLower(filepath.Ext(out)); ext != ".yaml" && ext != ".yml" {
		return nil, fmt.Errorf("--learn %q must end in .yaml or .yml", out)
	}
	if lc.abs, err = filepath.Abs(out); err != nil {
		return nil, fmt.Errorf("--learn %q: %w", out, err)
	}
	if _, err := os.Lstat(lc.abs); err == nil {
		return nil, fmt.Errorf("--learn %q already exists and will not be overwritten; choose a new file name", out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("--learn %q: %w", out, err)
	}
	dir := filepath.Dir(lc.abs)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("--learn %q: directory %q does not exist", out, dir)
	}
	// Find out now, before any traffic is watched, that the directory is writable.
	probe, err := os.CreateTemp(dir, ".chicane-learn-*")
	if err != nil {
		return nil, fmt.Errorf("--learn %q: cannot write to that directory: %w", out, err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return lc, nil
}

// learnRun keeps the --learn file current while the proxy runs. Only one goroutine at a
// time calls sync and finish.
type learnRun struct {
	cfg     *learnConfig
	learner *policylearn.Learner
	planner *policylearn.Planner
	command string
	logger  *slog.Logger
	seen    atomic.Int64

	synced  int64
	written []byte
	saved   policylearn.Snapshot // what the file on disk reflects
	edited  bool
	lastErr string
}

func newLearnRun(lc *learnConfig, cfg *config.Config, upstream *url.URL, binary string, uiNoAuth bool, relayAddr string, logger *slog.Logger) (*learnRun, error) {
	l := policylearn.NewLearner()
	pl, err := policylearn.NewPlanner(l, []byte(embeddedStarterProxyPolicyYAML))
	if err != nil {
		return nil, fmt.Errorf("init --learn: %w", err)
	}
	return &learnRun{
		cfg:     lc,
		learner: l,
		planner: pl,
		command: learnRestartCommand(lc, cfg, upstream, binary, uiNoAuth, relayAddr),
		logger:  logger,
	}, nil
}

func learnRestartCommand(sc *learnConfig, cfg *config.Config, upstream *url.URL, binary string, uiNoAuth bool, relayAddr string) string {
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
	add("--policy", sc.out)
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

func (s *learnRun) observe(rc *processor.RequestContext, resp *http.Response, reqLen int64) {
	h := rc.Headers
	ip := cmp.Or(rc.VerifiedClientIP, h["x-envoy-external-address"])
	respLen := resp.ContentLength
	if respLen <= 0 {
		respLen, _ = strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	}
	s.learner.Observe(policylearn.Observation{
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
	s.seen.Add(1)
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

// start updates the file in the background until the returned function is called.
func (s *learnRun) start(every time.Duration) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if err := s.sync(); err != nil && err.Error() != s.lastErr {
					s.lastErr = err.Error()
					s.logger.Warn("learned policy not updated", "path", s.cfg.abs, "err", err)
				}
			}
		}
	})
	return func() {
		close(done)
		wg.Wait()
	}
}

var errLearnEdited = errors.New("the file was changed or removed outside Chicane, so it is no longer updated")

// sync writes the policy when new traffic changed it.
func (s *learnRun) sync() error {
	if s.edited {
		return errLearnEdited
	}
	n := s.seen.Load()
	if n == s.synced {
		return nil
	}
	plan := s.planner.Plan()
	out, err := plan.Build()
	if err != nil {
		return err
	}
	if !bytes.Equal(out, s.written) {
		if err := s.write(out); err != nil {
			s.edited = errors.Is(err, errLearnEdited)
			return err
		}
		s.logger.Info("learned policy updated", "path", s.cfg.abs)
	}
	s.synced, s.written, s.saved, s.lastErr = n, out, plan.Snapshot(), ""
	return nil
}

// write stores the policy, replacing only the file this process wrote and nobody changed.
func (s *learnRun) write(out []byte) error {
	dest := s.cfg.abs
	claimed := false
	fi, err := os.Lstat(dest)
	switch {
	case errors.Is(err, os.ErrNotExist) && s.written == nil:
		// Claim the name so a file created meanwhile is never replaced.
		f, cerr := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-chosen --learn path
		if errors.Is(cerr, os.ErrExist) {
			return errLearnEdited
		}
		if cerr != nil {
			return cerr
		}
		_ = f.Close()
		claimed = true
	case errors.Is(err, os.ErrNotExist):
		return errLearnEdited
	case err != nil:
		return err
	case s.written == nil || !fi.Mode().IsRegular():
		return errLearnEdited
	default:
		prev, rerr := readBoundedInputFile(dest, "--learn", 1<<20)
		if rerr != nil || !bytes.Equal(prev, s.written) {
			return errLearnEdited
		}
	}
	if err := writeOwnerOnlyAtomic(dest, out); err != nil {
		if claimed {
			_ = os.Remove(dest)
		}
		return err
	}
	return nil
}

// finish saves the latest policy and reports what was learned.
func (s *learnRun) finish(w io.Writer) error {
	err := s.sync()
	if err == nil && s.written != nil {
		// Notice an edit even when there was nothing new to write.
		if prev, rerr := readBoundedInputFile(s.cfg.abs, "--learn", 1<<20); rerr != nil || !bytes.Equal(prev, s.written) {
			err = errLearnEdited
		}
	}
	var b strings.Builder
	b.WriteString("\n")
	switch {
	case errors.Is(err, errLearnEdited):
		fmt.Fprintf(&b, "%s was changed or removed while Chicane was learning, so Chicane stopped updating it.\n", s.cfg.out)
		err = nil
	case err != nil:
		err = fmt.Errorf("save learned policy %q: %w", s.cfg.out, err)
	}
	if s.written == nil {
		if err == nil && s.seen.Load() == 0 {
			b.WriteString("No traffic arrived, so Chicane wrote no policy.\n")
		}
		_, _ = io.WriteString(w, b.String())
		return err
	}
	s.saved.WatchedSeconds = s.planner.Plan().Snapshot().WatchedSeconds
	writeLearnSummary(&b, s.cfg.out, s.saved)
	b.WriteString("\nReview the file and add rules for your app. Then start protection with:\n\n")
	for line := range strings.Lines(s.command) {
		b.WriteString("  " + strings.TrimSuffix(line, "\n") + "\n")
	}
	_, _ = io.WriteString(w, b.String())
	return err
}

func writeLearnSummary(b *strings.Builder, path string, snap policylearn.Snapshot) {
	fmt.Fprintf(b, "Learned %s from %d requests in %s.\n\n", path, snap.Requests, time.Duration(snap.WatchedSeconds)*time.Second)
	fmt.Fprintf(b, "  Host:     %s. %s\n", snap.Host.Value, snap.Host.Reason)
	sess := snap.Session
	if sess.CredentialHeader != "" {
		fmt.Fprintf(b, "  Session:  %s header. %s\n", http.CanonicalHeaderKey(sess.CredentialHeader), sess.Reason)
	} else {
		fmt.Fprintf(b, "  Session:  %s. %s\n", sess.CookieName, sess.Reason)
	}
	if other := sess.OtherCookies(); len(other) > 0 {
		fmt.Fprintf(b, "            Other cookies seen: %s\n", strings.Join(other, ", "))
	}

	titles := map[string]string{
		policylearn.GroupDrop:   "Built-in decoys in the way",
		policylearn.GroupWrites: "Protected write routes",
		policylearn.GroupDecoys: "New decoys",
	}
	var skipped []policylearn.Proposal
	for _, g := range snap.Groups {
		first := true
		for _, p := range g.Proposals {
			if !p.Recommended {
				skipped = append(skipped, p)
				continue
			}
			if first {
				fmt.Fprintf(b, "\n%s:\n", titles[g.ID])
				first = false
			}
			if g.ID == policylearn.GroupWrites {
				fmt.Fprintf(b, "  %s (requests: %d)\n", p.Label(), p.Requests)
			} else {
				fmt.Fprintf(b, "  %s: %s\n", p.Label(), p.Reason)
			}
		}
	}
	if len(skipped) > 0 {
		b.WriteString("\nLeft out or kept as is (change these by hand if you disagree):\n")
		for _, p := range skipped {
			fmt.Fprintf(b, "  %s: %s\n", p.Label(), p.Reason)
		}
	}
	for _, w := range snap.Warnings {
		fmt.Fprintf(b, "\nWarning: %s\n", w)
	}
}
