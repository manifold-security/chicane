package guardapp

import (
	"cmp"
	"errors"
	"fmt"
	"hash/maphash"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/manifold-security/chicane/internal/accesslog"
	"github.com/manifold-security/chicane/processor"
)

const maxStepsPerVisitor = 200

// logReport is what an access log says about visitors who asked for a decoy.
type logReport struct {
	Policy   string          `json:"policy"`
	From     time.Time       `json:"from"`
	To       time.Time       `json:"to"`
	Requests int64           `json:"requests"`
	Visitors int             `json:"visitors"`
	Skipped  int64           `json:"skipped_lines"`
	Private  int64           `json:"private_address_requests"`
	Caught   []caughtVisitor `json:"caught"`
	Decoys   []decoyPath     `json:"decoys"`
}

// caughtVisitor is one address and user agent, the same pair Chicane uses for a visitor without a
// session cookie.
type caughtVisitor struct {
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
	Actor     string    `json:"actor_class"`
	CaughtAt  time.Time `json:"caught_at"`
	Requests  int64     `json:"requests"`
	DecoyHits int64     `json:"decoy_hits"`

	// What the visitor did after the first decoy.
	After         int64     `json:"requests_after"`
	Writes        int64     `json:"writes_after"`
	WritesAnsw2xx int64     `json:"writes_after_answered_2xx"`
	Steps         []logStep `json:"steps"`
}

// logStep is one request, starting with the decoy that caught the visitor.
type logStep struct {
	Time   time.Time `json:"time"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	Decoy  string    `json:"decoy,omitempty"`

	line int64
}

// decoyPath is a decoy path somebody asked for, and how the real server answered.
type decoyPath struct {
	Path     string `json:"path"`
	Decoy    string `json:"decoy"`
	Requests int64  `json:"requests"`
	Served   int64  `json:"answered_2xx"`
	Counted  bool   `json:"counted"`
}

type visitorKey struct{ ip, userAgent string }

type decoyHit struct {
	at    time.Time
	line  int64
	actor string
}

// logCheck reads the logs twice, so memory grows with the visitors who hit a decoy and not with
// the size of the log:
//
//	1st read: every request ─▶ engine ─▶ who hit which decoy, and which decoys the site serves
//	2nd read: caught visitors only ─▶ what they did next, in time order
type logCheck struct {
	logs    []string
	proxies int
	engine  *decoyEngine
	report  logReport
	decoys  map[string]*decoyPath
	hits    map[visitorKey]map[string]decoyHit
	caught  map[visitorKey]*caughtVisitor
	firstAt map[visitorKey]decoyHit
}

func checkLogs(pol *processor.PolicySubset, logs []string, proxies int) (*logReport, error) {
	engine, err := newDecoyEngine(pol)
	if err != nil {
		return nil, err
	}
	defer engine.close()

	c := &logCheck{
		logs:    logs,
		proxies: proxies,
		engine:  engine,
		report:  logReport{Policy: pol.Name},
		decoys:  map[string]*decoyPath{},
		hits:    map[visitorKey]map[string]decoyHit{},
		caught:  map[visitorKey]*caughtVisitor{},
		firstAt: map[visitorKey]decoyHit{},
	}
	if err := c.findHits(); err != nil {
		return nil, err
	}
	c.pickCaught()
	if err := c.followCaught(); err != nil {
		return nil, err
	}
	c.finish()
	return &c.report, nil
}

// findHits is the first read.
func (c *logCheck) findHits() error {
	seed := maphash.MakeSeed()
	visitors := map[uint64]struct{}{}

	skipped, err := c.readAll(func(line int64, e accesslog.Entry) {
		key := visitorKey{e.IP, e.UserAgent}
		visitors[maphash.Comparable(seed, key)] = struct{}{}
		c.report.Requests++
		if isPrivateIP(e.IP) {
			c.report.Private++
		}
		if c.report.From.IsZero() || e.Time.Before(c.report.From) {
			c.report.From = e.Time
		}
		if e.Time.After(c.report.To) {
			c.report.To = e.Time
		}

		hit, ok := c.engine.ask(e)
		if !ok {
			return
		}
		c.addHit(key, hit, line, e)
	})
	if err != nil {
		return err
	}

	c.report.Skipped = skipped
	c.report.Visitors = len(visitors)
	if c.report.Requests == 0 {
		return fmt.Errorf("found no requests in %s (%d unreadable lines); check-log reads nginx and Apache combined logs and Cloudflare Logpush JSON",
			strings.Join(c.logs, ", "), skipped)
	}
	return nil
}

func (c *logCheck) addHit(key visitorKey, hit engineHit, line int64, e accesslog.Entry) {
	d := c.decoys[hit.path]
	if d == nil {
		d = &decoyPath{Path: hit.path, Decoy: hit.decoy}
		c.decoys[hit.path] = d
	}
	d.Requests++
	if isServed(e.Status) {
		d.Served++
	}

	paths := c.hits[key]
	if paths == nil {
		paths = map[string]decoyHit{}
		c.hits[key] = paths
	}
	first, seen := paths[hit.path]
	if !seen || isBefore(e.Time, line, first) {
		paths[hit.path] = decoyHit{at: e.Time, line: line, actor: hit.actor}
	}
}

// pickCaught leaves out decoy paths the real site serves, because real users may open those. Dot
// files such as /.env always count: no link leads there, even when the file is exposed.
func (c *logCheck) pickCaught() {
	for _, d := range c.decoys {
		d.Counted = d.Served == 0 || isDotFile(d.Path)
	}

	for key, paths := range c.hits {
		for path, hit := range paths {
			if !c.decoys[path].Counted {
				continue
			}
			first, seen := c.firstAt[key]
			if !seen || isBefore(hit.at, hit.line, first) {
				c.firstAt[key] = hit
			}
		}
		if first, ok := c.firstAt[key]; ok {
			c.caught[key] = &caughtVisitor{IP: key.ip, UserAgent: key.userAgent, Actor: first.actor, CaughtAt: first.at}
		}
	}
}

// followCaught is the second read.
func (c *logCheck) followCaught() error {
	if len(c.caught) == 0 {
		return nil
	}

	_, err := c.readAll(func(line int64, e accesslog.Entry) {
		key := visitorKey{e.IP, e.UserAgent}
		v := c.caught[key]
		if v == nil {
			return
		}
		v.Requests++

		path, _, _ := strings.Cut(e.URI, "?")
		step := logStep{Time: e.Time, Method: e.Method, Path: path, Status: e.Status, line: line}
		if hit, ok := c.engine.ask(e); ok && c.decoys[hit.path] != nil && c.decoys[hit.path].Counted {
			step.Decoy = hit.decoy
			v.DecoyHits++
		}

		first := c.firstAt[key]
		if isBefore(e.Time, line, first) {
			return
		}
		v.addStep(step)
		if line == first.line {
			return
		}

		v.After++
		if !isWrite(e.Method) {
			return
		}
		v.Writes++
		if isServed(e.Status) {
			v.WritesAnsw2xx++
		}
	})
	return err
}

// addStep keeps the earliest steps. Cloudflare files aren't in time order, so it holds twice the
// limit before it sorts and trims.
func (v *caughtVisitor) addStep(s logStep) {
	v.Steps = append(v.Steps, s)
	if len(v.Steps) >= 2*maxStepsPerVisitor {
		v.trimSteps()
	}
}

func (v *caughtVisitor) trimSteps() {
	slices.SortFunc(v.Steps, func(a, b logStep) int {
		return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.line, b.line))
	})
	v.Steps = v.Steps[:min(len(v.Steps), maxStepsPerVisitor)]
}

// finish puts the visitors who changed something first, then the busiest.
func (c *logCheck) finish() {
	c.report.Caught = make([]caughtVisitor, 0, len(c.caught))
	for _, v := range c.caught {
		v.trimSteps()
		c.report.Caught = append(c.report.Caught, *v)
	}
	slices.SortFunc(c.report.Caught, func(a, b caughtVisitor) int {
		return cmp.Or(
			cmp.Compare(b.WritesAnsw2xx, a.WritesAnsw2xx),
			cmp.Compare(b.After, a.After),
			a.CaughtAt.Compare(b.CaughtAt),
			cmp.Compare(a.IP, b.IP),
			cmp.Compare(a.UserAgent, b.UserAgent),
		)
	})

	c.report.Decoys = make([]decoyPath, 0, len(c.decoys))
	for _, d := range c.decoys {
		c.report.Decoys = append(c.report.Decoys, *d)
	}
	slices.SortFunc(c.report.Decoys, func(a, b decoyPath) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Path, b.Path))
	})
}

func (c *logCheck) readAll(visit func(line int64, e accesslog.Entry)) (int64, error) {
	var line, skipped int64
	for _, path := range c.logs {
		n, err := accesslog.ReadFile(path, c.proxies, func(e accesslog.Entry) {
			line++
			visit(line, e)
		})
		if err != nil {
			return 0, err
		}
		skipped += n
	}
	return skipped, nil
}

// isBefore orders requests by time. Logs are only precise to a second, so the line breaks ties.
func isBefore(at time.Time, line int64, other decoyHit) bool {
	if at.Equal(other.at) {
		return line < other.line
	}
	return at.Before(other.at)
}

func isServed(status int) bool {
	return (status >= http.StatusOK && status < http.StatusMultipleChoices) || status == http.StatusNotModified
}

func isWrite(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	default:
		return true
	}
}

func isDotFile(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		if strings.HasPrefix(segment, ".") && segment != ".well-known" {
			return true
		}
	}
	return false
}

// decoyEngine asks Chicane's own request pipeline whether a single request hits a decoy.
type decoyEngine struct {
	router  *processor.Router
	host    string
	asked   uint64
	lastSeq uint64
}

type engineHit struct {
	path  string
	decoy string
	actor string
}

func newDecoyEngine(pol *processor.PolicySubset) (*decoyEngine, error) {
	if pol.DecoyVHost.Enabled {
		return nil, errors.New("this policy answers every path of a fake site, so every visitor would count; use the policy of a real app")
	}

	// Form proof needs a production secret and never decides a decoy, so an offline check skips it.
	pol.Session.CDNFormProof = processor.CDNFormProofConfig{}

	quiet := slog.New(slog.DiscardHandler)
	secrets := processor.SecretOptions{AllowEphemeralSecrets: true}
	if err := processor.ApplyEnvSecretsWithOptions(pol, processor.ModeShadow, quiet, secrets); err != nil {
		return nil, fmt.Errorf("init log check secrets: %w", err)
	}
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, quiet, processor.Options{Mode: processor.ModeShadow})
	if err != nil {
		return nil, fmt.Errorf("init log check router: %w", err)
	}
	return &decoyEngine{router: router, host: firstPolicyHost(pol)}, nil
}

func (d *decoyEngine) close() { _ = d.router.Close() }

// ask sends every request in as a new session. A day of traffic replays in seconds, so anything
// that depends on timing or earlier requests (rates, bursts of 404s, form checks) would flag real
// users. Only decoys and endless pages are decided by the request alone.
func (d *decoyEngine) ask(e accesslog.Entry) (engineHit, bool) {
	d.asked++
	host := cmp.Or(e.Host, d.host)
	headers := map[string]string{"host": host, ":authority": host, "user-agent": e.UserAgent}
	srv, rc, dec := d.router.EvaluateHTTPHeadersWithOptions(host, e.Method, e.URI, headers, true, processor.HTTPRequestOptions{
		ClientIP:            e.IP,
		ClientIPResolved:    true,
		VerifiedClientIP:    e.IP,
		VerifiedClientIPSet: true,
		RelaySessionKey:     "check-log|" + strconv.FormatUint(d.asked, 10),
	})
	srv.ReleaseStreamInflight(rc)
	if dec.Immediate == nil {
		return engineHit{}, false
	}

	// The newest event comes first.
	events := d.router.LiveActivitySnapshot().Events
	seen := d.lastSeq
	for _, ev := range events {
		if ev.Seq <= seen {
			break
		}
		d.lastSeq = max(d.lastSeq, ev.Seq)
		if ev.Category == "decoy" || ev.Category == "labyrinth" {
			return engineHit{path: rc.Path, decoy: cmp.Or(ev.RuleID, ev.Path), actor: ev.ActorClass}, true
		}
	}
	return engineHit{}, false
}

func isPrivateIP(raw string) bool {
	addr, err := netip.ParseAddr(raw)
	return err == nil && (addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast())
}
