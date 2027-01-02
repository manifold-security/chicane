package guardapp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/manifold-security/chicane/guardapp/ui"
	"github.com/manifold-security/chicane/processor"
)

const (
	maxPrintedVisitors = 10
	maxPrintedSteps    = 6
	maxPrintedPath     = 72

	maxDashboardVisitors = 100

	logStepTime  = "2006-01-02 15:04:05"
	logRangeTime = "2006-01-02 15:04"
)

type checkLogCmd struct {
	Logs    []string `arg:"" name:"log" help:"Access logs to read: nginx or Apache combined format, or Cloudflare Logpush JSON. Plain or .gz."`
	Policy  string   `short:"p" help:"YAML policy whose decoys to look for (defaults to the built-in starter policy)."`
	Proxies int      `default:"0" help:"Number of your own proxies in front of the server that wrote the log. Above 0, visitor addresses come from X-Forwarded-For, which must be the last field."`
	Admin   string   `default:"127.0.0.1:9090" help:"Loopback address for the dashboard."`
	Open    bool     `help:"Open the dashboard in your default browser."`
	NoUI    bool     `name:"no-ui" help:"Print the report and exit without starting the dashboard."`
	JSON    bool     `name:"json" help:"Print the full report as JSON and exit."`
}

func (c *checkLogCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()

	pol, err := c.loadPolicy()
	if err != nil {
		return err
	}
	rep, err := checkLogs(pol, c.Logs, c.Proxies)
	if err != nil {
		return err
	}

	if c.JSON {
		enc := json.NewEncoder(eff.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	if err := printLogReport(eff.Stdout, rep, c.Proxies); err != nil {
		return err
	}
	if c.NoUI {
		return nil
	}
	return c.serveDashboard(eff.Stdout, rep)
}

func (c *checkLogCmd) loadPolicy() (*processor.PolicySubset, error) {
	path := strings.TrimSpace(c.Policy)
	if path == "" {
		return processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML))
	}
	pol, err := processor.LoadPolicy(path)
	if err != nil {
		return nil, fmt.Errorf("load policy %q: %w", path, err)
	}
	return pol, nil
}

func printLogReport(out io.Writer, rep *logReport, proxies int) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	ink := inkFor(out)
	headline, next := rep.headline()
	_, _ = fmt.Fprintf(w, "%s\nDecoys from %s\n\n%s\n", rep.scope(), rep.Policy, ink.paint(styleStrong, headline))
	if next != "" {
		_, _ = fmt.Fprintln(w, next)
	}

	for _, v := range rep.Caught[:min(len(rep.Caught), maxPrintedVisitors)] {
		printVisitor(w, ink, v)
	}
	if more := len(rep.Caught) - maxPrintedVisitors; more > 0 {
		_, _ = fmt.Fprintf(w, "\n%s. See them all with --json.\n", count(int64(more), "more visitor"))
	}

	if notes := rep.notes(proxies); len(notes) > 0 {
		_, _ = fmt.Fprintf(w, "\n%s\n", strings.Join(notes, "\n"))
	}
	return w.Flush()
}

func printVisitor(w io.Writer, ink terminalInk, v caughtVisitor) {
	_, _ = fmt.Fprintf(w, "\n%s  %s\n", ink.paint(styleStrong, v.IP), ink.paint(styleQuiet, printable(v.UserAgent)))

	shown := min(len(v.Steps), maxPrintedSteps)
	for _, s := range v.Steps[:shown] {
		mark := ""
		if s.Decoy != "" {
			// Color codes only fit in the last column. Anywhere else they would break the alignment.
			mark = ink.paint(styleDecoy, "decoy")
		}
		_, _ = fmt.Fprintf(w, "  %s\t%s\t%s\t%d\t%s\n", s.Time.Format(logStepTime), printable(s.Method), printable(s.Path), s.Status, mark)
	}
	// The first step is the decoy itself, so it isn't part of After.
	if more := v.After + 1 - int64(shown); more > 0 {
		_, _ = fmt.Fprintf(w, "  %s\n", count(more, "more request"))
	}
}

type textStyle string

const (
	styleStrong textStyle = "1"
	styleQuiet  textStyle = "2"
	styleDecoy  textStyle = "1;97;41"
)

// terminalInk adds color when a person is reading, and leaves pipes and files plain.
type terminalInk struct{ enabled bool }

func inkFor(out io.Writer) terminalInk {
	// Older Windows consoles print the codes instead of using them.
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || runtime.GOOS == "windows" {
		return terminalInk{}
	}
	f, ok := out.(*os.File)
	if !ok {
		return terminalInk{}
	}
	info, err := f.Stat()
	return terminalInk{enabled: err == nil && info.Mode()&os.ModeCharDevice != 0}
}

func (i terminalInk) paint(style textStyle, s string) string {
	if !i.enabled {
		return s
	}
	return "\x1b[" + string(style) + "m" + s + "\x1b[0m"
}

// printable keeps a log line from sending escape codes to the terminal: visitors choose their own
// paths and user agents.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	if runes := []rune(s); len(runes) > maxPrintedPath {
		return string(runes[:maxPrintedPath-1]) + "…"
	}
	return s
}

func count(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return groupDigits(n) + " " + noun + "s"
}

func groupDigits(n int64) string {
	digits := fmt.Sprint(n)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}

func (r *logReport) scope() string {
	return fmt.Sprintf("%s from %s, %s to %s UTC",
		count(r.Requests, "request"), count(int64(r.Visitors), "visitor"),
		r.From.Format(logRangeTime), r.To.Format(logRangeTime))
}

// headline says how many visitors asked for a decoy and what they did next.
func (r *logReport) headline() (string, string) {
	if len(r.Caught) == 0 {
		return "Nobody asked for a decoy.", ""
	}
	t := r.totals()
	next := fmt.Sprintf("%s of them kept going: %s, %s to change data, %s answered with a 2xx.",
		groupDigits(t.keptGoing), count(t.after, "more request"), count(t.writes, "attempt"), groupDigits(t.writes2xx))
	return count(int64(len(r.Caught)), "visitor") + " asked for a decoy.", next
}

type logTotals struct{ keptGoing, after, writes, writes2xx, decoyHits int64 }

func (r *logReport) totals() logTotals {
	var t logTotals
	for _, v := range r.Caught {
		if v.After > 0 {
			t.keptGoing++
		}
		t.after += v.After
		t.writes += v.Writes
		t.writes2xx += v.WritesAnsw2xx
		t.decoyHits += v.DecoyHits
	}
	return t
}

// notes lists what the reader should check or not read into the report.
func (r *logReport) notes(proxies int) []string {
	var notes, left []string
	for _, d := range r.Decoys {
		if !d.Counted {
			left = append(left, printable(d.Path))
			continue
		}
		if d.Served > 0 {
			notes = append(notes, fmt.Sprintf("Check %s: your server answered it with a 2xx %s.", printable(d.Path), count(d.Served, "time")))
		}
	}

	if len(left) > 0 {
		notes = append(notes, "Not counted, because your server answers them and real users may open them: "+strings.Join(left, ", ")+".")
	}
	if r.Private*2 > r.Requests {
		notes = append(notes, fmt.Sprintf("Most requests come from private addresses, so visitors may be mixed together. If the log has X-Forwarded-For as its last field, try --proxies %d.", proxies+1))
	}
	if r.Skipped > 0 {
		notes = append(notes, "Skipped "+count(r.Skipped, "line")+" that could not be read.")
	}
	if len(r.Caught) > 0 {
		notes = append(notes, "This happened on your real site. With Chicane in front, they would have got fake data.")
	}
	return notes
}

// logActivity is the dashboard's usual JSON plus the few fields a finished log needs.
type logActivity struct {
	processor.LiveActivitySnapshot
	Log      logBanner    `json:"log"`
	Sessions []logSession `json:"sessions"`
	Events   []logEvent   `json:"events"`
}

type logBanner struct {
	Headline string    `json:"headline"`
	Subline  string    `json:"subline"`
	Scope    string    `json:"scope"`
	Stats    []logStat `json:"stats"`
}

type logStat struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Sub   string `json:"sub"`
}

type logSession struct {
	processor.LiveSessionSummary
	UserAgent string `json:"user_agent"`
}

type logEvent struct {
	processor.LiveActivityEvent
	Status int `json:"status"`
}

func (r *logReport) activity() logActivity {
	t := r.totals()
	headline, subline := r.headline()
	out := logActivity{
		Log: logBanner{
			Headline: headline,
			Subline:  subline,
			Scope:    r.scope() + " · " + r.Policy,
			Stats: []logStat{
				{Label: "Asked for a decoy", Value: groupDigits(int64(len(r.Caught))), Sub: "of " + count(int64(r.Visitors), "visitor")},
				{Label: "Kept going", Value: groupDigits(t.keptGoing), Sub: count(t.after, "more request")},
				{Label: "Tried to change data", Value: groupDigits(t.writes), Sub: groupDigits(t.writes2xx) + " answered with a 2xx"},
			},
		},
		Sessions: []logSession{},
		Events:   []logEvent{},
	}
	out.GeneratedAt = r.To.Format(time.RFC3339)
	// Observe mode words everything as "would be trapped", which is what a log can show.
	out.Mode = string(processor.ModeObserve)
	out.Policies = []string{r.Policy}
	out.ReplayEdges = []processor.LiveReplayEdge{}
	out.Summary = processor.LiveActivitySummary{
		StreamsProcessed: r.Requests,
		OriginPass:       r.Requests - t.decoyHits,
		ContainedLocal:   t.decoyHits,
		DecoyHits:        t.decoyHits,
		TrackedSessions:  r.Visitors,
		TaintedSessions:  len(r.Caught),
	}

	names := map[string]int{}
	for _, v := range r.Caught[:min(len(r.Caught), maxDashboardVisitors)] {
		// One address can appear with several user agents. Each is its own visitor.
		name := v.IP
		names[v.IP]++
		if n := names[v.IP]; n > 1 {
			name = fmt.Sprintf("%s (%d)", v.IP, n)
		}
		out.addVisitor(name, r.Policy, v)
	}
	return out
}

func (a *logActivity) addVisitor(name, policy string, v caughtVisitor) {
	last := v.Steps[len(v.Steps)-1]
	sess := logSession{UserAgent: cmp.Or(v.UserAgent, "No user agent"), LiveSessionSummary: processor.LiveSessionSummary{
		Session:    name,
		Policy:     policy,
		ActorClass: v.Actor,
		Requests:   v.Requests,
		OriginPass: v.Requests - v.DecoyHits,
		DecoyHits:  v.DecoyHits,
		Tainted:    true,
		FirstSeen:  v.CaughtAt.Format(time.RFC3339),
		LastSeen:   last.Time.Format(time.RFC3339),
		LastPath:   last.Path,
	}}

	for _, s := range v.Steps {
		ev := logEvent{Status: s.Status, LiveActivityEvent: processor.LiveActivityEvent{
			Seq:        uint64(len(a.Events) + 1),
			Timestamp:  s.Time.Format(time.RFC3339),
			Policy:     policy,
			Mode:       a.Mode,
			Session:    name,
			Method:     s.Method,
			Path:       s.Path,
			Category:   "origin_pass",
			ActorClass: v.Actor,
		}}
		if s.Decoy != "" {
			ev.Category = "decoy"
			ev.RuleID = s.Decoy
		}
		a.Events = append(a.Events, ev)
		sess.AddStep(ev.LiveActivityEvent)
	}
	if v.Writes > 0 {
		// Steps stop at maxStepsPerVisitor, so the first write can be missing from them.
		sess.AddStep(processor.LiveActivityEvent{Category: "origin_pass", Method: http.MethodPost})
	}
	a.Sessions = append(a.Sessions, sess)
}

// newLogDashboard serves the dashboard with the log's visitors in it. The report holds real
// addresses, so it only answers this machine.
func newLogDashboard(rep *logReport) (http.Handler, error) {
	body, err := json.Marshal(rep.activity())
	if err != nil {
		return nil, fmt.Errorf("encode log dashboard: %w", err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /ui", ui.Handler())
	mux.HandleFunc("GET /_extproc/activity", func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackOriginAllowed(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
	})
	return mux, nil
}

func (c *checkLogCmd) serveDashboard(out io.Writer, rep *logReport) error {
	handler, err := newLogDashboard(rep)
	if err != nil {
		return err
	}
	lis, err := net.Listen("tcp", c.Admin)
	if err != nil {
		return fmt.Errorf("listen for the dashboard on %q (use --admin for another address, or --no-ui): %w", c.Admin, err)
	}
	if !isLoopbackListenerAddr(lis.Addr()) {
		_ = lis.Close()
		return fmt.Errorf("--admin %q is not a loopback address; the report holds visitor addresses and has no login", c.Admin)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownHTTPServer(srv, "check-log dashboard", 2*time.Second, slog.New(slog.DiscardHandler))
	}()

	uiURL := formatLoopbackURL(lis.Addr().String()) + "/ui"
	_, _ = fmt.Fprintf(out, "\nDashboard: %s (Ctrl+C to stop)\n", uiURL)
	if c.Open {
		go openLocalBrowser(uiURL)
	}
	if err := srv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve log dashboard: %w", err)
	}
	return nil
}
