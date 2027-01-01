package guidedsetup

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/manifold-security/chicane/processor"
)

const (
	maxWriteProposals   = 50
	maxCautionProposals = 15
	maxGenericDecoys    = 5
	maxPathsPerDecoy    = 6
	minScannerHits      = 2
	minGenericHits      = 5
	minGenericClients   = 2
	foldSiblings        = 8
	phantomTTLSeconds   = 1800

	// Group IDs.
	GroupDrop    = "drop"
	GroupWrites  = "writes"
	GroupDecoys  = "decoys"
	GroupOptions = "options"

	phantomID   = "option-phantom"
	discoveryID = "decoy-discovery"
)

// Snapshot is everything the setup page shows.
type Snapshot struct {
	WatchedSeconds int64       `json:"watched_seconds"`
	Requests       int64       `json:"requests"`
	Session        SessionPlan `json:"session"`
	Host           HostPlan    `json:"host"`
	Warnings       []string    `json:"warnings"`
	Groups         []Group     `json:"groups"`
	DistinctCap    int         `json:"distinct_cap"`
}

// SessionPlan describes how the policy will tell visitors apart.
type SessionPlan struct {
	Candidates       []CookieCandidate `json:"candidates"`
	CookieName       string            `json:"cookie_name"`
	CredentialHeader string            `json:"credential_header,omitempty"`
	Detected         bool              `json:"detected"`
	Reason           string            `json:"reason"`
}

// HostPlan is the proposed policy host.
type HostPlan struct {
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// Group is a titled list of proposals.
type Group struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Help      string     `json:"help"`
	Proposals []Proposal `json:"proposals"`
}

// Proposal is one change the operator can accept or reject.
type Proposal struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Paths    []string `json:"paths,omitempty"`
	Reason   string   `json:"reason"`
	Checked  bool     `json:"checked"`
	Requests int64    `json:"requests,omitempty"`
	Clients  int      `json:"clients,omitempty"`
	Warning  string   `json:"warning,omitempty"`

	apply func(b *build)
}

// Selection is the operator's choice. Empty strings keep the proposed value.
type Selection struct {
	Proposals        []string `json:"proposals"`
	CookieName       string   `json:"cookie_name,omitempty"`
	CredentialHeader string   `json:"credential_header,omitempty"`
	Host             string   `json:"host,omitempty"`
}

// ErrStale means a selected proposal no longer exists.
var ErrStale = errors.New("some proposals changed while you were reviewing; check the list and try again")

// SelectionError reports an invalid choice by the operator.
type SelectionError struct{ Msg string }

func (e *SelectionError) Error() string { return e.Msg }

// Planner turns learned traffic into proposals on top of the starter policy.
type Planner struct {
	l    *Learner
	base *policyDoc
}

var (
	labyrinthHomes = []string{"/_internal/ops", "/_ops/archive", "/_svc/exports", "/.svc-internal/ops"}
	discoveryHomes = []string{"/api/internal/build-info", "/internal/build-info", "/_internal/build-info", "/_ops/build-info", "/.svc-internal/build-info"}
)

func labyrinthPaths(home string) []string {
	return []string{home + "/export", home + "/audit-feed", home + "/shard-leases"}
}

// NewPlanner prepares proposals for traffic recorded by l. Call it before traffic starts.
func NewPlanner(l *Learner, starterYAML []byte) (*Planner, error) {
	base, err := parseBase(starterYAML)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, d := range base.Decoys {
		for _, p := range d.allPaths() {
			l.watched[p] = true
		}
	}
	for _, h := range labyrinthHomes {
		for _, p := range labyrinthPaths(h) {
			l.watched[p] = true
		}
	}
	for _, p := range discoveryHomes {
		l.watched[p] = true
	}
	return &Planner{l: l, base: base}, nil
}

// view is a private copy of the learner's state.
type view struct {
	watchedSeconds int64
	requests       int64
	cookies        []CookieCandidate
	writes         []writeStat
	served         map[string]servedStat
	templates      map[int][]string
	extra          func(string) bool
	probes         []probeStat
	host           string
	hostHits       int64
	successes      int64
	totalWrites    int64
	authWrites     int64
	keyWrites      int64
	spa            bool
	overflow       bool
}

func (l *Learner) view() *view {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := &view{
		watchedSeconds: int64(l.now().Sub(l.started).Seconds()),
		requests:       l.requests,
		cookies:        rankCookies(l.cookies),
		writes:         make([]writeStat, 0, len(l.writes)),
		served:         make(map[string]servedStat, len(l.served)),
		templates:      map[int][]string{},
		probes:         make([]probeStat, 0, len(l.probes)),
		successes:      l.successes,
		totalWrites:    l.totalWrites,
		authWrites:     l.authWrites,
		keyWrites:      l.keyWrites,
		overflow:       l.overflow,
	}
	for _, w := range l.writes {
		c := *w
		c.clients = w.clients.clone()
		v.writes = append(v.writes, c)
	}
	for p, s := range l.served {
		v.served[p] = *s
		if strings.Contains(p, idPlaceholder) {
			n := strings.Count(p, "/")
			v.templates[n] = append(v.templates[n], p)
		}
	}
	for _, p := range l.probes {
		c := *p
		c.clients = p.clients.clone()
		v.probes = append(v.probes, c)
	}
	for h, n := range l.hosts {
		if n > v.hostHits || n == v.hostHits && h < v.host {
			v.host, v.hostHits = h, n
		}
	}
	if l.servedExtra != nil {
		filter := slices.Clone(l.servedExtra)
		v.extra = func(p string) bool {
			for _, bit := range l.filterBits(p) {
				if filter[bit/64]&(1<<(bit%64)) == 0 {
					return false
				}
			}
			return true
		}
	}
	v.spa = len(l.spaHits) >= 2
	if !v.spa && l.notFound == 0 {
		for _, ps := range l.pageSizes {
			if ps.paths.len() >= 20 {
				v.spa = true
				break
			}
		}
	}
	return v
}

// collision returns the served route that p overlaps, or "".
func (v *view) collision(p string) string {
	if _, ok := v.served[p]; ok {
		return p
	}
	if t, masked, ok := templatePath(p); ok && masked {
		if _, hit := v.served[t]; hit {
			return t
		}
	}
	for _, t := range v.templates[strings.Count(p, "/")] {
		if matchesTemplate(t, p) {
			return t
		}
	}
	if v.extra != nil && v.extra(p) {
		return p
	}
	return ""
}

func (v *view) anyCollision(paths []string) string {
	for _, p := range paths {
		if c := v.collision(p); c != "" {
			return c
		}
	}
	return ""
}

type build struct {
	doc       policyDoc
	site      site
	dropped   map[string]bool
	moved     []string
	generated []decoyDoc
	discover  string
	entry     string
}

// Plan is a fixed set of proposals. Building from the same Plan the operator reviewed
// keeps new traffic from changing what gets written.
type Plan struct {
	pl        *Planner
	snap      Snapshot
	v         *view
	proposals map[string]*Proposal
	order     []string
}

func shortID(prefix, key string) string {
	sum := sha256.Sum256([]byte(key))
	return prefix + "-" + hex.EncodeToString(sum[:6])
}

// Snapshot returns the proposals in this plan.
func (p *Plan) Snapshot() Snapshot { return p.snap }

// Plan computes proposals from the traffic seen so far.
func (pl *Planner) Plan() *Plan {
	v := pl.l.view()
	p := &Plan{pl: pl, v: v, proposals: map[string]*Proposal{}}
	p.snap = Snapshot{
		WatchedSeconds: v.watchedSeconds,
		Requests:       v.requests,
		Session:        pl.sessionPlan(v),
		Host:           pl.hostPlan(v),
		Warnings:       []string{},
		Groups:         []Group{},
		DistinctCap:    maxDistinct,
	}
	if v.requests == 0 {
		return p
	}
	if v.spa {
		p.snap.Warnings = append(p.snap.Warnings, "Your app answers 200 OK for paths that should not exist, as many single-page apps do. Chicane cannot tell probes apart from real pages, so it proposes few or no decoys.")
	}
	if v.overflow {
		p.snap.Warnings = append(p.snap.Warnings, "Chicane reached its limit for tracked routes or cookies. Some newer ones were left out.")
	}

	drops, home := pl.dropProposals(v)
	writes, skipped := pl.writeProposals(v)
	if skipped > 0 {
		p.snap.Warnings = append(p.snap.Warnings, fmt.Sprintf("Left out %s that received a request body over 64 KiB. Chicane rejects bodies that large on protected routes.", count(int64(skipped), "write route", "write routes")))
	}
	decoys := pl.decoyProposals(v, home)

	var opts []Proposal
	if p.snap.Session.Detected {
		opts = append(opts, Proposal{
			ID:      phantomID,
			Title:   "Send flagged visitors to a fully fake site",
			Reason:  "After a visitor opens a decoy, none of their requests reach your app.",
			Warning: "If a real user is flagged by mistake, they see only the fake site for 30 minutes.",
			apply: func(b *build) {
				name := b.site.host
				if len(name) > 80 {
					name = ""
				}
				b.doc.Phantom = &phantomDoc{Enabled: true, AutoOnTaint: true, SiteName: name, TTLSeconds: phantomTTLSeconds}
			},
		})
	}

	for _, g := range []Group{
		{ID: GroupDrop, Title: "Built-in decoys in the way", Help: "These built-in decoys sit on paths your app uses.", Proposals: drops},
		{ID: GroupWrites, Title: "Protect changes to your data", Help: "Flagged visitors who send these requests get a fake confirmation. Everyone else reaches your app as usual.", Proposals: writes},
		{ID: GroupDecoys, Title: "Add decoys", Help: "Fake files and pages that only attackers open. Each one holds a fake password and points to an endless fake API.", Proposals: decoys},
		{ID: GroupOptions, Title: "Stronger protection", Help: "Optional and off by default.", Proposals: opts},
	} {
		if len(g.Proposals) == 0 {
			continue
		}
		p.snap.Groups = append(p.snap.Groups, g)
		for i := range g.Proposals {
			pr := &g.Proposals[i]
			p.proposals[pr.ID] = pr
			p.order = append(p.order, pr.ID)
		}
	}
	return p
}

func (pl *Planner) sessionPlan(v *view) SessionPlan {
	s := SessionPlan{Candidates: v.cookies, CookieName: pl.base.Session.CookieName}
	header, hits := "authorization", v.authWrites
	if v.keyWrites > hits {
		header, hits = "x-api-key", v.keyWrites
	}
	if v.totalWrites > 0 && (v.authWrites+v.keyWrites)*2 > v.totalWrites {
		s.CredentialHeader = header
		s.Reason = fmt.Sprintf("%d of %s carried an API credential in the %s header and no session cookie. Chicane follows that credential only for rules you add with quarantine: credential.", hits, count(v.totalWrites, "write", "writes"), http.CanonicalHeaderKey(header))
		return s
	}
	if len(v.cookies) > 0 && v.cookies[0].Likely {
		s.CookieName = v.cookies[0].Name
		s.Detected = true
		s.Reason = v.cookies[0].Reason
		return s
	}
	s.Reason = "No session cookie found yet. Without one, Chicane tells visitors apart by IP address and browser."
	return s
}

func (pl *Planner) hostPlan(v *view) HostPlan {
	if v.host == "" {
		return HostPlan{Value: pl.base.Hosts[0], Reason: "No valid host seen yet."}
	}
	return HostPlan{Value: v.host, Reason: fmt.Sprintf("Used by %d of %s.", v.hostHits, count(v.successes, "successful request", "successful requests"))}
}

func (pl *Planner) isStatic(p string) bool {
	return slices.ContainsFunc(pl.base.Routing.StaticPrefixes, func(pre string) bool { return strings.HasPrefix(p, pre) })
}

func (pl *Planner) basePaths() map[string]bool {
	m := map[string]bool{}
	for _, d := range pl.base.Decoys {
		for _, p := range d.allPaths() {
			m[p] = true
		}
	}
	return m
}

// dropProposals finds starter decoys on served paths. It also returns a free home for a
// moved labyrinth.
func (pl *Planner) dropProposals(v *view) ([]Proposal, []string) {
	var out []Proposal
	var home []string
	for _, d := range pl.base.Decoys {
		paths := d.allPaths()
		hit := v.anyCollision(paths)
		if hit == "" {
			continue
		}
		st := v.served[hit]
		pr := Proposal{
			ID:       "drop-" + d.ID,
			Title:    "Remove " + d.ID,
			Paths:    paths,
			Reason:   "Your app answers on " + hit + ", so this decoy would hide a real page.",
			Checked:  true,
			Requests: st.requests,
		}
		if v.spa && st.htmlOnly {
			pr.Checked = false
			pr.Reason = "Your app answers 200 on " + hit + ", which may only be its fallback page."
		}
		id := d.ID
		if d.Type == "paginated_labyrinth" {
			// Without a labyrinth Chicane falls back to fixed built-in paths, so move it.
			for _, h := range labyrinthHomes {
				cand := labyrinthPaths(h)
				if v.anyCollision(cand) == "" {
					home = cand
					break
				}
			}
			if home != nil {
				moved := home
				pr.Title = "Move " + d.ID
				pr.Reason = "Your app answers on " + hit + ". The decoy moves to " + moved[0] + "."
				if !pr.Checked {
					pr.Reason = "Your app answers 200 on " + hit + ", maybe only its fallback page. This moves the decoy to " + moved[0] + "."
				}
				pr.apply = func(b *build) { b.moved = moved }
				out = append(out, pr)
				continue
			}
		}
		pr.apply = func(b *build) { b.dropped[id] = true }
		out = append(out, pr)
	}
	return out, home
}

// foldWrites merges many sibling routes that differ in one middle word, such as
// /teams/red/notes and /teams/blue/notes, into one template.
func foldWrites(ws []writeStat) []writeStat {
	type key struct {
		method, shape string
	}
	shape := func(segs []string, i int) string {
		c := slices.Clone(segs)
		c[i] = idPlaceholder
		return joinPath(c)
	}
	groups := map[key][]int{}
	for idx, w := range ws {
		if writeCaution(w.path) != "" || w.oversized {
			continue
		}
		segs := splitPath(w.path)
		for i := 1; i < len(segs)-1; i++ {
			if segs[i] == idPlaceholder {
				continue
			}
			k := key{w.method, shape(segs, i)}
			groups[k] = append(groups[k], idx)
		}
	}
	keys := slices.Collect(maps.Keys(groups))
	slices.SortFunc(keys, func(a, b key) int {
		return cmp.Or(cmp.Compare(len(groups[b]), len(groups[a])), cmp.Compare(a.shape, b.shape), cmp.Compare(a.method, b.method))
	})
	used := make([]bool, len(ws))
	var out []writeStat
	for _, k := range keys {
		members := slices.DeleteFunc(slices.Clone(groups[k]), func(i int) bool { return used[i] })
		if len(members) < foldSiblings {
			continue
		}
		m := writeStat{method: k.method, path: k.shape}
		for _, i := range members {
			used[i] = true
			w := ws[i]
			m.requests += w.requests
			m.clients.merge(w.clients)
			m.upload = m.upload || w.upload
			m.stream = m.stream || w.stream
			m.graphql = m.graphql || w.graphql
		}
		out = append(out, m)
	}
	folded := make(map[string]int, len(out))
	for i, m := range out {
		folded[m.method+" "+m.path] = i
	}
	for i, w := range ws {
		if used[i] {
			continue
		}
		// A route learned with a real id may already have the folded shape.
		if j, ok := folded[w.method+" "+w.path]; ok {
			m := &out[j]
			m.requests += w.requests
			m.clients.merge(w.clients)
			m.oversized = m.oversized || w.oversized
			m.upload = m.upload || w.upload
			m.stream = m.stream || w.stream
			m.graphql = m.graphql || w.graphql
			continue
		}
		out = append(out, w)
	}
	return out
}

func caution(w writeStat) string {
	if r := writeCaution(w.path); r != "" {
		return r
	}
	switch {
	case w.upload:
		return "Received file uploads or form data with files."
	case w.stream:
		return "Carries a stream."
	case w.path == "/":
		return "Covers every write to your home page."
	}
	segs := splitPath(w.path)
	if !slices.ContainsFunc(segs, func(s string) bool { return s != idPlaceholder }) {
		return "Matches too many paths to protect safely."
	}
	return ""
}

func (pl *Planner) writeProposals(v *view) ([]Proposal, int) {
	ws := foldWrites(v.writes)
	slices.SortFunc(ws, func(a, b writeStat) int {
		return cmp.Or(cmp.Compare(b.requests, a.requests), cmp.Compare(a.path, b.path), cmp.Compare(a.method, b.method))
	})
	var risky []writeStat
	for _, w := range v.writes {
		if w.oversized || caution(w) != "" {
			risky = append(risky, w)
		}
	}
	var good, careful []Proposal
	skipped := 0
	for _, w := range ws {
		if w.oversized {
			skipped++
			continue
		}
		if !safePath(w.path, true) {
			continue
		}
		why := caution(w)
		if why == "" && strings.Contains(w.path, idPlaceholder) {
			for _, r := range risky {
				if r.method == w.method && r.path != w.path && matchesTemplate(w.path, r.path) {
					why = "Also matches " + r.path + ", which is safer left alone."
					break
				}
			}
		}
		doc := writeDoc{Method: w.method, Path: w.path, Action: actionName(w.method, w.path), GraphQLMutationsOnly: w.graphql}
		pr := Proposal{
			ID:       shortID("write", w.method+" "+w.path),
			Title:    w.method + " " + w.path,
			Reason:   "Your app accepted this change.",
			Checked:  why == "",
			Requests: w.requests,
			Clients:  w.clients.len(),
			apply:    func(b *build) { b.doc.Routing.ProtectedWrites = append(b.doc.Routing.ProtectedWrites, doc) },
		}
		if w.graphql {
			pr.Reason = "GraphQL endpoint. Only mutations are protected, and queries pass through."
		}
		if why != "" {
			pr.Reason = "Left off: " + why
			if len(careful) < maxCautionProposals {
				careful = append(careful, pr)
			}
			continue
		}
		if len(good) < maxWriteProposals {
			good = append(good, pr)
		}
	}
	// Keep the busiest routes, then list them in a stable order.
	byTitle := func(a, b Proposal) int { return cmp.Compare(a.Title, b.Title) }
	slices.SortFunc(good, byTitle)
	slices.SortFunc(careful, byTitle)
	return append(good, careful...), skipped
}

func probeReason(requests, forbidden int64, known bool) string {
	answer := "404"
	switch {
	case forbidden == requests:
		answer = "403"
	case forbidden > 0:
		answer = "404 or 403"
	}
	if known {
		return "Common scanner target. Your app answered " + answer + "."
	}
	return "Left off: unknown path that several clients asked for. Your app answered " + answer + "."
}

func (pl *Planner) decoyProposals(v *view, home []string) []Proposal {
	taken := pl.basePaths()
	for _, p := range home {
		taken[p] = true
	}
	stack := servedStack(v)
	free := func(p string) bool {
		return !taken[p] && !pl.isStatic(p) && safePath(p, false) && v.collision(p) == ""
	}
	hasLabyrinth := slices.ContainsFunc(pl.base.Decoys, func(d decoyDoc) bool { return d.Type == "paginated_labyrinth" })
	if !hasLabyrinth {
		return nil
	}

	var out []Proposal
	if entry := pl.entryPage(v, taken); entry != "" {
		for _, target := range discoveryHomes {
			if !free(target) {
				continue
			}
			taken[target] = true
			out = append(out, Proposal{
				ID:      discoveryID,
				Title:   "Hidden link to a fake API",
				Paths:   []string{target},
				Reason:  "Adds a Link header to responses on " + entry + " that leads scanners to a decoy and then to the endless fake API. The page itself stays unchanged.",
				Checked: true,
				apply: func(b *build) {
					b.discover, b.entry = target, entry
				},
			})
			break
		}
	}

	probes := slices.Clone(v.probes)
	slices.SortFunc(probes, func(a, b probeStat) int {
		return cmp.Or(cmp.Compare(b.clients.len(), a.clients.len()), cmp.Compare(b.requests, a.requests), cmp.Compare(a.path, b.path))
	})

	type cluster struct {
		kind                decoyKind
		paths               []string
		requests, forbidden int64
		clients             distinctSet
	}
	clusters := map[decoyKind]*cluster{}
	var kinds []decoyKind
	var loose []Proposal
	for _, pr := range probes {
		if !free(pr.path) {
			continue
		}
		low := strings.ToLower(pr.path)
		linked := pr.linked*2 >= pr.requests
		if pr.kind != "" && !linked && !isSoftTarget(low) && !sameStack(stack, low) {
			if pr.requests < minScannerHits {
				continue
			}
			c := clusters[pr.kind]
			if c == nil {
				c = &cluster{kind: pr.kind}
				clusters[pr.kind] = c
				kinds = append(kinds, pr.kind)
			}
			if len(c.paths) < maxPathsPerDecoy {
				c.paths = append(c.paths, pr.path)
				c.requests += pr.requests
				c.forbidden += pr.forbidden
				c.clients.merge(pr.clients)
			}
			continue
		}
		if len(loose) >= maxGenericDecoys {
			continue
		}
		kind, reason := pr.kind, ""
		if kind != "" {
			if pr.requests < minScannerHits {
				continue
			}
			why := "real visitors sometimes open this path. "
			if linked {
				why = "visitors reached this path from your own pages. "
			}
			reason = "Left off: " + why + strings.TrimPrefix(probeReason(pr.requests, pr.forbidden, true), "Common scanner target. ")
		} else {
			if pr.requests < minGenericHits || pr.clients.len() < minGenericClients || linked {
				continue
			}
			kind, reason = genericKind(low), probeReason(pr.requests, pr.forbidden, false)
		}
		id, paths := shortID("decoy", pr.path), []string{pr.path}
		loose = append(loose, Proposal{
			ID: id, Title: kindLabels[kind], Paths: paths, Reason: reason,
			Requests: pr.requests, Clients: pr.clients.len(),
			apply: func(b *build) { b.generated = append(b.generated, decoyFor(kind, id, paths, b.site)) },
		})
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		c := clusters[k]
		slices.Sort(c.paths)
		id := "decoy-" + string(k)
		out = append(out, Proposal{
			ID: id, Title: kindLabels[k], Paths: c.paths, Checked: true,
			Reason:   probeReason(c.requests, c.forbidden, true),
			Requests: c.requests, Clients: c.clients.len(),
			apply: func(b *build) { b.generated = append(b.generated, decoyFor(k, id, c.paths, b.site)) },
		})
	}
	return append(out, loose...)
}

// servedStack collects script and archive extensions the app itself serves.
func servedStack(v *view) map[string]bool {
	stack := map[string]bool{}
	for p, st := range v.served {
		if !st.ok || st.htmlOnly && v.spa {
			continue
		}
		lp := strings.ToLower(p)
		if strings.HasPrefix(lp, "/wp-") {
			stack["wp"] = true
		}
		if e := ext(lp); e != "" {
			stack[e] = true
		}
	}
	return stack
}

// sameStack reports a probed path on an app that serves the same kind of file, where a
// missing page is more likely a broken link.
func sameStack(stack map[string]bool, low string) bool {
	if strings.HasPrefix(low, "/wp-") {
		return stack["wp"]
	}
	switch e := ext(low); e {
	case ".php", ".asp", ".aspx", ".jsp", ".ashx", ".asmx", ".cgi", ".zip", ".gz", ".tar", ".tgz", ".log":
		return stack[e]
	}
	return false
}

// entryPage picks a busy real page to carry the hidden link.
func (pl *Planner) entryPage(v *view, taken map[string]bool) string {
	best, bestScore := "", int64(-1)
	for p, st := range v.served {
		if !st.readable || taken[p] || pl.isStatic(p) || !safePath(p, false) {
			continue
		}
		low := strings.ToLower(p)
		if p != "/" && (isOrdinaryMiss(low) && low != "/login" || scannerKind(low) != "") {
			continue
		}
		score := st.requests
		if st.page {
			score += 1 << 40
		}
		if p == "/" {
			score += 1 << 50
		}
		if score > bestScore || score == bestScore && p < best {
			best, bestScore = p, score
		}
	}
	return best
}

// Build renders and validates the policy for a selection. It returns ErrStale when a
// chosen decoy now overlaps a route the app has served since the plan was made.
func (p *Plan) Build(sel Selection) ([]byte, error) {
	pl := p.pl
	chosen := make(map[string]bool, len(sel.Proposals))
	for _, id := range sel.Proposals {
		if p.proposals[id] == nil {
			return nil, ErrStale
		}
		chosen[id] = true
	}

	b := &build{doc: *pl.base, dropped: map[string]bool{}}
	b.doc.Decoys = nil
	b.doc.Routing.ProtectedWrites = nil
	b.doc.Breadcrumbs = nil

	host := p.snap.Host.Value
	if sel.Host != "" {
		host = strings.ToLower(strings.TrimSpace(sel.Host))
		if !ValidHost(host) {
			return nil, &SelectionError{"Enter a host name such as app.example.com, without http:// or a port."}
		}
	}
	b.doc.Hosts = []string{host}
	b.doc.Name = policyName(host)
	b.doc.Description = "Policy learned from observed traffic for " + host + "."

	sess := p.snap.Session
	switch {
	case sel.CredentialHeader != "" && sel.CookieName != "":
		return nil, &SelectionError{"Choose a cookie or a header, not both."}
	case sel.CredentialHeader != "":
		if sel.CredentialHeader != "authorization" && sel.CredentialHeader != "x-api-key" {
			return nil, &SelectionError{"The credential header must be authorization or x-api-key."}
		}
		b.doc.Session.CredentialHeader = sel.CredentialHeader
	case sel.CookieName != "":
		if !ValidCookieName(sel.CookieName) {
			return nil, &SelectionError{"Cookie names may use up to 64 letters, digits, dots, dashes and underscores."}
		}
		b.doc.Session.CookieName = sel.CookieName
	default:
		b.doc.Session.CookieName = sess.CookieName
		b.doc.Session.CredentialHeader = sess.CredentialHeader
	}
	if chosen[phantomID] {
		detected := slices.ContainsFunc(sess.Candidates, func(c CookieCandidate) bool { return c.Name == b.doc.Session.CookieName })
		if b.doc.Session.CredentialHeader != "" || !detected {
			return nil, &SelectionError{"The fully fake site needs one of the detected session cookies."}
		}
	}

	// Drops run first so generated content points at the final labyrinth.
	for _, id := range p.order {
		if chosen[id] && strings.HasPrefix(id, "drop-") {
			p.proposals[id].apply(b)
		}
	}
	b.site.host = host
	var kept []decoyDoc
	for _, d := range pl.base.Decoys {
		if b.dropped[d.ID] {
			continue
		}
		if d.Type == "paginated_labyrinth" && d.Labyrinth != nil {
			lab := *d.Labyrinth
			d.Labyrinth = &lab
			if b.moved != nil {
				d.Paths, lab.HopPaths = b.moved[:1], b.moved
			}
			if b.site.labyrinth == "" {
				b.site.labyrinth = d.Paths[0]
			}
		}
		kept = append(kept, d)
	}
	if b.site.labyrinth == "" {
		b.site.labyrinth = "/api/v2/internal/batch-export"
	}
	for i, d := range kept {
		if d.Type == "text_template" && strings.Contains(d.Body, "APP_ENV=") {
			kept[i].Body = strings.TrimRight(d.Body, "\n") + "\nINTERNAL_EXPORT_URL=" + b.site.absLink() + "\n"
			break
		}
	}
	for _, id := range p.order {
		if chosen[id] && !strings.HasPrefix(id, "drop-") {
			p.proposals[id].apply(b)
		}
	}

	slices.SortFunc(b.doc.Routing.ProtectedWrites, func(x, y writeDoc) int {
		return cmp.Or(cmp.Compare(x.Path, y.Path), cmp.Compare(x.Method, y.Method))
	})
	dedupeActions(b.doc.Routing.ProtectedWrites)

	if b.discover != "" {
		b.generated = append([]decoyDoc{decoyFor(kindAPI, discoveryID, []string{b.discover}, b.site)}, b.generated...)
		b.doc.Breadcrumbs = []breadcrumbDoc{{
			ID: "discovery-link", Paths: []string{b.entry}, TargetPath: b.discover,
			LinkRel: "service-desc",
		}}
	}
	b.doc.Decoys = slices.Concat(kept, b.generated)
	if len(b.doc.Decoys) == 0 && len(b.doc.Routing.ProtectedWrites) == 0 {
		return nil, &SelectionError{"Select at least one route or decoy."}
	}

	out, err := encodePolicy(&b.doc)
	if err != nil {
		return nil, fmt.Errorf("encode policy: %w", err)
	}
	pol, err := processor.ParsePolicyBytes(out)
	if err != nil {
		return nil, fmt.Errorf("generated policy is invalid: %w", err)
	}
	now := pl.l.view()
	// Keeping a starter decoy on a served route must be the operator's informed choice.
	for _, d := range kept {
		if p.proposals["drop-"+d.ID] == nil && now.anyCollision(d.allPaths()) != "" {
			return nil, ErrStale
		}
	}
	if err := checkOverlap(now, pol, b); err != nil {
		return nil, err
	}
	for _, w := range b.doc.Routing.ProtectedWrites {
		was := p.proposals[shortID("write", w.Method+" "+w.Path)]
		for _, seen := range now.writes {
			if seen.method != w.Method || !matchesTemplate(w.Path, seen.path) {
				continue
			}
			if seen.oversized || was != nil && was.Checked && caution(seen) != "" {
				return nil, ErrStale
			}
		}
	}
	return out, nil
}

func dedupeActions(ws []writeDoc) {
	seen := map[string]int{}
	for i := range ws {
		a := ws[i].Action
		seen[a]++
		if n := seen[a]; n > 1 {
			ws[i].Action = fmt.Sprintf("%s_%d", a, n)
		}
	}
}

func policyName(host string) string {
	name := strings.Trim(strings.ReplaceAll(host, ".", "-"), "-")
	if len(name) > 48 {
		name = strings.TrimRight(name[:48], "-")
	}
	return name + "-policy"
}

// checkOverlap confirms that no generated decoy sits on a served route.
func checkOverlap(v *view, pol *processor.PolicySubset, b *build) error {
	gen := map[string]bool{}
	for _, d := range b.generated {
		gen[d.ID] = true
	}
	sub := &processor.PolicySubset{ResponseBreadcrumbs: pol.ResponseBreadcrumbs}
	for _, d := range pol.Decoys {
		if gen[d.ID] || b.moved != nil && d.Type == "paginated_labyrinth" {
			sub.Decoys = append(sub.Decoys, d)
		}
	}
	if len(sub.Decoys) == 0 {
		return nil
	}
	terrain := &processor.TerrainMap{RealRoutes: make([]processor.TerrainRoute, 0, len(v.served))}
	for p := range v.served {
		r := processor.TerrainRoute{Method: http.MethodGet, Path: p, NormalizedPath: p, PolicyTemplateValid: true}
		if strings.Contains(p, idPlaceholder) {
			r.IsParameterized = true
			r.Segments = splitPath(p)
			for i, s := range r.Segments {
				if s == idPlaceholder {
					r.Segments[i] = "*"
				}
			}
		}
		terrain.RealRoutes = append(terrain.RealRoutes, r)
	}
	rep, err := processor.VerifyTerrainDistinguishability(terrain, sub, nil)
	if err != nil {
		return err
	}
	if !rep.ZeroOverlap {
		return ErrStale
	}
	for _, d := range sub.Decoys {
		paths := d.Paths
		if d.Labyrinth != nil {
			paths = append(slices.Clone(paths), d.Labyrinth.HopPaths...)
		}
		if v.anyCollision(paths) != "" {
			return ErrStale
		}
	}
	return nil
}
