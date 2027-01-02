package policylearn

import (
	"cmp"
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

	// Group IDs.
	GroupDrop   = "drop"
	GroupWrites = "writes"
	GroupDecoys = "decoys"

	discoveryID = "decoy-discovery"
)

// Snapshot describes what was learned from the traffic seen so far.
type Snapshot struct {
	WatchedSeconds int64
	Requests       int64
	Session        SessionPlan
	Host           HostPlan
	Warnings       []string
	Groups         []Group
}

// SessionPlan describes how the policy will tell visitors apart.
type SessionPlan struct {
	Candidates       []CookieCandidate
	CookieName       string
	CredentialHeader string
	Detected         bool
	Reason           string
	note             string // Reason without counts, for the policy file
}

// OtherCookies lists candidates besides the chosen one.
func (s SessionPlan) OtherCookies() []string {
	var out []string
	for _, c := range s.Candidates {
		if !s.Detected || c.Name != s.CookieName {
			out = append(out, c.Name)
		}
	}
	return out
}

// HostPlan is the proposed policy host.
type HostPlan struct {
	Value  string
	Reason string
}

// Group is a list of proposals of one kind.
type Group struct {
	ID        string
	Proposals []Proposal
}

// Proposal is one possible change to the starter policy. Only recommended proposals are
// written. The others are reported so the operator can add them by hand.
type Proposal struct {
	ID          string
	Title       string
	Paths       []string
	Reason      string
	Recommended bool
	Requests    int64
	Clients     int

	apply func(b *build)
}

// ErrStale means traffic that arrived during Build conflicts with the result. Build a new
// plan.
var ErrStale = errors.New("new traffic conflicts with the generated policy")

// ErrNoRoom means no free path was found for the labyrinth.
var ErrNoRoom = errors.New("no free path for the labyrinth decoy: your app serves every candidate")

// ErrEmpty means the app serves every decoy path and no write route was learned.
var ErrEmpty = errors.New("nothing to put in the policy: your app serves every built-in decoy path and no write route was learned")

// Planner turns learned traffic into proposals on top of the starter policy.
type Planner struct {
	l    *Learner
	base *policyDoc
}

var (
	labyrinthHomes = []string{"/_internal/ops", "/_ops/archive", "/_svc/exports", "/.svc-internal/ops"}
	discoveryHomes = []string{"/api/internal/build-info", "/internal/build-info", "/_internal/build-info", "/_ops/build-info", "/.svc-internal/build-info"}
)

// spareHomes are further places for a labyrinth, one per depth a learned route can have,
// so that a template such as /{id}/{id}/{id} cannot cover them all.
var spareHomes = func() []string {
	out := make([]string, 0, maxPathSegs-1)
	for depth := range maxPathSegs - 1 {
		out = append(out, strings.Repeat("/_ops", depth)+"/_svc-archive")
	}
	return out
}()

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
	for _, h := range slices.Concat(labyrinthHomes, spareHomes) {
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
	fallback       []int64 // lengths of the fallback page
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
	for _, ts := range v.templates {
		slices.Sort(ts)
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
	if v.spa {
		v.fallback = l.fallbackSizes()
	} else if l.notFound == 0 {
		for size, ps := range l.pageSizes {
			if ps.paths.len() >= 20 {
				v.spa = true
				v.fallback = append(v.fallback, size)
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

func similarSize(a, b int64) bool {
	return max(a-b, b-a) <= max(64, b/20)
}

// fallbackSizes returns the page lengths that several file probes share. When no two
// agree, the home page's length stands in.
func (l *Learner) fallbackSizes() []int64 {
	var sizes, shared []int64
	for _, n := range l.spaHits {
		if n > 0 {
			sizes = append(sizes, n)
		}
	}
	for i, a := range sizes {
		for j, b := range sizes {
			if i != j && similarSize(a, b) {
				shared = append(shared, a)
				break
			}
		}
	}
	if home := l.served["/"]; len(shared) == 0 && home != nil && home.size > 0 {
		return []int64{home.size}
	}
	return shared
}

// mayBeFallback reports whether the answer on served route r could be the app's fallback
// page. A page whose length clearly differs from the fallback's is taken as real.
func (v *view) mayBeFallback(r string) bool {
	st := v.served[r]
	if !v.spa || !st.htmlOnly {
		return false
	}
	if st.size <= 0 || len(v.fallback) == 0 {
		return true
	}
	return slices.ContainsFunc(v.fallback, func(f int64) bool { return similarSize(st.size, f) })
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
	noRoom    bool
	generated []decoyDoc
	discover  string
	entry     string
	notes     notes
}

// Plan is a fixed set of proposals.
type Plan struct {
	pl   *Planner
	snap Snapshot
	v    *view
}

// Snapshot returns the proposals in this plan.
func (p *Plan) Snapshot() Snapshot { return p.snap }

// Plan computes proposals from the traffic seen so far.
func (pl *Planner) Plan() *Plan {
	v := pl.l.view()
	p := &Plan{pl: pl, v: v}
	p.snap = Snapshot{
		WatchedSeconds: v.watchedSeconds,
		Requests:       v.requests,
		Session:        pl.sessionPlan(v),
		Host:           pl.hostPlan(v),
	}
	if v.requests == 0 {
		return p
	}
	if v.spa {
		p.snap.Warnings = append(p.snap.Warnings, "Your app answers 200 OK for paths that should not exist, as many single-page apps do. Chicane cannot tell probes apart from real pages, so it adds few or no decoys.")
	}
	if v.overflow {
		p.snap.Warnings = append(p.snap.Warnings, "Chicane reached its limit for tracked routes or cookies. Some newer ones were left out.")
	}

	drops, home := pl.dropProposals(v)
	writes, more := pl.writeProposals(v)
	if more > 0 {
		p.snap.Warnings = append(p.snap.Warnings, fmt.Sprintf("Left out %s beyond the limit of %d.", count(int64(more), "quieter write route", "quieter write routes"), maxWriteProposals))
	}
	for _, g := range []Group{
		{ID: GroupDrop, Proposals: drops},
		{ID: GroupWrites, Proposals: writes},
		{ID: GroupDecoys, Proposals: pl.decoyProposals(v, home)},
	} {
		if len(g.Proposals) > 0 {
			p.snap.Groups = append(p.snap.Groups, g)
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
		const follow = " Chicane follows that credential only for rules you add with quarantine: credential."
		name := http.CanonicalHeaderKey(header)
		s.Reason = fmt.Sprintf("%d of %s carried an API credential in the %s header and no session cookie.", hits, count(v.totalWrites, "write", "writes"), name) + follow
		s.note = "Most writes carried an API credential in the " + name + " header and no session cookie." + follow
		return s
	}
	if len(v.cookies) > 0 && v.cookies[0].Likely {
		s.CookieName = v.cookies[0].Name
		s.Detected = true
		s.Reason = v.cookies[0].Reason
		s.note = v.cookies[0].note
		return s
	}
	s.Reason = "No session cookie found, so this is the default name. Until you set the right one, Chicane tells visitors apart by IP address and browser."
	s.note = s.Reason
	return s
}

func (pl *Planner) hostPlan(v *view) HostPlan {
	if v.host == "" {
		return HostPlan{Value: pl.base.Hosts[0], Reason: "No valid host seen."}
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
		fallback := true
		for _, p := range paths {
			if c := v.collision(p); c != "" && !v.mayBeFallback(c) {
				hit, fallback = c, false
				break
			}
		}
		id := d.ID
		pr := Proposal{
			ID:          "drop-" + id,
			Title:       "Removed " + id,
			Paths:       paths,
			Reason:      "Your app answers on " + hit + ", so this decoy would hide a real page.",
			Recommended: true,
			Requests:    v.served[hit].requests,
		}
		if d.Type == "paginated_labyrinth" {
			// Without a labyrinth Chicane falls back to fixed built-in paths, so always move it.
			for _, h := range slices.Concat(labyrinthHomes, spareHomes) {
				cand := labyrinthPaths(h)
				if v.anyCollision(cand) == "" && !slices.ContainsFunc(cand, pl.isStatic) {
					home = cand
					break
				}
			}
			moved := home
			pr.Title = "Moved " + id
			if moved != nil {
				pr.Reason = "Your app answers on " + hit + ", so the decoy moved to " + moved[0] + "."
			}
			reason := pr.Reason
			pr.apply = func(b *build) {
				b.moved, b.noRoom = moved, moved == nil
				b.notes.decoys[id] = reason
			}
			out = append(out, pr)
			continue
		}
		if fallback {
			pr.Recommended = false
			pr.Title = "Kept " + id
			pr.Reason = "Your app answers 200 on " + hit + ", which may only be its fallback page. Remove this decoy if the page is real."
		}
		reason := pr.Reason
		pr.apply = func(b *build) {
			b.dropped[id] = true
			b.notes.removed = append(b.notes.removed, "Removed the built-in decoy "+id+". "+reason)
		}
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
	slices.SortFunc(risky, func(a, b writeStat) int { return cmp.Compare(a.path, b.path) })
	var good, careful []Proposal
	more := 0
	for _, w := range ws {
		if !safePath(w.path, true) {
			continue
		}
		why := caution(w)
		if w.oversized {
			why = "Received a body over 64 KiB, which Chicane rejects on protected routes."
		}
		if why == "" && strings.Contains(w.path, idPlaceholder) {
			for _, r := range risky {
				if r.method == w.method && r.path != w.path && matchesTemplate(w.path, r.path) {
					why = "Also matches " + r.path + ", which is safer left alone."
					break
				}
			}
		}
		title := w.method + " " + w.path
		pr := Proposal{
			ID:          "write " + title,
			Title:       title,
			Reason:      "Your app accepted this change.",
			Recommended: why == "",
			Requests:    w.requests,
			Clients:     w.clients.len(),
		}
		if why != "" {
			pr.Reason = why
			if len(careful) < maxCautionProposals {
				careful = append(careful, pr)
			}
			continue
		}
		if len(good) == maxWriteProposals {
			more++
			continue
		}
		doc := writeDoc{Method: w.method, Path: w.path, Action: actionName(w.method, w.path), GraphQLMutationsOnly: w.graphql}
		if w.graphql {
			pr.Reason = "GraphQL endpoint. Only mutations are protected, and queries pass through."
		}
		reason := pr.Reason
		pr.apply = func(b *build) {
			b.doc.Routing.ProtectedWrites = append(b.doc.Routing.ProtectedWrites, doc)
			b.notes.writes[title] = reason
		}
		good = append(good, pr)
	}
	// Keep the busiest routes, then list them in a stable order.
	byTitle := func(a, b Proposal) int { return cmp.Compare(a.Title, b.Title) }
	slices.SortFunc(good, byTitle)
	slices.SortFunc(careful, byTitle)
	return append(good, careful...), more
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
	return "Unknown path that several clients asked for. Your app answered " + answer + "."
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
			reason := "A Link header on responses from " + entry + " leads scanners to " + target + " and then to the endless fake API. The page itself stays unchanged."
			out = append(out, Proposal{
				ID:          discoveryID,
				Title:       "Hidden link to a fake API",
				Paths:       []string{target},
				Reason:      reason,
				Recommended: true,
				apply: func(b *build) {
					b.discover, b.entry = target, entry
					b.notes.link = reason
					b.notes.decoys[discoveryID] = "Target of the hidden link on " + entry + "."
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
		reason := probeReason(pr.requests, pr.forbidden, false)
		if pr.kind != "" {
			if pr.requests < minScannerHits {
				continue
			}
			why := "Real visitors sometimes open this path. "
			if linked {
				why = "Visitors reached this path from your own pages. "
			}
			reason = why + strings.TrimPrefix(probeReason(pr.requests, pr.forbidden, true), "Common scanner target. ")
		} else if pr.requests < minGenericHits || pr.clients.len() < minGenericClients || linked {
			continue
		}
		loose = append(loose, Proposal{
			ID: "decoy " + pr.path, Title: "Possible decoy", Paths: []string{pr.path}, Reason: reason,
			Requests: pr.requests, Clients: pr.clients.len(),
		})
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		c := clusters[k]
		slices.Sort(c.paths)
		id := "decoy-" + string(k)
		reason := probeReason(c.requests, c.forbidden, true)
		out = append(out, Proposal{
			ID: id, Title: kindLabels[k], Paths: c.paths, Recommended: true,
			Reason:   reason,
			Requests: c.requests, Clients: c.clients.len(),
			apply: func(b *build) {
				b.generated = append(b.generated, decoyFor(k, id, c.paths, b.site))
				b.notes.decoys[id] = reason
			},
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

// Build renders and validates the policy with every recommended proposal.
func (p *Plan) Build() ([]byte, error) {
	pl := p.pl
	b := &build{doc: *pl.base, dropped: map[string]bool{}, notes: notes{writes: map[string]string{}, decoys: map[string]string{}}}
	b.doc.Decoys = nil
	b.doc.Routing.ProtectedWrites = nil
	b.doc.Breadcrumbs = nil

	host := p.snap.Host.Value
	b.doc.Hosts = []string{host}
	b.doc.Name = policyName(host)
	b.doc.Description = "Policy learned from observed traffic for " + host + "."
	b.notes.host = "The host seen most often on successful requests."
	if p.v.host == "" {
		b.notes.host = "No valid host seen. Put your public hostname here."
	}

	sess := p.snap.Session
	b.doc.Session.CookieName = sess.CookieName
	b.doc.Session.CredentialHeader = sess.CredentialHeader
	b.notes.session = sess.note
	if other := sess.OtherCookies(); len(other) > 0 {
		b.notes.session += "\nOther cookies seen: " + strings.Join(other, ", ") + "."
	}
	b.notes.phantom = sess.Detected
	b.notes.warnings = p.snap.Warnings

	apply := func(drops bool) {
		for _, g := range p.snap.Groups {
			if (g.ID == GroupDrop) != drops {
				continue
			}
			for _, pr := range g.Proposals {
				if pr.Recommended {
					pr.apply(b)
				} else {
					b.notes.skipped = append(b.notes.skipped, pr.Label()+": "+pr.Reason)
				}
			}
		}
	}
	// Drops run first so generated content points at the final labyrinth.
	apply(true)
	if b.noRoom {
		return nil, ErrNoRoom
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
			kept[i].Body = strings.TrimRight(d.Body, "\n") + "\nINTERNAL_EXPORT_PATH=" + b.site.link() + "\n"
			break
		}
	}
	apply(false)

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
		return nil, ErrEmpty
	}

	out, err := encodePolicy(&b.doc, &b.notes)
	if err != nil {
		return nil, fmt.Errorf("encode policy: %w", err)
	}
	pol, err := processor.ParsePolicyBytes(out)
	if err != nil {
		return nil, fmt.Errorf("generated policy is invalid: %w", err)
	}
	if err := checkOverlap(p.v, pol, b); err != nil {
		return nil, err
	}
	if p.outdated(pol, b) {
		return nil, ErrStale
	}
	return out, nil
}

// outdated reports whether traffic seen since the plan was made conflicts with b.
func (p *Plan) outdated(pol *processor.PolicySubset, b *build) bool {
	p.pl.l.mu.Lock()
	same := p.pl.l.requests == p.v.requests
	p.pl.l.mu.Unlock()
	if same {
		return false
	}
	now := p.pl.l.view()
	if checkOverlap(now, pol, b) != nil {
		return true
	}
	for _, d := range p.pl.base.Decoys {
		if b.dropped[d.ID] || b.moved != nil && d.Type == "paginated_labyrinth" {
			continue
		}
		for _, path := range d.allPaths() {
			c := now.collision(path)
			if c == "" {
				continue
			}
			if was := p.v.collision(path); was == "" || p.v.mayBeFallback(was) && !now.mayBeFallback(c) {
				return true
			}
		}
	}
	for _, w := range b.doc.Routing.ProtectedWrites {
		for _, seen := range now.writes {
			if seen.method == w.Method && matchesTemplate(w.Path, seen.path) && (seen.oversized || caution(seen) != "") {
				return true
			}
		}
	}
	return false
}

// Label names the proposal in one line.
func (pr Proposal) Label() string {
	if len(pr.Paths) == 0 || strings.HasPrefix(pr.ID, "drop-") {
		return pr.Title
	}
	return pr.Title + " at " + strings.Join(pr.Paths, ", ")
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

var errOverlap = errors.New("a generated decoy overlaps a route your app serves")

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
		return errOverlap
	}
	for _, d := range sub.Decoys {
		paths := d.Paths
		if d.Labyrinth != nil {
			paths = append(slices.Clone(paths), d.Labyrinth.HopPaths...)
		}
		if v.anyCollision(paths) != "" {
			return errOverlap
		}
	}
	return nil
}
