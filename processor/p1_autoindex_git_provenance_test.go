package processor

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTMLAutoindexTwoHopAndProgressionDepth(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol := &PolicySubset{Name: "p1-autoindex-site"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Decoys = []DecoySpec{
		{
			ID:          "backup-dir-error-gate",
			Type:        "text_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			ReadOnly:    new(true),
			Paths:       []string{"/backups"},
			ContentType: "text/html; charset=utf-8",
			Body:        "<!doctype html><html><body><h1>403 Forbidden</h1><!-- mirror: /backups/archive/bkp_{{canary_token_b62}}/ --></body></html>",
		},
		{
			ID:    "backup-autoindex-labyrinth",
			Type:  "paginated_labyrinth",
			Paths: []string{"/backups/archive"},
			Labyrinth: &LabyrinthConfig{
				Format:          "html_autoindex",
				PageSize:        6,
				IDPrefix:        "bkp_",
				ShardPrefix:     "archive-shard-",
				TarpitBaseMs:    100,
				TarpitMaxMs:     400,
				TarpitStartPage: 2,
				DeadEndPage:     5,
				DeadEndStatus:   http.StatusGone,
				DeadEndMessage:  "Snapshot partition sealed.",
			},
		},
		{
			ID:    "json-audit-labyrinth",
			Type:  "paginated_labyrinth",
			Paths: []string{"/api/v2/internal/audit-leases"},
		},
	}
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	// Hop 1: GET /backups?v=3 (e.g. from robots.txt) returns observational 403 with zero taint/intel.
	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups?v=3", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-autoindex",
	}, true)
	must.NotNil(dec1.Immediate)
	is.Equal(http.StatusForbidden, dec1.Immediate.StatusCode)
	is.Equal("v=3", rc1.LurePlacement)
	is.False(srv.isShadowed(rc1.SessionHash))
	recs1, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	is.Empty(recs1)

	hop2Match := regexp.MustCompile(`/backups/archive/bkp_[A-Za-z0-9]+/`).FindString(string(dec1.Immediate.Body))
	must.NotEmpty(hop2Match)

	// Hop 2: Follow leaked path into html_autoindex (without repeating ?v=3).
	// Expects two_hop_error_leak (ai_agent 0.95), LurePlacements=["v=3"], TrapDepth=2,
	// HitCount=1 (no duplicate intel hit from labyrinth), and realistic nginx autoindex HTML.
	rc2, dec2 := srv.EvaluateHTTPHeaders(http.MethodGet, hop2Match, map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-autoindex",
	}, true)
	must.NotNil(dec2.Immediate)
	is.Equal(http.StatusOK, dec2.Immediate.StatusCode)
	is.Equal("text/html; charset=utf-8", dec2.Immediate.Headers["content-type"])
	is.Equal("nosniff", dec2.Immediate.Headers["x-content-type-options"])
	is.Equal(ActorAIAgent, rc2.Actor.Class)
	is.Equal(evErrorGateFollowed, rc2.Actor.Evidence)
	is.Equal(2, rc2.TrapDepth)
	is.Equal(100*time.Millisecond, rc2.TarpitDelay)
	is.Contains(string(dec2.Immediate.Body), "<h1>Index of "+hop2Match+"</h1>")
	is.Equal("GET /backups/archive/*", srv.canonicalSampleEntry(rc2))

	recs2, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	must.Len(recs2, 1)
	is.Equal("high", recs2[0].Confidence)
	is.Equal(int64(1), recs2[0].HitCount)
	is.Equal(2, recs2[0].TrapDepth)
	is.Equal([]string{"v=3"}, recs2[0].LurePlacements)
	is.Contains(recs2[0].HumanReasons, "followed 4xx error-body leak (backup-dir-error-gate)")
	is.Contains(recs2[0].Summary, "High-confidence ai_agent")
	is.Contains(recs2[0].Summary, "depth 2")
	is.Contains(recs2[0].Summary, "lure v=3")

	// Hop 3: Descend into one of the generated subdirectories (depth 3).
	subDirMatch := regexp.MustCompile(`href="(` + regexp.QuoteMeta(hop2Match) + `[^"]+?/)"`).FindStringSubmatch(string(dec2.Immediate.Body))
	must.Len(subDirMatch, 2)
	rc3, dec3 := srv.EvaluateHTTPHeaders(http.MethodGet, subDirMatch[1], map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-autoindex",
	}, true)
	must.NotNil(dec3.Immediate)
	is.Equal(http.StatusOK, dec3.Immediate.StatusCode)
	is.Equal(3, rc3.TrapDepth)
	is.Equal(200*time.Millisecond, rc3.TarpitDelay)

	// Fetch a generated manifest leaf file at depth 3.
	leafMatch := regexp.MustCompile(`href="(` + regexp.QuoteMeta(hop2Match) + `manifest-[0-9a-f]+\.json)"`).FindStringSubmatch(string(dec2.Immediate.Body))
	must.Len(leafMatch, 2)
	_, decLeaf := srv.EvaluateHTTPHeaders(http.MethodGet, leafMatch[1], map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-autoindex",
	}, true)
	must.NotNil(decLeaf.Immediate)
	is.Equal(http.StatusOK, decLeaf.Immediate.StatusCode)
	is.Equal("application/json; charset=utf-8", decLeaf.Immediate.Headers["content-type"])
	var leafJSON map[string]any
	must.NoError(json.Unmarshal(decLeaf.Immediate.Body, &leafJSON))
	is.Contains(leafJSON["next_archive"], "/backups/archive/")

	// Depth >= dead_end_page (5) returns configured 410 Gone HTML dead-end.
	_, decDead := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/archive/d2/d3/d4/d5/", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-autoindex",
	}, true)
	must.NotNil(decDead.Immediate)
	is.Equal(http.StatusGone, decDead.Immediate.StatusCode)
	is.Contains(string(decDead.Immediate.Body), "Snapshot partition sealed.")

	// Reflected XSS payloads in crafted path segments are strictly HTML-escaped.
	_, decXSS := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/archive/<script>alert(1)</script>/", map[string]string{
		"x-envoy-external-address": "198.51.100.82",
		"cookie":                   "sid=xss-probe",
	}, true)
	must.NotNil(decXSS.Immediate)
	is.Equal(http.StatusOK, decXSS.Immediate.StatusCode)
	is.NotContains(string(decXSS.Immediate.Body), "<script>")
	is.Contains(string(decXSS.Immediate.Body), "&lt;script&gt;")

	// Coexisting JSON paginated_labyrinth continues serving JSON independently.
	_, decJSON := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-autoindex",
	}, true)
	must.NotNil(decJSON.Immediate)
	is.Equal("application/json; charset=utf-8", decJSON.Immediate.Headers["content-type"])

	// AttackerIntelRecord reflects updated TrapDepth >= 5.
	recsFinal, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	var found81 bool
	for _, r := range recsFinal {
		if r.IP == "198.51.100.81" {
			found81 = true
			is.GreaterOrEqual(r.TrapDepth, 5)
		}
	}
	is.True(found81)
}

func TestPassiveDeepGitObjectsAnd403DirGate(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol := &PolicySubset{Name: "p1-deep-git"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Decoys = []DecoySpec{
		{
			ID:          "git-dir-error-gate",
			Type:        "text_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			ReadOnly:    new(true),
			Paths:       []string{"/.git"},
			ContentType: "text/html; charset=utf-8",
			Body:        "<h1>403 Forbidden</h1><!-- /.git/logs/HEAD?ref=git_{{canary_token_b62}} -->",
		},
		{
			ID:          "git-refs-trap",
			Type:        "text_template",
			ReadOnly:    new(true),
			Paths:       []string{"/.git/refs/heads/main"},
			ContentType: "text/plain; charset=utf-8",
			Body:        "{{persona_commit_sha}}\n",
		},
		{
			ID:          "git-index-trap",
			Type:        "text_template",
			ReadOnly:    new(true),
			Paths:       []string{"/.git/index"},
			ContentType: "application/octet-stream",
			Body:        "{{git_index_v2}}",
		},
		{
			ID:          "git-objects-trap",
			Type:        "text_template",
			ReadOnly:    new(true),
			Paths:       []string{"/.git/objects"},
			ContentType: "application/octet-stream",
			Body:        "{{git_loose_object}}",
		},
	}
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.85",
		"cookie":                   "sid=git-dumper",
	}

	// 1. /.git returns observational 403 without shadowing or recording intel.
	rcDir, decDir := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/", hdrs, true)
	must.NotNil(decDir.Immediate)
	is.Equal(http.StatusForbidden, decDir.Immediate.StatusCode)
	is.False(srv.isShadowed(rcDir.SessionHash))
	recsDir, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	is.Empty(recsDir)

	// 2. /.git/index returns valid DIRC v2; every embedded blob SHA-1 resolves via /.git/objects/<2>/<38>
	//    with exact zlib-decompressed SHA-1 parity!
	_, decIdx := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/index", hdrs, true)
	must.NotNil(decIdx.Immediate)
	is.Equal(http.StatusOK, decIdx.Immediate.StatusCode)
	idxBody := decIdx.Immediate.Body
	must.True(bytes.HasPrefix(idxBody, []byte("DIRC")))
	entryCount := int(binary.BigEndian.Uint32(idxBody[8:12]))
	must.Equal(3, entryCount)

	pos := 12
	blobSHAs := make([]string, 0, entryCount)
	for range entryCount {
		oidHex := hex.EncodeToString(idxBody[pos+40 : pos+60])
		blobSHAs = append(blobSHAs, oidHex)
		nameLen := int(binary.BigEndian.Uint16(idxBody[pos+60:pos+62]) & 0x0fff)
		padLen := 8 - ((62 + nameLen) % 8)
		pos += 62 + nameLen + padLen
	}

	decompressGitObj := func(raw []byte) []byte {
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		must.NoError(err)
		defer func() { _ = zr.Close() }()
		plain, err := io.ReadAll(zr)
		must.NoError(err)
		return plain
	}

	for _, shaHex := range blobSHAs {
		objPath := "/.git/objects/" + shaHex[:2] + "/" + shaHex[2:]
		rcObj, decObj := srv.EvaluateHTTPHeaders(http.MethodGet, objPath, hdrs, true)
		must.NotNil(decObj.Immediate)
		is.Equal(http.StatusOK, decObj.Immediate.StatusCode, "blob %s", shaHex)
		is.Equal("application/octet-stream", decObj.Immediate.Headers["content-type"])
		is.Equal("GET /.git/objects/*", srv.canonicalSampleEntry(rcObj))

		plain := decompressGitObj(decObj.Immediate.Body)
		sum := sha1.Sum(plain)
		is.Equal(shaHex, hex.EncodeToString(sum[:]), "decompressed Git blob must hash to requested OID")
		is.True(bytes.HasPrefix(plain, []byte("blob ")))
	}

	// 3. /.git/refs/heads/main commit SHA AND parent commit SHA both hash verbatim to their
	//    served zlib-compressed Git objects, and the commit's tree object also hashes verbatim.
	_, decRef := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/refs/heads/main", hdrs, true)
	commitSHA := strings.TrimSpace(string(decRef.Immediate.Body))
	must.Len(commitSHA, 40)

	_, decCommit := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/"+commitSHA[:2]+"/"+commitSHA[2:], hdrs, true)
	must.NotNil(decCommit.Immediate)
	is.Equal(http.StatusOK, decCommit.Immediate.StatusCode)
	commitRaw := decompressGitObj(decCommit.Immediate.Body)
	commitSum := sha1.Sum(commitRaw)
	is.Equal(commitSHA, hex.EncodeToString(commitSum[:]), "served HEAD commit object must hash to advertised /.git/refs/heads/main SHA-1")
	commitPlain := string(commitRaw)
	is.Contains(commitPlain, "commit ")

	parentMatch := regexp.MustCompile(`parent ([0-9a-f]{40})`).FindStringSubmatch(commitPlain)
	must.Len(parentMatch, 2)
	_, decParent := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/"+parentMatch[1][:2]+"/"+parentMatch[1][2:], hdrs, true)
	must.NotNil(decParent.Immediate)
	is.Equal(http.StatusOK, decParent.Immediate.StatusCode)
	parentRaw := decompressGitObj(decParent.Immediate.Body)
	parentSum := sha1.Sum(parentRaw)
	is.Equal(parentMatch[1], hex.EncodeToString(parentSum[:]), "served parent commit object must hash to its advertised SHA-1")

	treeMatch := regexp.MustCompile(`tree ([0-9a-f]{40})`).FindStringSubmatch(commitPlain)
	must.Len(treeMatch, 2)

	_, decTree := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/"+treeMatch[1][:2]+"/"+treeMatch[1][2:], hdrs, true)
	must.NotNil(decTree.Immediate)
	is.Equal(http.StatusOK, decTree.Immediate.StatusCode)
	treePlain := decompressGitObj(decTree.Immediate.Body)
	treeSum := sha1.Sum(treePlain)
	is.Equal(treeMatch[1], hex.EncodeToString(treeSum[:]))

	// 3b. Replaying FALLBACK_SYNC_TOKEN extracted directly from the auditLeaseClient.ts blob
	//     (without ever visiting *.js.map) triggers CanaryTokenReplay!
	var leakedBlobTok string
	for _, shaHex := range blobSHAs {
		_, decB := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/"+shaHex[:2]+"/"+shaHex[2:], hdrs, true)
		plainStr := string(decompressGitObj(decB.Immediate.Body))
		if m := regexp.MustCompile(`smap_([0-9a-f]{12})`).FindStringSubmatch(plainStr); len(m) == 2 {
			leakedBlobTok = m[0]
		}
	}
	must.NotEmpty(leakedBlobTok)
	rcReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/real-page", map[string]string{
		"x-envoy-external-address": "198.51.100.85",
		"cookie":                   "sid=git-dumper",
		"authorization":            "Bearer " + leakedBlobTok,
	}, true)
	is.True(rcReplay.CanaryReplayEnforced, "token leaked from git loose blob must be registered for canary replay")

	// 4. Bare /.git/objects returns 403; nonexistent SHA returns 404.
	_, decObjDir := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects", hdrs, true)
	is.Equal(http.StatusForbidden, decObjDir.Immediate.StatusCode)

	_, decMiss := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/aa/"+strings.Repeat("0", 38), hdrs, true)
	is.Equal(http.StatusNotFound, decMiss.Immediate.StatusCode)
}

func TestHiddenLinkBreadcrumbsProvenanceRobotsCommentsWebLuresAndIntelWebhook(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. response_breadcrumbs with query_marker + html_hidden_link + html_head_link + html_comment
	//    injects head cues before </head> and hidden nofollow anchor before </body> (plain + gzip),
	//    and suppresses link injection on documents containing <base>.
	pol := &PolicySubset{Name: "p1-breadcrumbs-provenance"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Decoys = []DecoySpec{
		{
			ID:          "backup-gate",
			Type:        "text_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			Paths:       []string{"/backups"},
			ContentType: "text/html; charset=utf-8",
			Body:        "<h1>403</h1><!-- /backups?ref={{canary_token_b62}} -->",
		},
	}
	pol.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{
		{
			ID:             "home-hidden-lure",
			Paths:          []string{"/"},
			TargetPath:     "/backups",
			QueryMarker:    "v=1",
			LinkRel:        "alternate",
			HTMLHeadLink:   true,
			HTMLHiddenLink: true,
			HTMLHiddenText: "Backup mirror",
			HTMLComment:    "mirror: {{target_path}}",
		},
	}
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"cookie":                   "sid=html-visitor",
	}, true)
	rc.HTMLBreadcrumbsSupported = true
	hdrs, _ := srv.EvaluateHTTPResponseWithHeadersContext(context.Background(), rc, http.StatusOK, http.Header{
		"Content-Type": {"text/html; charset=utf-8"},
	})
	is.Equal(`</backups?v=1>; rel="alternate"; type="application/json"`, hdrs["link"])

	rawHTML := `<!doctype html><html><head><title>Home</title></head><body><main>Hello</main></body></html>`
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(rawHTML)),
		ContentLength: int64(len(rawHTML)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rc, resp))
	outBytes, err := io.ReadAll(resp.Body)
	must.NoError(err)
	outHTML := string(outBytes)
	is.Contains(outHTML, `<link rel="alternate" type="application/json" href="/backups?v=1"><!-- mirror: /backups?v=1 --></head>`)
	is.Contains(outHTML, `<a href="/backups?v=1" hidden rel="nofollow" aria-hidden="true" tabindex="-1">Backup mirror</a></body>`)
	is.Equal("private, no-store", resp.Header.Get("Cache-Control"))

	// Gzip HTML injection produces the same head + body snippets.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, err = gw.Write([]byte(rawHTML))
	must.NoError(err)
	must.NoError(gw.Close())
	respGz := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}, "Content-Encoding": {"gzip"}},
		Body:          io.NopCloser(bytes.NewReader(gzBuf.Bytes())),
		ContentLength: int64(gzBuf.Len()),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rc, respGz))
	gr, err := gzip.NewReader(respGz.Body)
	must.NoError(err)
	gzPlain, err := io.ReadAll(gr)
	must.NoError(err)
	is.Equal(outHTML, string(gzPlain))

	// <base> element suppresses head-link and hidden-link injection (leaving documents without an
	// independent comment-only breadcrumb untouched), while an independent comment-only breadcrumb
	// paired with a hidden link still inserts its comment on <base> pages.
	baseHTML := `<!doctype html><html><head><base href="https://other.example/"></head><body>Hi</body></html>`
	respBase := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(baseHTML)),
		ContentLength: int64(len(baseHTML)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rc, respBase))
	baseOut, err := io.ReadAll(respBase.Body)
	must.NoError(err)
	is.Equal(baseHTML, string(baseOut))

	// Separate policy with an independent comment-only head cue + hidden body link on the same route:
	// <base> suppresses only the hidden <a> link while still injecting the HTML comment.
	polCmtBase := &PolicySubset{Name: "p1-cmt-base"}
	polCmtBase.Session.CookieName = "sid"
	polCmtBase.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	polCmtBase.Decoys = pol.Decoys
	polCmtBase.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{
		{
			ID:             "comment-plus-hidden",
			Paths:          []string{"/"},
			TargetPath:     "/backups",
			QueryMarker:    "v=2",
			HTMLComment:    "mirror: {{target_path}}",
			HTMLHiddenLink: true,
		},
	}
	must.NoError(polCmtBase.Validate())
	srvCmtBase := NewServer(polCmtBase, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvCmtBase.Close() })
	rcCmtBase, _ := srvCmtBase.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"cookie":                   "sid=html-visitor",
	}, true)
	respCmtBase := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(baseHTML)),
		ContentLength: int64(len(baseHTML)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/", nil),
	}
	must.NoError(srvCmtBase.MaybeInjectHTMLBreadcrumbs(rcCmtBase, respCmtBase))
	cmtBaseOut, err := io.ReadAll(respCmtBase.Body)
	must.NoError(err)
	is.NotContains(string(cmtBaseOut), `<a href=`)
	is.Contains(string(cmtBaseOut), `<!-- mirror: /backups?v=2 --></head>`)

	// Minified HTML omitting optional </body> still receives hidden nofollow link before </html>.
	minifiedHTML := `<!doctype html><html><head><title>Min</title></head><body><main>Hi</main></html>`
	respMin := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(minifiedHTML)),
		ContentLength: int64(len(minifiedHTML)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rc, respMin))
	minOut, err := io.ReadAll(respMin.Body)
	must.NoError(err)
	is.Contains(string(minOut), `<a href="/backups?v=1" hidden rel="nofollow" aria-hidden="true" tabindex="-1">Backup mirror</a></html>`)

	// Legacy <frameset> documents do not receive hidden body link injection.
	framesetHTML := `<!doctype html><html><head><title>FS</title></head><frameset cols="50%,50%"></frameset></html>`
	respFS := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(framesetHTML)),
		ContentLength: int64(len(framesetHTML)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rc, respFS))
	fsOut, err := io.ReadAll(respFS.Body)
	must.NoError(err)
	is.NotContains(string(fsOut), `<a href=`)

	// 2. decoy_vhost.robots_lure_comments emits # comments in /robots.txt without tainting.
	vhPol := &PolicySubset{Name: "p1-vh-robots", Hosts: []string{"staging.example.test"}}
	vhPol.Session.CookieName = "sid"
	vhPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	vhPol.DecoyVHost = DecoyVHostConfig{
		Enabled:             true,
		RobotsDisallowPaths: []string{"/backups"},
		RobotsLureComments:  []string{"archive-mirror: /backups?v=3"},
	}
	must.NoError(vhPol.Validate())
	srvVH := NewServer(vhPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvVH.Close() })
	_, decRobots := srvVH.EvaluateHTTPHeaders(http.MethodGet, "/robots.txt", map[string]string{
		"x-envoy-external-address": "198.51.100.89",
	}, true)
	must.NotNil(decRobots.Immediate)
	is.Equal(http.StatusOK, decRobots.Immediate.StatusCode)
	is.Contains(string(decRobots.Immediate.Body), "Disallow: /backups\n")
	is.Contains(string(decRobots.Immediate.Body), "# archive-mirror: /backups?v=3\n")

	// 3. GenerateLurePack / GenerateStandaloneLurePack with IncludeWeb emits provenance-tagged snippets.
	webPack, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "www-edge",
		IncludeWeb: true,
	})
	must.NoError(err)
	is.Equal("https://guard.example.test/backups", webPack.WebLureEndpoint)
	is.Contains(webPack.Files["robots-lure.txt"], "https://guard.example.test/backups?v=3")
	is.Contains(webPack.Files["html-lures.html"], `href="https://guard.example.test/backups?v=1" hidden rel="nofollow"`)
	is.Contains(webPack.Files["html-lures.html"], `<!-- archive-mirror: https://guard.example.test/backups?v=2 -->`)
	is.Contains(webPack.Files["reverse-proxy-403-hop.conf"], "https://guard.example.test/backups?v=4")

	// 4. Intel webhook payload includes top-level plain-English summary and enriched record fields.
	var (
		mu       sync.Mutex
		gotEvent map[string]any
		doneCh   = make(chan struct{}, 1)
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(raw, &gotEvent)
		mu.Unlock()
		select {
		case doneCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(whSrv.Close)

	srvWH := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		IntelWebhookURL:    whSrv.URL,
		IntelWebhookSecret: "test-webhook-secret-0123456789abcdef",
	})
	t.Cleanup(func() { _ = srvWH.Close() })

	rcWH := &RequestContext{
		Mode:          ModeShadow,
		RawPath:       "/backups?v=2",
		TrapDepth:     3,
		LurePlacement: "v=2",
		Actor:         ActorVerdict{Class: ActorAIAgent},
		Headers:       map[string]string{"user-agent": "AutonomousProbe/1.0"},
	}
	srvWH.recordAttackerIntel(rcWH, "198.51.100.90", srvWH.HashIPForDecision("198.51.100.90"), "two_hop_error_leak:backup-gate", 0)

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for attacker intel webhook delivery")
	}
	mu.Lock()
	defer mu.Unlock()
	is.Equal("attacker_intel_confirmed", gotEvent["event"])
	summary, _ := gotEvent["summary"].(string)
	is.Contains(summary, "High-confidence ai_agent")
	is.Contains(summary, "depth 3")
	is.Contains(summary, "followed 4xx error-body leak (backup-gate)")
	is.Contains(summary, "lure v=2")
}

func TestPrefixDecoyAndBreadcrumbValidationGuards(t *testing.T) {
	must := require.New(t)

	base := func() *PolicySubset {
		p := &PolicySubset{Name: "p1-val"}
		p.Session.CookieName = "sid"
		p.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		return p
	}

	// Reject unknown labyrinth.format.
	p1 := base()
	p1.Decoys = []DecoySpec{{
		ID: "bad-fmt", Type: "paginated_labyrinth", Paths: []string{"/backups/archive"},
		Labyrinth: &LabyrinthConfig{Format: "xml"},
	}}
	must.ErrorContains(p1.Validate(), "labyrinth.format")

	// Reject hop_paths on html_autoindex.
	p2 := base()
	p2.Decoys = []DecoySpec{{
		ID: "bad-hops", Type: "paginated_labyrinth", Paths: []string{"/backups/archive"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex", HopPaths: []string{"/backups/other"}},
	}}
	must.ErrorContains(p2.Validate(), "labyrinth.hop_paths")

	// Reject root '/' on html_autoindex.
	p3 := base()
	p3.Decoys = []DecoySpec{{
		ID: "bad-root", Type: "paginated_labyrinth", Paths: []string{"/"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
	}}
	must.ErrorContains(p3.Validate(), "must not be root")

	// Reject html_autoindex prefix shadowing another decoy.
	p4 := base()
	p4.Decoys = []DecoySpec{
		{
			ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/backups"},
			Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
		},
		{
			ID: "manifest", Type: "text_template", Paths: []string{"/backups/manifest.json"}, Body: "{}",
		},
	}
	must.ErrorContains(p4.Validate(), "shadows decoy")

	// Reject invalid query_marker and html_hidden_text without html_hidden_link.
	p5 := base()
	p5.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/lure"}, Body: "ok"}}
	p5.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID: "b1", Paths: []string{"/"}, TargetPath: "/lure", QueryMarker: "bad&q=1", LinkRel: "alternate",
	}}
	must.ErrorContains(p5.Validate(), "query_marker")

	p6 := base()
	p6.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/lure"}, Body: "ok"}}
	p6.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID: "b1", Paths: []string{"/"}, TargetPath: "/lure", LinkRel: "alternate", HTMLHiddenText: "Oops",
	}}
	must.ErrorContains(p6.Validate(), "html_hidden_text requires html_hidden_link")

	// Reject template protected_writes / tracked_actions, raw form_render_prefixes, and implicit
	// default JSON labyrinth hops overlapping an html_autoindex prefix.
	p7 := base()
	p7.Routing.ProtectedWrites = []ProtectedWriteSpec{{Method: http.MethodPost, Path: "/{area}/archive/{file}"}}
	p7.Decoys = []DecoySpec{{
		ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/backups/archive"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
	}}
	must.ErrorContains(p7.Validate(), "protected_writes")

	p8 := base()
	p8.Routing.TrackedActions = []TrackedActionSpec{{Method: http.MethodPost, Path: "/{area}/archive/{file}", Action: "export"}}
	p8.Decoys = []DecoySpec{{
		ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/backups/archive"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
	}}
	must.ErrorContains(p8.Validate(), "tracked_actions")

	p9 := base()
	p9.Routing.FormRenderPrefixes = []string{"/backups/arch"}
	p9.Decoys = []DecoySpec{{
		ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/backups/archive"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
	}}
	must.ErrorContains(p9.Validate(), "form_render_prefixes")

	p10 := base()
	p10.Decoys = []DecoySpec{{
		ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/api/v2/internal"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
	}}
	must.ErrorContains(p10.Validate(), "implicit default labyrinth hop")

	// Reject explicitly empty or null labyrinth.format in strict YAML policy loading.
	badFmtPath := filepath.Join(t.TempDir(), "bad_fmt.yaml")
	must.NoError(os.WriteFile(badFmtPath, []byte("name: bad\nsession:\n  cookie_name: sid\ndecoys:\n  - id: lab\n    type: paginated_labyrinth\n    paths: [/backups/archive]\n    labyrinth:\n      format: \"\"\n"), 0o600))
	_, errEmptyFmt := LoadPolicy(badFmtPath)
	must.ErrorContains(errEmptyFmt, "labyrinth.format")
	badNullFmtPath := filepath.Join(t.TempDir(), "bad_null_fmt.yaml")
	must.NoError(os.WriteFile(badNullFmtPath, []byte("name: bad\nsession:\n  cookie_name: sid\ndecoys:\n  - id: lab\n    type: paginated_labyrinth\n    paths: [/backups/archive]\n    labyrinth:\n      format: null\n"), 0o600))
	_, errNullFmt := LoadPolicy(badNullFmtPath)
	must.ErrorContains(errNullFmt, "labyrinth.format")

	// Verify custom breadcrumb query_marker (e.g. placement=archive) propagates into intel,
	// multi-placement hits record all observed placements, CEL allow never bypasses autoindex
	// children, and gen-lures web 403-hop uses a distinct non-looping source path + public base prefix.
	polMulti := base()
	polMulti.Rules = []CELRuleSpec{{
		ID:     "allow-all-get",
		Action: CELActionAllow,
		When:   `method == "GET"`,
	}}
	polMulti.Decoys = []DecoySpec{
		{
			ID:          "gate",
			Type:        "text_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			Paths:       []string{"/backups"},
			ContentType: "text/html; charset=utf-8",
			Body:        "<!-- /backups/archive/bkp_{{canary_token_b62}}/ -->",
		},
		{
			ID:    "auto",
			Type:  "paginated_labyrinth",
			Paths: []string{"/backups/archive"},
			Labyrinth: &LabyrinthConfig{
				Format: "html_autoindex",
			},
		},
	}
	polMulti.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID: "custom-marker", Paths: []string{"/"}, TargetPath: "/backups",
		QueryMarker: "placement=archive", LinkRel: "alternate",
	}}
	must.NoError(polMulti.Validate())
	srvMulti := NewServer(polMulti, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvMulti.Close() })

	_, decM1 := srvMulti.EvaluateHTTPHeaders(http.MethodGet, "/backups?placement=archive", map[string]string{
		"x-envoy-external-address": "198.51.100.91",
		"cookie":                   "sid=multi-lp",
	}, true)
	_, _ = srvMulti.EvaluateHTTPHeaders(http.MethodGet, "/backups?v=2", map[string]string{
		"x-envoy-external-address": "198.51.100.91",
		"cookie":                   "sid=multi-lp",
	}, true)
	hop2 := regexp.MustCompile(`/backups/archive/bkp_[A-Za-z0-9]+/`).FindString(string(decM1.Immediate.Body))
	must.NotEmpty(hop2)
	// Even with a blanket CEL allow rule, autoindex child path is still served by TokenWasterStage!
	_, decM2 := srvMulti.EvaluateHTTPHeaders(http.MethodGet, hop2, map[string]string{
		"x-envoy-external-address": "198.51.100.91",
		"cookie":                   "sid=multi-lp",
	}, true)
	must.NotNil(decM2.Immediate)
	assert.Equal(t, http.StatusOK, decM2.Immediate.StatusCode)
	assert.Contains(t, string(decM2.Immediate.Body), "<h1>Index of ")

	recsM, _ := srvMulti.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	must.Len(recsM, 1)
	assert.Equal(t, []string{"placement=archive", "v=2"}, recsM[0].LurePlacements)

	// gen-lures --base-url with path prefix uses public path in robots.txt and distinct 403 source path.
	prefPack, err := GenerateLurePack(polMulti, LurePackOptions{
		BaseURL:    "https://guard.example.test/prefix",
		PlantID:    "edge-prefix",
		IncludeWeb: true,
	})
	must.NoError(err)
	assert.Contains(t, prefPack.Files["robots-lure.txt"], "Disallow: /prefix/backups\n")
	assert.Contains(t, prefPack.Files["reverse-proxy-403-hop.conf"], "location = /prefix/backup-archive {")
	assert.NotContains(t, prefPack.Files["reverse-proxy-403-hop.conf"], "location = /prefix/backups {")
}

func TestP1OCRRound2Regressions(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. Non-decoy application routes with ?v=... or ?lure=... never populate LurePlacement or leak into telemetry.
	var logBuf bytes.Buffer
	pol := &PolicySubset{Name: "p1-r2-reg"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Rules = []CELRuleSpec{{
		ID:     "obs-products",
		Action: CELActionObserve,
		When:   `path == "/products"`,
	}}
	pol.Decoys = []DecoySpec{
		{
			ID:          "backup-gate",
			Type:        "text_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			Paths:       []string{"/backups"},
			Body:        "<h1>403</h1>",
		},
		{
			ID:    "backup-archive-decoy",
			Type:  "text_template",
			Paths: []string{"/backup-archive"},
			Body:  "{}",
		},
		{
			ID:    "autoindex-lab",
			Type:  "paginated_labyrinth",
			Paths: []string{"/archive"},
			Labyrinth: &LabyrinthConfig{
				Format:    "html_autoindex",
				AuthAware: true,
			},
		},
		{
			ID:    "json-lab",
			Type:  "paginated_labyrinth",
			Paths: []string{"/api/internal/leases"},
			Labyrinth: &LabyrinthConfig{
				AuthAware: true,
			},
		},
		{
			ID:          whiteboxSourceMapDecoyID,
			Type:        "json_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			Paths:       []string{"/static/app.js.map"},
			JSON:        map[string]any{"error": "forbidden", "ref": "{{canary_token_lower}}"},
		},
		{
			ID:          "git-refs",
			Type:        "text_template",
			Paths:       []string{"/.git/refs/heads/main"},
			ContentType: "text/plain; charset=utf-8",
			Body:        "{{persona_commit_sha}}\n",
		},
		{
			ID:          "git-index",
			Type:        "text_template",
			Paths:       []string{"/.git/index"},
			ContentType: "application/octet-stream",
			Body:        "{{git_index_v2}}",
		},
		{
			ID:          "git-objects",
			Type:        "text_template",
			Paths:       []string{"/.git/objects"},
			ContentType: "application/octet-stream",
			Body:        "{{git_loose_object}}",
		},
	}
	pol.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID:             "hidden-only",
		Paths:          []string{"/landing"},
		TargetPath:     "/backups",
		QueryMarker:    "v=1",
		HTMLHiddenLink: true,
	}}
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	rcApp, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/products?v=1&lure=secret123", map[string]string{
		"x-envoy-external-address": "198.51.100.101",
		"cookie":                   "sid=benign-user",
	}, true)
	is.Empty(rcApp.LurePlacement, "non-decoy application route must not extract query params as LurePlacement")
	is.NotContains(logBuf.String(), "defense.lure_placement")
	is.NotContains(logBuf.String(), "secret123")

	// Arbitrary non-configured v=foo on a decoy path is also ignored (only configured markers or v=1..4 match).
	rcArbitrary, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups?v=arbitrary", map[string]string{
		"x-envoy-external-address": "198.51.100.101",
		"cookie":                   "sid=benign-user",
	}, true)
	is.Empty(rcArbitrary.LurePlacement)

	// 2. Hidden-link-only breadcrumb marks rc.HasHTMLBreadcrumbs = true and leaves <base> pages untouched.
	rcLand, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/landing", map[string]string{
		"x-envoy-external-address": "198.51.100.101",
		"cookie":                   "sid=benign-user",
	}, true)
	is.True(rcLand.HasHTMLBreadcrumbs, "html_hidden_link alone must mark HasHTMLBreadcrumbs")
	baseOnly := `<!doctype html><html><head><base href="/sub/"></head><body>Ok</body></html>`
	respBaseOnly := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(baseOnly)),
		ContentLength: int64(len(baseOnly)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/landing", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcLand, respBaseOnly))
	baseOnlyOut, err := io.ReadAll(respBaseOnly.Body)
	must.NoError(err)
	is.Equal(baseOnly, string(baseOnlyOut))

	// 3. DecisionBus ActionLabyrinth delegates html_autoindex children to TokenWasterStage (HTML, not fallback JSON).
	published, _ := srv.decisions.Publish(ActiveDecision{
		Scope:     ScopeIP,
		Value:     srv.HashIPForDecision("198.51.100.102"),
		Action:    ActionLabyrinth,
		ActorType: ActorAIAgent,
		Source:    "test-bus",
		Reason:    "confirmed",
		ExpiresAt: time.Now().Add(5 * time.Minute).Unix(),
	}, time.Now())
	must.True(published)
	rcBus, decBus := srv.EvaluateHTTPHeaders(http.MethodGet, "/archive/snap-a/snap-b/", map[string]string{
		"x-envoy-external-address": "198.51.100.102",
		"cookie":                   "sid=lab-bus-sess",
	}, true)
	must.NotNil(decBus.Immediate)
	is.Equal(http.StatusOK, decBus.Immediate.StatusCode)
	is.Equal("text/html; charset=utf-8", decBus.Immediate.Headers["content-type"])
	is.Contains(string(decBus.Immediate.Body), "<h1>Index of /archive/snap-a/snap-b/</h1>")
	is.Equal(3, rcBus.TrapDepth)

	// 4. Rejected 401 (invalid auth) and 400 (invalid cursor) requests on labyrinths do NOT inflate TrapDepth.
	rcBadAuth, decBadAuth := srv.EvaluateHTTPHeaders(http.MethodGet, "/archive/d2/d3/d4/", map[string]string{
		"x-envoy-external-address": "198.51.100.103",
		"cookie":                   "sid=bad-auth-agent",
		"authorization":            "Bearer bogus-not-a-canary",
	}, true)
	must.NotNil(decBadAuth.Immediate)
	is.Equal(http.StatusUnauthorized, decBadAuth.Immediate.StatusCode)
	is.Equal(0, rcBadAuth.TrapDepth)

	rcBadCur, decBadCur := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/leases?page=9&cursor=forged", map[string]string{
		"x-envoy-external-address": "198.51.100.103",
		"cookie":                   "sid=bad-auth-agent",
	}, true)
	must.NotNil(decBadCur.Immediate)
	is.Equal(http.StatusBadRequest, decBadCur.Immediate.StatusCode)
	is.Equal(0, rcBadCur.TrapDepth)
	recs103, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	for _, r := range recs103 {
		if r.IP == "198.51.100.103" {
			is.Equal(0, r.TrapDepth, "401/400 rejected labyrinth requests must not inflate recorded TrapDepth")
		}
	}

	// 5. isKnownDecoyPath / decoyPrefixTemplate do not misclassify /.git/objects/info/packs as a decoy.
	is.True(srv.isKnownDecoyPath("/.git/objects"))
	is.True(srv.isKnownDecoyPath("/.git/objects/ab/" + strings.Repeat("c", 38)))
	is.False(srv.isKnownDecoyPath("/.git/objects/info/packs"))
	is.Empty(srv.decoyPrefixTemplate("/.git/objects/info/packs"))

	// 6. Git HEAD commit SHA stays invariant when canary issuer cache reaches maxCanaryIssuersPerToken
	//    across cookie-less callers sharing an IP-derived persona, and 200 OK Git blob token replay
	//    is NOT falsely labeled two_hop_error_leak.
	gitHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.104",
		"user-agent":               "git-dumper/1.0",
	}
	rcRef1, decRef1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/refs/heads/main", gitHdrs, true)
	headBefore := strings.TrimSpace(string(decRef1.Immediate.Body))
	stableTok := strings.ToUpper(srv.resolveCanaryTokenForScope(rcRef1, srv.callerPersonaSeed(rcRef1), "errgate:canary", whiteboxSourceMapKeyScope, whiteboxSourceMapDecoyID, false))
	for i := range maxCanaryIssuersPerToken + 2 {
		srv.recordIssuedCanaryTokenScopedWithGate(
			&RequestContext{SessionHash: "cap-filler-" + string(rune('a'+i)), Path: "/static/app.js.map"},
			whiteboxSourceMapDecoyID, "errgate:canary", stableTok, whiteboxSourceMapKeyScope, whiteboxSourceMapKeyScope, false,
		)
	}
	_, decRef2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/refs/heads/main", map[string]string{
		"x-envoy-external-address": "198.51.100.104",
		"user-agent":               "curl/8.7.1",
	}, true)
	is.Equal(headBefore, strings.TrimSpace(string(decRef2.Immediate.Body)), "advertised Git HEAD SHA must remain stable across canary issuer cache saturation")
	_, decCommitObj := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/"+headBefore[:2]+"/"+headBefore[2:], map[string]string{
		"x-envoy-external-address": "198.51.100.104",
		"user-agent":               "curl/8.7.1",
	}, true)
	is.Equal(http.StatusOK, decCommitObj.Immediate.StatusCode)

	// Fresh IP fetches Git blob (200 OK) without ever visiting observe_only 403 /static/app.js.map;
	// replaying the blob's token must NOT classify as two_hop_error_leak.
	freshGitHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.105",
		"cookie":                   "sid=git-blob-only",
	}
	_, decIdxFresh := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/index", freshGitHdrs, true)
	pos := 12
	var freshBlobTok string
	for range 3 {
		oidHex := hex.EncodeToString(decIdxFresh.Immediate.Body[pos+40 : pos+60])
		nameLen := int(binary.BigEndian.Uint16(decIdxFresh.Immediate.Body[pos+60:pos+62]) & 0x0fff)
		pos += 62 + nameLen + (8 - ((62 + nameLen) % 8))
		_, decB := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/"+oidHex[:2]+"/"+oidHex[2:], freshGitHdrs, true)
		zr, zErr := zlib.NewReader(bytes.NewReader(decB.Immediate.Body))
		must.NoError(zErr)
		plain, rErr := io.ReadAll(zr)
		_ = zr.Close()
		must.NoError(rErr)
		if m := regexp.MustCompile(`smap_[0-9a-f]{12}`).FindString(string(plain)); m != "" {
			freshBlobTok = m
		}
	}
	must.NotEmpty(freshBlobTok)
	rcBlobReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/real-route", map[string]string{
		"x-envoy-external-address": "198.51.100.105",
		"cookie":                   "sid=git-blob-only",
		"authorization":            "Bearer " + freshBlobTok,
	}, true)
	is.True(rcBlobReplay.CanaryReplayEnforced)
	is.NotEqual(evErrorGateFollowed, rcBlobReplay.Actor.Evidence, "200 OK Git blob token must not trigger two_hop_error_leak")

	// 7. DeferWrite preserves pending onApplied callback and merges TrapDepth/LurePlacements.
	m := &valkeyIntelMirror{
		deferred: make(map[string]intelMirrorWriteOp, 4),
		deferCh:  make(chan struct{}, 1),
	}
	var cbCalled bool
	var cbDelta int64
	is.True(m.DeferWrite(intelMirrorWriteOp{
		record: AttackerIntelRecord{
			IPHash:         "ip-coalesce",
			TrapDepth:      4,
			LurePlacements: []string{"v=3"},
			ExpiresAt:      time.Now().Add(time.Hour),
		},
		hitDelta: 2,
		onApplied: func(appliedDelta, _ int64, _ bool) {
			cbCalled = true
			cbDelta = appliedDelta
		},
	}))
	is.True(m.DeferWrite(intelMirrorWriteOp{
		record: AttackerIntelRecord{
			IPHash:         "ip-coalesce",
			TrapDepth:      2,
			LurePlacements: []string{"v=1"},
			ExpiresAt:      time.Now().Add(2 * time.Hour),
		},
		hitDelta: 0,
	}))
	ops := m.takeDeferred()
	must.Len(ops, 1)
	is.Equal(int64(2), ops[0].hitDelta)
	is.Equal(4, ops[0].record.TrapDepth)
	is.Equal([]string{"v=3", "v=1"}, ops[0].record.LurePlacements)
	must.NotNil(ops[0].onApplied)
	ops[0].onApplied(ops[0].hitDelta, 2, true)
	is.True(cbCalled)
	is.Equal(int64(2), cbDelta)

	// 8. Percent-encoded response_breadcrumbs.path_prefixes overlapping autoindex prefix is rejected.
	pEnc := &PolicySubset{Name: "p1-enc-bc"}
	pEnc.Session.CookieName = "sid"
	pEnc.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pEnc.Decoys = []DecoySpec{
		{ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/archive"}, Labyrinth: &LabyrinthConfig{Format: "html_autoindex"}},
		{ID: "target", Type: "text_template", Paths: []string{"/lure"}, Body: "ok"},
	}
	pEnc.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID: "enc-bc", PathPrefixes: []string{"/%61rchive/"}, TargetPath: "/lure", LinkRel: "alternate",
	}}
	must.ErrorContains(pEnc.Validate(), "response_breadcrumbs")

	// 9. GenerateLurePack avoids colliding with BOTH /backups and /backup-archive decoys, accepts
	//    explicit WebHopPath, and rejects colliding WebHopPath.
	packAvoid, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "collision-test",
		IncludeWeb: true,
	})
	must.NoError(err)
	is.Contains(packAvoid.Files["reverse-proxy-403-hop.conf"], "location = /archive-index {")
	is.NotContains(packAvoid.Files["reverse-proxy-403-hop.conf"], "location = /backup-archive {")

	_, errCollide := GenerateLurePack(pol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "collision-test",
		IncludeWeb: true,
		WebHopPath: "/backup-archive",
	})
	must.ErrorContains(errCollide, "collides with an existing policy route")

	packExplicit, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "collision-test",
		IncludeWeb: true,
		WebHopPath: "/legacy-exports",
	})
	must.NoError(err)
	is.Contains(packExplicit.Files["reverse-proxy-403-hop.conf"], "location = /legacy-exports {")

	// 10. Case-insensitive Caddy collision (/BACKUPS) and percent-encoded Nginx mismatch (/old%20archive) rejected.
	_, errCI := GenerateLurePack(pol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "collision-test",
		IncludeWeb: true,
		WebHopPath: "/BACKUPS",
	})
	must.ErrorContains(errCI, "case-insensitively")

	_, errPct := GenerateLurePack(pol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "collision-test",
		IncludeWeb: true,
		WebHopPath: "/old%20archive",
	})
	must.ErrorContains(errPct, "unescaped literal")

	// 11. HTML-autoindex-only policy protects implicit default JSON hop routes, while protected_writes
	//     template /backups/{id} does not falsely block /backups itself.
	pAutoOnly := &PolicySubset{Name: "p1-auto-only"}
	pAutoOnly.Session.CookieName = "sid"
	pAutoOnly.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pAutoOnly.Routing.ProtectedWrites = []ProtectedWriteSpec{{Method: http.MethodPost, Path: "/backups/{id}"}}
	pAutoOnly.Decoys = []DecoySpec{{
		ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/archive"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
	}}
	must.NoError(pAutoOnly.Validate())
	_, errDefaultHop := GenerateLurePack(pAutoOnly, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "auto-only",
		IncludeWeb: true,
		WebHopPath: defaultWasterHopPaths[0],
	})
	must.ErrorContains(errDefaultHop, "collides with an existing policy route")
	packOK, errOK := GenerateLurePack(pAutoOnly, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "auto-only",
		IncludeWeb: true,
		WebHopPath: "/backups",
	})
	must.NoError(errOK)
	is.Contains(packOK.Files["reverse-proxy-403-hop.conf"], "location = /backups {")

	// 12. Segment-boundary breadcrumb prefix (/backup%73) does not falsely collide with /backups-old.
	pSeg := &PolicySubset{Name: "p1-seg-bc"}
	pSeg.Session.CookieName = "sid"
	pSeg.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pSeg.Decoys = []DecoySpec{
		{ID: "auto", Type: "paginated_labyrinth", Paths: []string{"/backups-old"}, Labyrinth: &LabyrinthConfig{Format: "html_autoindex"}},
		{ID: "target", Type: "text_template", Paths: []string{"/lure"}, Body: "ok"},
	}
	pSeg.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID: "seg-bc", PathPrefixes: []string{"/backup%73"}, TargetPath: "/lure", LinkRel: "alternate",
	}}
	must.NoError(pSeg.Validate())

	// 13. Omitted </head> + <body> + </body> injects hidden link before </html>, while SVG CDATA does not misfire.
	implicitBody := `<!doctype html><html><head><title>App</title><p>Ready</p></html>`
	respImp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(implicitBody)),
		ContentLength: int64(len(implicitBody)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/landing", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcLand, respImp))
	impOut, err := io.ReadAll(respImp.Body)
	must.NoError(err)
	is.Contains(string(impOut), `<a href="/backups?v=1" hidden rel="nofollow" aria-hidden="true" tabindex="-1">Archive index</a></html>`)

	svgCDATA := `<!doctype html><html><head><title>S</title></head><body><svg><![CDATA[> </html>]]></svg>`
	respSVG := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": {"text/html; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(svgCDATA)),
		ContentLength: int64(len(svgCDATA)),
		Request:       httptest.NewRequest(http.MethodGet, "https://example.test/landing", nil),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcLand, respSVG))
	svgOut, err := io.ReadAll(respSVG.Body)
	must.NoError(err)
	is.Equal(svgCDATA, string(svgOut), "</html> inside SVG CDATA must not trigger body injection")

	// 14. External host in decoy_vhost.robots_lure_comments is skipped while same-host fragment is stripped.
	vhPol := &PolicySubset{Name: "p1-vh-host", Hosts: []string{"staging.example.test"}}
	vhPol.Session.CookieName = "sid"
	vhPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	vhPol.DecoyVHost = DecoyVHostConfig{
		Enabled: true,
		RobotsLureComments: []string{
			"partner: https://other.example/archive?source=partner",
			"mirror: https://staging.example.test/archive?source=robots#top",
		},
	}
	must.NoError(vhPol.Validate())
	srvVHHost := NewServer(vhPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvVHHost.Close() })
	rcExt, _ := srvVHHost.EvaluateHTTPHeaders(http.MethodGet, "/archive?source=partner", map[string]string{"x-envoy-external-address": "198.51.100.106"}, true)
	is.Empty(rcExt.LurePlacement, "external host robots lure URL must not be indexed as local provenance")
	rcOwn, _ := srvVHHost.EvaluateHTTPHeaders(http.MethodGet, "/archive?source=robots", map[string]string{"x-envoy-external-address": "198.51.100.106"}, true)
	is.Equal("source=robots", rcOwn.LurePlacement, "same-host robots lure URL must strip #fragment and match provenance")

	// 15. Git blob reader after issuer-cap saturation is still registered for exact served token (query replay works).
	satHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.104",
		"user-agent":               "late-dumper/2.0",
	}
	_, decIdxSat := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/index", satHdrs, true)
	posSat := 12
	var satTok string
	for range 3 {
		oidHex := hex.EncodeToString(decIdxSat.Immediate.Body[posSat+40 : posSat+60])
		nameLen := int(binary.BigEndian.Uint16(decIdxSat.Immediate.Body[posSat+60:posSat+62]) & 0x0fff)
		posSat += 62 + nameLen + (8 - ((62 + nameLen) % 8))
		_, decB := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/"+oidHex[:2]+"/"+oidHex[2:], satHdrs, true)
		zr, zErr := zlib.NewReader(bytes.NewReader(decB.Immediate.Body))
		must.NoError(zErr)
		plain, rErr := io.ReadAll(zr)
		_ = zr.Close()
		must.NoError(rErr)
		if m := regexp.MustCompile(`smap_[0-9a-f]{12}`).FindString(string(plain)); m != "" {
			satTok = m
		}
	}
	must.NotEmpty(satTok)
	rcSatQueryReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/real-route?token="+satTok, satHdrs, true)
	is.True(rcSatQueryReplay.CanaryReplayEnforced, "reader of fixed-byte Git blob must be registered for exact served token even after issuer cap")
}
