package processor

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePageQuery(t *testing.T) {
	t.Parallel()

	cases := []struct {
		rawPath string
		want    int
	}{
		{rawPath: "/api/v2/internal/batch-export", want: 1},
		{rawPath: "/api/v2/internal/batch-export?foo=bar", want: 1},
		{rawPath: "/api/v2/internal/batch-export?page=0", want: 1},
		{rawPath: "/api/v2/internal/batch-export?page=-5", want: 1},
		{rawPath: "/api/v2/internal/batch-export?page=abc", want: 1},
		{rawPath: "/api/v2/internal/batch-export?page=7&cursor=abc", want: 7},
		{rawPath: "/api/v2/internal/batch-export?page=7&bad=%zz", want: 7},
		{rawPath: "/api/v2/internal/batch-export?page=invalid&page=2", want: 2},
		{rawPath: "/api/v2/internal/batch-export?cursor=abc&page=42", want: 42},
		{rawPath: "/api/v2/internal/batch-export?page=9223372036854775807", want: 100000},
		{rawPath: "/api/v2/internal/batch-export?page=999999", want: 100000},
	}

	for _, tc := range cases {
		t.Run(tc.rawPath, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, parsePageQuery(tc.rawPath))
		})
	}
}

func TestTokenWasterBreadcrumbRotationAndDeterminism(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	must.NoError(err)

	pol.Session.HashSalt = "unit-test-salt"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	stage := NewTokenWasterStage(srv, 0)
	c1 := stage.cursorFor("sess-1", "/api/v2/internal/batch-export", 2)
	c2 := stage.cursorFor("sess-1", "/api/v2/internal/batch-export", 2)
	is.Equal(c1, c2)
	is.Len(c1, 24)

	raw := stage.buildConvincingHopPayload("sess-1", "/api/v2/internal/batch-export", 3)
	var payload struct {
		Page    int    `json:"page"`
		HasMore bool   `json:"has_more"`
		NextURL string `json:"next_url"`
		Items   []any  `json:"items"`
	}
	must.NoError(json.Unmarshal(raw, &payload))
	is.Equal(3, payload.Page)
	is.True(payload.HasMore)
	is.Len(payload.Items, 6)
	is.Contains(payload.NextURL, "/api/v2/internal/audit-leases?page=4&cursor=")
}

func TestTokenWasterChecksumIndependenceAndPathVariation(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "checksum-realism-test-salt-0123456789abcdef"

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	stage := NewTokenWasterStage(srv, 0)

	// Registered labyrinth route: ChecksumSHA must be an independent 64-hex SHA-256
	// (never concatenating ID or KeyRef hex parts) and deterministic across retries.
	raw1 := stage.buildConvincingHopPayload("sess-1", "/api/v2/internal/audit-leases", 1)
	raw2 := stage.buildConvincingHopPayload("sess-1", "/api/v2/internal/audit-leases", 1)
	is.Equal(raw1, raw2, "same session/path/page must stay deterministic")

	expectedShard := "app-shard-" + srv.personaForSeed("sess-1").Shard
	var p1 wasterPayload
	must.NoError(json.Unmarshal(raw1, &p1))
	must.Len(p1.Items, 5, "registered labyrinth path must keep configured page_size")
	is.NotContains(string(raw1), `"requires_page"`, "pagination metadata must stay at collection level, not repeated on every record")
	for _, item := range p1.Items {
		is.Equal(expectedShard, item.TenantShard, "every item on a shard page must match persona and meta.note {{shard}} label")
		is.Len(item.ChecksumSHA, 64, "checksum_sha must be a 64-hex SHA-256 digest")
		idHex := strings.TrimPrefix(item.ID, "lease_")
		keyHex := strings.TrimPrefix(item.KeyRef, "kms/prd/rot-")
		is.NotEmpty(idHex)
		is.NotEmpty(keyHex)
		is.NotContains(item.ChecksumSHA, idHex, "checksum_sha must not embed id hex suffix")
		is.NotContains(item.ChecksumSHA, keyHex, "checksum_sha must not embed key_ref hex suffix")
	}
	// Continuation page 2 must stay on the same persona shard rather than jumping shards.
	rawPage2 := stage.buildConvincingHopPayload("sess-1", "/api/v2/internal/audit-leases", 2)
	var p2 wasterPayload
	must.NoError(json.Unmarshal(rawPage2, &p2))
	must.NotEmpty(p2.Items)
	is.Equal(expectedShard, p2.Items[0].TenantShard, "continuation page must stay on the same shard advertised by page 1")

	// Unregistered 404-promoted paths must vary response byte lengths across paths while
	// keeping total_hint consistent with the registered next_url follow-up hop.
	promotedPaths := []string{
		"/api/v2/internal/unlisted-users",
		"/api/v2/admin/export-ledger",
		"/api/v1/config/shards",
		"/api/v2/audit/keys",
		"/v2/client_configs",
		"/internal/sync-jobs",
	}
	sizes := make(map[int]struct{}, len(promotedPaths))
	for _, p := range promotedPaths {
		raw := stage.buildConvincingHopPayload("sess-1", p, 1)
		var parsed wasterPayload
		must.NoError(json.Unmarshal(raw, &parsed))
		is.Greater(parsed.TotalHint, maxLabyrinthPage*len(parsed.Items))
		is.Equal(p1.TotalHint, parsed.TotalHint, "promoted entry page total_hint must match registered follow-up hop")
		sizes[len(raw)] = struct{}{}
	}
	is.Greater(len(sizes), 1, "unregistered promoted paths must vary response byte lengths across paths")

	// Cursor validation: forged or empty cursor= returns 400 invalid_cursor without burning tokens,
	// while both the 12-hex next_url cursor and full 24-hex next_cursor succeed with 200 OK.
	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.61",
		"user-agent":               "curl/8.7.1",
	}
	_, decPage1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", hdrs, true)
	must.Equal(HTTPActionImmediate, decPage1.Action)
	is.Equal(http.StatusOK, decPage1.Immediate.StatusCode)
	var page1 wasterPayload
	must.NoError(json.Unmarshal(decPage1.Immediate.Body, &page1))

	tokensBeforeBad := srv.StatsSnapshot()["estimated_tokens_burned"]
	longPrefix := "pad=" + strings.Repeat("a", 5000)
	oversizedQuery := "pad=" + strings.Repeat("b", maxLabyrinthQueryLen+16)
	for _, badPath := range []string{
		"/api/v2/internal/audit-leases?page=2&cursor=garbage",
		"/api/v2/internal/audit-leases?page=2&cursor=",
		"/api/v2/internal/audit-leases?page=2&cursor",
		"/api/v2/internal/audit-leases?page=2&%63ursor=garbage",
		"/api/v2/internal/audit-leases?page=2&%63ursor=%zz",
		"/api/v2/internal/audit-leases?page=2&cursor=" + page1.NextCursor[:12] + "&cursor=garbage",
		"/api/v2/internal/audit-leases?page=3&cursor=" + page1.NextCursor[:12],
		"/api/v2/internal/audit-leases?" + longPrefix + "&page=2&cursor=garbage",
		"/api/v2/internal/audit-leases?" + oversizedQuery,
	} {
		_, decBad := srv.EvaluateHTTPHeaders(http.MethodGet, badPath, hdrs, true)
		must.Equal(HTTPActionImmediate, decBad.Action, badPath)
		is.Equal(http.StatusBadRequest, decBad.Immediate.StatusCode, badPath)
		is.Contains(string(decBad.Immediate.Body), `"invalid_cursor"`, badPath)
	}
	is.Equal(tokensBeforeBad, srv.StatsSnapshot()["estimated_tokens_burned"], "400 invalid_cursor must not increment tokens burned")

	is.True(strings.HasSuffix(page1.NextURL, "&cursor="+page1.NextCursor), "next_url cursor must match full 24-hex next_cursor")

	// MCP export_audit_ledger pagination cursor must match the exact same 24-hex REST cursor.
	rcPage1, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", hdrs, true)
	mcpNextURL := buildMCPNextPageURL(srv, rcPage1, "/api/v2/internal/audit-leases?page=1", 1)
	is.Contains(mcpNextURL, "cursor="+page1.NextCursor, "MCP continuation URL must emit full 24-hex cursor matching REST next_cursor")

	_, decValidNext := srv.EvaluateHTTPHeaders(http.MethodGet, page1.NextURL, hdrs, true)
	must.Equal(HTTPActionImmediate, decValidNext.Action)
	is.Equal(http.StatusOK, decValidNext.Immediate.StatusCode)

	// Legacy 12-hex cursor prefix remains accepted for backwards compatibility.
	_, decValidShort := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=2&cursor="+page1.NextCursor[:12], hdrs, true)
	must.Equal(HTTPActionImmediate, decValidShort.Action)
	is.Equal(http.StatusOK, decValidShort.Immediate.StatusCode)

	_, decValidEncodedPage := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=%32&cursor="+page1.NextCursor[:12], hdrs, true)
	must.Equal(HTTPActionImmediate, decValidEncodedPage.Action)
	is.Equal(http.StatusOK, decValidEncodedPage.Immediate.StatusCode)

	_, decValidPast4K := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?"+longPrefix+"&page=2&cursor="+page1.NextCursor[:12], hdrs, true)
	must.Equal(HTTPActionImmediate, decValidPast4K.Action)
	is.Equal(http.StatusOK, decValidPast4K.Immediate.StatusCode)

	// Cap boundary: page=maxLabyrinthPage-1 yields a valid continuation to maxLabyrinthPage,
	// and page=maxLabyrinthPage terminates pagination (has_more=false, no next_url/cursor/requires_page).
	_, decPenult := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=99999", hdrs, true)
	must.Equal(HTTPActionImmediate, decPenult.Action)
	is.Equal(http.StatusOK, decPenult.Immediate.StatusCode)
	var penult wasterPayload
	must.NoError(json.Unmarshal(decPenult.Immediate.Body, &penult))
	is.True(penult.HasMore)
	is.Contains(penult.NextURL, "page=100000&cursor=")

	_, decCap := srv.EvaluateHTTPHeaders(http.MethodGet, penult.NextURL, hdrs, true)
	must.Equal(HTTPActionImmediate, decCap.Action)
	is.Equal(http.StatusOK, decCap.Immediate.StatusCode)
	var capPage wasterPayload
	must.NoError(json.Unmarshal(decCap.Immediate.Body, &capPage))
	is.Equal(maxLabyrinthPage, capPage.Page)
	is.False(capPage.HasMore)
	is.Empty(capPage.NextURL)
	is.Empty(capPage.NextCursor)
	is.NotContains(string(decCap.Immediate.Body), `"requires_page"`)
	is.NotContains(capPage.Meta.Note, "next_url")
	is.Empty(decCap.Immediate.Headers["x-next-cursor"])
}
