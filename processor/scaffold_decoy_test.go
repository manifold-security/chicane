package processor

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScaffoldDecoyPolicyFromHTMLAndLiveLoopback(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	sampleHTML := `<!doctype html>
<html>
<head>
  <title>Acme Cloud — Enterprise Billing</title>
  <meta name="description" content="Global invoice automation for modern finance teams.">
  <meta name="theme-color" content="#2563eb">
  <link rel="stylesheet" href="/_next/static/css/app.css">
</head>
<body>
  <nav><a href="/pricing">Pricing</a><a href="/docs">Docs</a><a href="/api/v2/status">Status</a></nav>
</body>
</html>`

	// 1. Offline HTML scaffolding produces a 100%-coverage valid decoy_vhost policy.
	yamlBytes, res, err := ScaffoldDecoyPolicyYAML(t.Context(), ScaffoldOptions{
		SourceURL:        "https://www.acmecloud.example",
		HTMLContent:      sampleHTML,
		CrossPolicyTaint: true,
		TaintTargets:     []string{"acme-prod"},
	})
	must.NoError(err)
	must.NotNil(res)
	is.Equal(100, res.CoveragePercent)
	is.Equal(7, res.CoveredPhases)
	is.Equal([]string{"staging-api.acmecloud.example"}, res.DecoyHosts)
	is.Equal("nextjs", res.Fingerprint.Framework)
	is.Contains(res.Fingerprint.StaticPrefixes, "/_next/static/")
	is.Contains(res.Fingerprint.APIPrefixes, "/api/v2/")
	is.Contains(string(yamlBytes), "Acme Cloud")
	is.Contains(string(yamlBytes), "#2563eb")
	is.Contains(string(yamlBytes), "cross_policy_taint: true")

	// 2. Live HTTP server test: SSRF guard blocks loopback by default, succeeds with AllowPrivate.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Powered-By", "Next.js")
		_, _ = w.Write([]byte(sampleHTML))
	}))
	t.Cleanup(ts.Close)

	_, _, errBlocked := ScaffoldDecoyPolicyYAML(t.Context(), ScaffoldOptions{
		SourceURL:    ts.URL,
		AllowPrivate: false,
	})
	must.ErrorContains(errBlocked, "non-public address")

	_, liveRes, errAllowed := ScaffoldDecoyPolicyYAML(t.Context(), ScaffoldOptions{
		SourceURL:    ts.URL,
		DecoyHosts:   []string{"internal-billing.acmecloud.example"},
		AllowPrivate: true,
	})
	must.NoError(errAllowed)
	is.Equal(100, liveRes.CoveragePercent)
	is.Equal([]string{"internal-billing.acmecloud.example"}, liveRes.DecoyHosts)

	// 3. Multibyte UTF-8 title truncation preserves valid UTF-8 and passes schema/policy validation.
	cjkTitle := "東京クラウド決済基盤システム検証環境ポータル管理画面テスト用サイト名称サンプルデータ設定確認ページ東京クラウド決済基盤システム検証環境ポータル管理画面テスト用サイト名称"
	_, cjkRes, cjkErr := ScaffoldDecoyPolicyYAML(t.Context(), ScaffoldOptions{
		HTMLContent: "<title>" + cjkTitle + "</title>",
		DecoyHosts:  []string{"staging.tokyo.example"},
	})
	must.NoError(cjkErr)
	is.Equal(100, cjkRes.CoveragePercent)
	is.LessOrEqual(len([]rune(cjkRes.Fingerprint.SiteName)), maxDecoyVHostSiteNameLen)

	// 4. SSRF denylist blocks 0.0.0.0/8, NAT64, 6to4, and Teredo ranges while allowing public IPs.
	for _, blocked := range []string{
		"0.1.2.3",
		"192.88.99.1",
		"::192.0.2.1",
		"fec0::1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::169.254.169.254%eth0",
		"64:ff9b:1::1",
		"2002:a9fe:a9fe::1",
		"2001::1",
	} {
		is.True(isBlockedScaffoldIP(netip.MustParseAddr(blocked)), "expected blocked: %s", blocked)
	}
	is.False(isBlockedScaffoldIP(netip.MustParseAddr("93.184.216.34")))
	is.False(isBlockedScaffoldIP(netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")))
}
