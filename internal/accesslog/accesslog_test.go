package accesslog

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readAll(t *testing.T, content string, proxies int) ([]Entry, int64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	var got []Entry
	skipped, err := ReadFile(path, proxies, func(e Entry) { got = append(got, e) })
	require.NoError(t, err)
	return got, skipped
}

func TestReadFileFormats(t *testing.T) {
	at := time.Date(2026, 12, 19, 16, 26, 23, 0, time.UTC)
	tests := []struct {
		name    string
		line    string
		proxies int
		want    Entry
	}{
		{
			name: "nginx combined",
			line: `203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /a?b=1 HTTP/1.1" 200 512 "https://ref.test/" "curl/8.5"`,
			want: Entry{Time: at, IP: "203.0.113.7", Method: "GET", URI: "/a?b=1", UserAgent: "curl/8.5", Status: 200},
		},
		{
			name: "time zone is converted to UTC",
			line: `203.0.113.7 - bob [19/Dec/2026:17:26:23 +0100] "POST /a HTTP/2.0" 302 0 "-" "-"`,
			want: Entry{Time: at, IP: "203.0.113.7", Method: "POST", URI: "/a", Status: 302},
		},
		{
			name: "apache common has no user agent",
			line: `2001:db8::1 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 404 -`,
			want: Entry{Time: at, IP: "2001:db8::1", Method: "GET", URI: "/a", Status: 404},
		},
		{
			name: "escaped quote in user agent",
			line: `203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "a \"b\" c"`,
			want: Entry{Time: at, IP: "203.0.113.7", Method: "GET", URI: "/a", UserAgent: `a \"b\" c`, Status: 200},
		},
		{
			name: "forwarded address is ignored by default, because a visitor can forge it",
			line: `10.0.0.1 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "x" "198.51.100.9"`,
			want: Entry{Time: at, IP: "10.0.0.1", Method: "GET", URI: "/a", UserAgent: "x", Status: 200},
		},
		{
			name:    "one proxy takes the last forwarded address, not the forged first one",
			line:    `10.0.0.1 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "x" "1.1.1.1, 198.51.100.9"`,
			proxies: 1,
			want:    Entry{Time: at, IP: "198.51.100.9", Method: "GET", URI: "/a", UserAgent: "x", Status: 200},
		},
		{
			name:    "two proxies",
			line:    `10.0.0.1 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "x" "1.1.1.1, 198.51.100.9, 10.0.0.2"`,
			proxies: 2,
			want:    Entry{Time: at, IP: "198.51.100.9", Method: "GET", URI: "/a", UserAgent: "x", Status: 200},
		},
		{
			name: "cloudflare rfc3339",
			line: `{"ClientIP":"203.0.113.7","ClientRequestHost":"app.test","ClientRequestMethod":"GET","ClientRequestURI":"/a?b","ClientRequestUserAgent":"x","EdgeResponseStatus":403,"EdgeStartTimestamp":"2026-12-19T16:26:23Z"}`,
			want: Entry{Time: at, IP: "203.0.113.7", Host: "app.test", Method: "GET", URI: "/a?b", UserAgent: "x", Status: 403},
		},
		{
			name: "cloudflare unixnano",
			line: `{"ClientIP":"203.0.113.7","ClientRequestMethod":"GET","ClientRequestPath":"/a","EdgeResponseStatus":200,"EdgeStartTimestamp":1797697583000000000}`,
			want: Entry{Time: at, IP: "203.0.113.7", Method: "GET", URI: "/a", Status: 200},
		},
		{
			name: "cloudflare unix",
			line: `{"ClientIP":"203.0.113.7","ClientRequestMethod":"GET","ClientRequestPath":"/a","EdgeResponseStatus":200,"EdgeStartTimestamp":1797697583}`,
			want: Entry{Time: at, IP: "203.0.113.7", Method: "GET", URI: "/a", Status: 200},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, skipped := readAll(t, tt.line+"\n", tt.proxies)
			assert.Zero(t, skipped)
			assert.Equal(t, []Entry{tt.want}, got)
		})
	}
}

func TestReadFileSkipsBadLinesAndKeepsGoing(t *testing.T) {
	good := `203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "x"`
	content := strings.Join([]string{
		"not a log line",
		`203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "\x16\x03\x01" 400 150 "-" "-"`,
		`203.0.113.7 - - [99/Foo/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "x"`,
		`{"ClientIP":`,
		"",
		`203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /` + strings.Repeat("a", maxLineBytes) + ` HTTP/1.1" 414 1 "-" "x"`,
		good, // no trailing newline
	}, "\n")

	got, skipped := readAll(t, content, 0)
	assert.Len(t, got, 1)
	assert.Equal(t, int64(5), skipped)
}

func TestReadFileShortForwardedChainIsSkipped(t *testing.T) {
	line := `10.0.0.1 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "x" "198.51.100.9"`

	got, skipped := readAll(t, line, 2)
	assert.Empty(t, got)
	assert.Equal(t, int64(1), skipped)
}

func TestReadFileGzip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log.1")
	f, err := os.Create(path)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	_, err = gz.Write([]byte(`203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /a HTTP/1.1" 200 1 "-" "x"` + "\n"))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	count := 0
	skipped, err := ReadFile(path, 0, func(Entry) { count++ })
	require.NoError(t, err)
	assert.Zero(t, skipped)
	assert.Equal(t, 1, count)
}
