package guardapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	scriptUA  = "python-requests/2.31"
)

func logLine(ip, clock, request string, status int, userAgent string) string {
	return fmt.Sprintf("%s - - [19/Dec/2026:%s +0000] \"%s HTTP/1.1\" %d 512 \"-\" \"%s\"\n", ip, clock, request, status, userAgent)
}

func writeLog(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600))
	return path
}

func runCheckLog(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, Run(append([]string{"check-log"}, args...), &out, Options{}))
	return out.String()
}

func checkLogReport(t *testing.T, args ...string) logReport {
	t.Helper()
	var rep logReport
	require.NoError(t, json.Unmarshal([]byte(runCheckLog(t, append(args, "--json")...)), &rep))
	return rep
}

func TestCheckLogFollowsVisitor(t *testing.T) {
	path := writeLog(t,
		logLine("203.0.113.7", "16:20:00", "GET /", 200, scriptUA),
		logLine("203.0.113.7", "16:20:01", "GET /.env", 404, scriptUA),
		// Same address, other user agent: somebody else behind the same router.
		logLine("203.0.113.7", "16:20:02", "GET /pricing", 200, browserUA),
		logLine("203.0.113.7", "16:20:03", "POST /login", 401, scriptUA),
		logLine("203.0.113.7", "16:20:04", "POST /api/users?token=secret", 201, scriptUA),
	)

	rep := checkLogReport(t, path)
	assert.EqualValues(t, 5, rep.Requests)
	assert.Equal(t, 2, rep.Visitors)
	require.Len(t, rep.Caught, 1)

	v := rep.Caught[0]
	assert.Equal(t, scriptUA, v.UserAgent)
	assert.EqualValues(t, 4, v.Requests)
	assert.EqualValues(t, 1, v.DecoyHits)
	assert.EqualValues(t, 2, v.After)
	assert.EqualValues(t, 2, v.Writes)
	assert.EqualValues(t, 1, v.WritesAnsw2xx)

	paths := make([]string, 0, len(v.Steps))
	for _, s := range v.Steps {
		paths = append(paths, s.Path)
	}
	assert.Equal(t, []string{"/.env", "/login", "/api/users"}, paths, "starts at the decoy and drops query strings")
}

// A day of log replays in seconds. Nothing that depends on speed may count against a visitor.
func TestCheckLogIgnoresBursts(t *testing.T) {
	const rounds = 400
	lines := make([]string, 0, 2*rounds)
	for i := range rounds {
		lines = append(lines,
			logLine("198.51.100.4", "16:20:00", fmt.Sprintf("GET /missing-%d", i), 404, browserUA),
			logLine("198.51.100.4", "16:20:00", "POST /login", 401, browserUA),
		)
	}

	rep := checkLogReport(t, writeLog(t, lines...))
	assert.EqualValues(t, 2*rounds, rep.Requests)
	assert.Empty(t, rep.Caught)
}

func TestCheckLogSkipsServedDecoys(t *testing.T) {
	const export = "/api/v2/internal/export"
	path := writeLog(t,
		logLine("198.51.100.4", "16:20:00", "GET "+export, 200, browserUA),
		logLine("198.51.100.5", "16:20:01", "GET "+export, 404, browserUA),
		logLine("203.0.113.7", "16:20:02", "GET /.env", 200, scriptUA),
	)

	rep := checkLogReport(t, path)
	require.Len(t, rep.Caught, 1, "the site serves the export path, so only the dot file counts")
	assert.Equal(t, "203.0.113.7", rep.Caught[0].IP)

	out := runCheckLog(t, path, "--no-ui")
	assert.Contains(t, out, "Check /.env: your server answered it with a 2xx 1 time.")
	assert.Contains(t, out, "Not counted, because your server answers them and real users may open them: "+export+".")
}

// Cloudflare files are not in time order.
func TestCheckLogCloudflareOrder(t *testing.T) {
	entry := func(clock, method, uri string, status int) string {
		return fmt.Sprintf(`{"ClientIP":"203.0.113.7","ClientRequestHost":"shop.test","ClientRequestMethod":%q,"ClientRequestURI":%q,"ClientRequestUserAgent":%q,"EdgeResponseStatus":%d,"EdgeStartTimestamp":"2026-12-19T%sZ"}`+"\n",
			method, uri, scriptUA, status, clock)
	}
	path := writeLog(t,
		entry("16:20:09", "DELETE", "/api/users/1", 204),
		entry("16:20:05", "GET", "/.git/config", 404),
		entry("16:20:01", "POST", "/before", 200),
	)

	rep := checkLogReport(t, path)
	require.Len(t, rep.Caught, 1)
	v := rep.Caught[0]
	assert.EqualValues(t, 1, v.After, "the request before the decoy is not what they did next")
	require.Len(t, v.Steps, 2)
	assert.Equal(t, "/.git/config", v.Steps[0].Path)
	assert.Equal(t, "/api/users/1", v.Steps[1].Path)
}

func TestCheckLogStripsEscapes(t *testing.T) {
	path := writeLog(t,
		logLine("203.0.113.7", "16:20:00", "GET /.env", 404, "evil\x1b[2J\u202e"),
		logLine("203.0.113.7", "16:20:01", "GET /\x1b]0;owned\a", 404, "evil\x1b[2J\u202e"),
	)

	out := runCheckLog(t, path, "--no-ui")
	assert.Contains(t, out, "evil?[2J?")
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "\a")
	assert.NotContains(t, out, "\u202e")
}

// The README picture shows this report. Redraw docs/assets/check-log.svg if the numbers change.
func TestCheckLogSample(t *testing.T) {
	out := runCheckLog(t, "../docs/samples/access.log", "--no-ui")
	assert.Contains(t, out, "505 requests from 102 visitors")
	assert.Contains(t, out, "4 visitors asked for a decoy.\n3 of them kept going: 30 more requests, 5 attempts to change data, 3 answered with a 2xx.")
}

func TestCheckLogErrors(t *testing.T) {
	good := writeLog(t, logLine("203.0.113.7", "16:20:00", "GET /.env", 404, scriptUA))
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"not a log", []string{writeLog(t, "hello\n")}, "found no requests"},
		{"missing file", []string{filepath.Join(t.TempDir(), "none.log")}, "none.log"},
		{"fake site policy", []string{good, "--policy", "../policies/decoy_subdomain_example.yaml"}, "answers every path"},
		{"public dashboard", []string{good, "--admin", "0.0.0.0:0"}, "not a loopback address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Run(append([]string{"check-log"}, tt.args...), &bytes.Buffer{}, Options{})
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestLogDashboard(t *testing.T) {
	path := writeLog(t,
		logLine("203.0.113.7", "16:20:00", "GET /.env", 404, scriptUA),
		logLine("203.0.113.7", "16:20:01", "POST /login", 401, scriptUA),
		logLine("203.0.113.7", "16:20:02", "GET /.git/config", 404, browserUA),
	)
	rep := checkLogReport(t, path)
	handler, err := newLogDashboard(&rep)
	require.NoError(t, err)

	get := func(target, host, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	assert.Equal(t, http.StatusOK, get("/ui", "127.0.0.1:9090", "").Code)
	assert.Equal(t, http.StatusForbidden, get("/_extproc/activity", "evil.test", "").Code, "DNS rebinding")
	assert.Equal(t, http.StatusForbidden, get("/_extproc/activity", "127.0.0.1:9090", "https://evil.test").Code)

	rec := get("/_extproc/activity", "127.0.0.1:9090", "")
	require.Equal(t, http.StatusOK, rec.Code)
	var got logActivity
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, "2 visitors asked for a decoy.", got.Log.Headline)
	require.Len(t, got.Sessions, 2)
	assert.Equal(t, "203.0.113.7", got.Sessions[0].Session)
	assert.Equal(t, scriptUA, got.Sessions[0].UserAgent)
	assert.Equal(t, "203.0.113.7 (2)", got.Sessions[1].Session)
	assert.Equal(t, []processor.VisitorStep{processor.StepSecrets, processor.StepOriginWrite}, got.Sessions[0].Steps)
	require.Len(t, got.Events, 3)
	assert.Equal(t, "decoy", got.Events[0].Category)
	assert.Equal(t, "origin_pass", got.Events[1].Category)
	assert.Equal(t, http.StatusUnauthorized, got.Events[1].Status)
}
