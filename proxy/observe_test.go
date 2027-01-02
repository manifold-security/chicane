package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestObserveResponse(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			<-release
		case "/ws":
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			line, _ := rw.ReadString('\n')
			_, _ = rw.WriteString("echo " + line)
			_ = rw.Flush()
		default:
			w.Header().Add("Set-Cookie", "sid=abc; HttpOnly")
			w.WriteHeader(http.StatusTeapot)
			_, _ = io.WriteString(w, "body")
		}
	}))
	defer upstream.Close()

	pol := &processor.PolicySubset{Name: "observe-test", Hosts: []string{"127.0.0.1"}}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "observe-test-salt-0123456789abcdef"
	pol.Decoys = []processor.DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "x"}}
	require.NoError(t, pol.Validate())
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, nil, processor.Options{Mode: processor.ModeObserve})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	var mu sync.Mutex
	var seen []string
	u, _ := url.Parse(upstream.URL)
	h, err := NewHandler(router, u, nil, Options{ObserveResponse: func(rc *processor.RequestContext, resp *http.Response, _ int64) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, fmt.Sprintf("%s %s %d %s", rc.Headers["host"], rc.Path, resp.StatusCode, resp.Header.Get("Set-Cookie")))
	}})
	require.NoError(t, err)
	srv := httptest.NewServer(h)
	defer srv.Close()
	defer close(release)

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/thing?x=1", nil)
	req.Host = "app.example.com"
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, "body", string(b))

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err = client.Get(srv.URL + "/stream")
	require.NoError(t, err)
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "data: one\n", line)
	_ = resp.Body.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", addr)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, status, " 101 ")
	for {
		hdr, err := br.ReadString('\n')
		require.NoError(t, err)
		if hdr == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "hi\n")
	line, err = br.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "echo hi\n", line)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 3)
	assert.Equal(t, "app.example.com /thing 418 sid=abc; HttpOnly", seen[0])
	assert.Contains(t, seen[1], "/stream 200")
	assert.Contains(t, seen[2], "/ws 101")
}

func TestObserveResponseBodyLength(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	pol := &processor.PolicySubset{Name: "observe-test", Hosts: []string{"127.0.0.1"}}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "observe-test-salt-0123456789abcdef"
	pol.Decoys = []processor.DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "x"}}
	require.NoError(t, pol.Validate())
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, nil, processor.Options{Mode: processor.ModeObserve})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	got := make(chan int64, 1)
	u, _ := url.Parse(upstream.URL)
	h, err := NewHandler(router, u, nil, Options{ObserveResponse: func(_ *processor.RequestContext, _ *http.Response, n int64) { got <- n }})
	require.NoError(t, err)
	srv := httptest.NewServer(h)
	defer srv.Close()

	for _, size := range []int{100, 200 << 10} {
		body := strings.Repeat("a", size)
		for _, r := range []io.Reader{strings.NewReader(body), io.MultiReader(strings.NewReader(body))} {
			resp, err := http.Post(srv.URL+"/api/things", "application/json", r)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, int64(size), <-got)
		}
	}
}
