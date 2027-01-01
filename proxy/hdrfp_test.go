package proxy

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWireHeaderFingerprintAndBrowserUAMismatch(t *testing.T) {
	t.Run("detects spoofed Chrome UA with host_not_first and missing browser headers", func(t *testing.T) {
		raw := "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36\r\nHost: example.test\r\n\r\n"
		snap, ok := parseHTTP1WireHeaderBlock([]byte(raw[:len(raw)-4]))
		require.True(t, ok)
		info := computeWireHeaderInfo(snap, "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36")
		assert.Contains(t, info.Fingerprint, "hf1_get_02_--_")
		assert.Contains(t, info.UAMismatch, "host_not_first")
		assert.Contains(t, info.UAMismatch, "no_accept")
		assert.Contains(t, info.UAMismatch, "no_accept_encoding")
		assert.Contains(t, info.UAMismatch, "no_accept_language")
	})

	t.Run("real Chrome HTTP/1.1 header set produces zero mismatch and skips proxied requests", func(t *testing.T) {
		raw := "GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36\r\nAccept: text/html\r\nAccept-Encoding: gzip, deflate\r\nAccept-Language: en-US\r\nCookie: sid=1\r\n\r\n"
		snap, ok := parseHTTP1WireHeaderBlock([]byte(raw[:len(raw)-4]))
		require.True(t, ok)
		info := computeWireHeaderInfo(snap, "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36")
		assert.Contains(t, info.Fingerprint, "hf1_get_06_c-_")
		assert.Empty(t, info.UAMismatch)

		rawProxied := "GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0\r\nHost: example.test\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n"
		snapP, okP := parseHTTP1WireHeaderBlock([]byte(rawProxied[:len(rawProxied)-4]))
		require.True(t, okP)
		infoP := computeWireHeaderInfo(snapP, "Mozilla/5.0 Chrome/131.0.0.0")
		assert.Empty(t, infoP.UAMismatch)
	})

	t.Run("wrapped listener captures wire order on real TCP server across keep-alive requests", func(t *testing.T) {
		baseLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		wrappedLn := WrapListenerForWireHeaderFP(baseLn)

		got := make(chan WireHeaderInfo, 2)
		srv := &http.Server{
			ConnContext: ConnContextWithWireHeaderFP,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer rearmWireHeaderConn(r)
				got <- popWireHeaderInfo(r)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}),
		}
		go func() { _ = srv.Serve(wrappedLn) }()
		defer func() { _ = srv.Close() }()

		conn, err := net.Dial("tcp", wrappedLn.Addr().String())
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		br := bufio.NewReader(conn)
		_, err = fmt.Fprintf(conn, "GET /one HTTP/1.1\r\nUser-Agent: Mozilla/5.0 Firefox/132.0\r\nHost: %s\r\n\r\n", wrappedLn.Addr().String())
		require.NoError(t, err)
		resp1, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		_ = resp1.Body.Close()

		info1 := <-got
		assert.Contains(t, info1.Fingerprint, "hf1_get_02_--_")
		assert.Contains(t, info1.UAMismatch, "host_not_first")

		_, err = fmt.Fprintf(conn, "GET /two HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 Firefox/132.0\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nAccept-Language: en\r\n\r\n", wrappedLn.Addr().String())
		require.NoError(t, err)
		resp2, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		_ = resp2.Body.Close()

		info2 := <-got
		assert.Contains(t, info2.Fingerprint, "hf1_get_05_--_")
		assert.Empty(t, info2.UAMismatch)
	})
}
