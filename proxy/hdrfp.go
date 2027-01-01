package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	maxWireHeaderPeekBytes = 8192
	maxWireHeaderNames     = 64
	maxWireHeaderNameBytes = 64
	maxWireHeaderQueue     = 8
)

var browserUAPattern = regexp.MustCompile(`(?i)\b(?:Chrome|CriOS|Edg|EdgA|Firefox|FxiOS|Safari)/\d+`)

// WireHeaderInfo captures the wire-level HTTP/1.x header fingerprint and spoofed-browser
// mismatch signals observed directly on the accepted socket before Go's net/http canonicalizes
// header maps.
type WireHeaderInfo struct {
	Fingerprint string
	UAMismatch  string
}

type wireHeaderSnapshot struct {
	method string
	proto  string
	names  []string
}

type wireHeaderConn struct {
	net.Conn
	mu     sync.Mutex
	buf    []byte
	inHead bool
	queue  []wireHeaderSnapshot
}

func newWireHeaderConn(c net.Conn) *wireHeaderConn {
	return &wireHeaderConn{
		Conn:   c,
		inHead: true,
	}
}

func (c *wireHeaderConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observeRead(p[:n])
	}
	return n, err
}

func (c *wireHeaderConn) observeRead(chunk []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.inHead {
		return
	}
	rem := maxWireHeaderPeekBytes - len(c.buf)
	if rem <= 0 {
		c.inHead = false
		c.buf = nil
		return
	}
	if len(chunk) > rem {
		chunk = chunk[:rem]
	}
	c.buf = append(c.buf, chunk...)
	endIdx := bytes.Index(c.buf, []byte("\r\n\r\n"))
	if endIdx < 0 {
		return
	}
	snap, ok := parseHTTP1WireHeaderBlock(c.buf[:endIdx])
	if ok {
		if len(c.queue) >= maxWireHeaderQueue {
			c.queue = c.queue[1:]
		}
		c.queue = append(c.queue, snap)
	}
	// Reset after capturing the first request head; keep-alive re-arming happens on pop().
	c.inHead = false
	c.buf = nil
}

func (c *wireHeaderConn) pop() (wireHeaderSnapshot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) == 0 {
		return wireHeaderSnapshot{}, false
	}
	snap := c.queue[0]
	c.queue = c.queue[1:]
	return snap, true
}

func (c *wireHeaderConn) rearm() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) == 0 {
		c.inHead = true
		c.buf = nil
	}
}

func rearmWireHeaderConn(r *http.Request) {
	if r == nil {
		return
	}
	c, _ := r.Context().Value(wireConnCtxKey{}).(net.Conn)
	if wc, ok := c.(*wireHeaderConn); ok {
		wc.rearm()
	}
}

func parseHTTP1WireHeaderBlock(head []byte) (wireHeaderSnapshot, bool) {
	lines := bytes.Split(head, []byte("\r\n"))
	if len(lines) < 2 {
		return wireHeaderSnapshot{}, false
	}
	reqLine := string(lines[0])
	parts := strings.Split(reqLine, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return wireHeaderSnapshot{}, false
	}
	names := make([]string, 0, min(len(lines)-1, maxWireHeaderNames))
	for _, rawLine := range lines[1:] {
		if len(names) >= maxWireHeaderNames {
			break
		}
		colon := bytes.IndexByte(rawLine, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(string(rawLine[:colon]))
		if name == "" {
			continue
		}
		if len(name) > maxWireHeaderNameBytes {
			name = name[:maxWireHeaderNameBytes]
		}
		names = append(names, strings.ToLower(name))
	}
	if len(names) == 0 {
		return wireHeaderSnapshot{}, false
	}
	return wireHeaderSnapshot{
		method: strings.ToLower(parts[0]),
		proto:  parts[2],
		names:  names,
	}, true
}

type wireHeaderListener struct {
	net.Listener
}

// WrapListenerForWireHeaderFP wraps a net.Listener so accepted HTTP/1.x connections record
// raw header wire order without altering any bytes on the wire. Pair with ConnContextWithWireHeaderFP
// on http.Server.ConnContext to surface hf1_* fingerprints and ua_mismatch signals to Handler.
func WrapListenerForWireHeaderFP(ln net.Listener) net.Listener {
	if ln == nil {
		return nil
	}
	return &wireHeaderListener{Listener: ln}
}

func (l *wireHeaderListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newWireHeaderConn(c), nil
}

type wireConnCtxKey struct{}

// ConnContextWithWireHeaderFP attaches the wrapped wireHeaderConn (and raw net.Conn for peer-gone
// checks) onto each connection's context when passed as http.Server.ConnContext.
func ConnContextWithWireHeaderFP(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, wireConnCtxKey{}, c)
}

func rawConnFromContext(ctx context.Context) net.Conn {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(wireConnCtxKey{}).(net.Conn)
	if wc, ok := c.(*wireHeaderConn); ok {
		return wc.Conn
	}
	return c
}

func popWireHeaderInfo(r *http.Request) WireHeaderInfo {
	if r == nil {
		return WireHeaderInfo{}
	}
	c, _ := r.Context().Value(wireConnCtxKey{}).(net.Conn)
	wc, ok := c.(*wireHeaderConn)
	if !ok {
		return WireHeaderInfo{}
	}
	snap, ok := wc.pop()
	if !ok || len(snap.names) == 0 {
		return WireHeaderInfo{}
	}
	return computeWireHeaderInfo(snap, r.Header.Get("User-Agent"))
}

// computeWireHeaderInfo produces a compact HTTP/1.x header-order fingerprint:
//
//	hf1_<method>_<count>_<cookie><referer>_<sha256[:12]>
//
// and checks spoofed-browser UA invariants (skipping proxied requests with Via/Forwarded/XFF and
// WebSocket Upgrade requests so real browsers never trigger false positives).
func computeWireHeaderInfo(snap wireHeaderSnapshot, ua string) WireHeaderInfo {
	if len(snap.names) == 0 {
		return WireHeaderInfo{}
	}
	has := func(target string) bool {
		return slices.Contains(snap.names, target)
	}

	var mBuf strings.Builder
	for i := range len(snap.method) {
		ch := snap.method[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			mBuf.WriteByte(ch)
			if mBuf.Len() == 8 {
				break
			}
		}
	}
	method := mBuf.String()
	if method == "" {
		method = "x"
	}
	flags := [2]byte{'-', '-'}
	if has("cookie") {
		flags[0] = 'c'
	}
	if has("referer") {
		flags[1] = 'r'
	}
	sum := sha256.Sum256([]byte(strings.Join(snap.names, ",")))
	fp := fmt.Sprintf("hf1_%s_%02d_%s_%s", method, min(len(snap.names), 99), string(flags[:]), hex.EncodeToString(sum[:6]))

	var mismatch string
	if ua != "" && browserUAPattern.MatchString(ua) && !has("upgrade") && !has("via") && !has("forwarded") && !has("x-forwarded-for") {
		var reasons []string
		if snap.proto == "HTTP/1.1" && snap.names[0] != "host" {
			reasons = append(reasons, "host_not_first")
		}
		for _, reqHdr := range [][2]string{
			{"accept", "no_accept"},
			{"accept-encoding", "no_accept_encoding"},
			{"accept-language", "no_accept_language"},
		} {
			if !has(reqHdr[0]) {
				reasons = append(reasons, reqHdr[1])
			}
		}
		mismatch = strings.Join(reasons, ",")
	}

	return WireHeaderInfo{
		Fingerprint: fp,
		UAMismatch:  mismatch,
	}
}
