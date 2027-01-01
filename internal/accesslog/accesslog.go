// Package accesslog reads web server access logs into plain request records, so callers work
// with visitors and requests instead of log formats.
package accesslog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxLineBytes = 1 << 20
	clfTime      = "02/Jan/2006:15:04:05 -0700"

	// Cloudflare writes Unix timestamps in seconds or nanoseconds. Seconds stay below this
	// value for the next 30,000 years.
	minUnixNano = int64(1e12)
)

var (
	gzipMagic = []byte{0x1f, 0x8b}

	// 203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /a?b HTTP/1.1" 200 512 "https://ref" "UA" "XFF"
	// The last field is in nginx's stock "main" format. Apache's "common" format ends after the size.
	combinedLine = regexp.MustCompile(
		`^(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (?:\d+|-)` +
			`(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"(?: "((?:[^"\\]|\\.)*)")?)?`)

	requestLine = regexp.MustCompile(`^([A-Z][A-Z-]*) (\S.*) HTTP/[0-9.]+$`)

	errUnreadable = errors.New("unreadable log line")
)

// Entry is one request from an access log.
type Entry struct {
	Time      time.Time
	IP        string
	Host      string
	Method    string
	URI       string
	UserAgent string
	Status    int
}

// ReadFile calls visit for every request in an nginx or Apache access log, or a Cloudflare Logpush
// file, plain or gzipped. It returns how many lines it could not read.
//
// proxies is the number of trusted proxies in front of the server that wrote the log. Above 0, the
// visitor address comes from the X-Forwarded-For field:
//
//	visitor ─▶ CDN ─▶ load balancer ─▶ nginx    proxies=2
//	X-Forwarded-For: "visitor, CDN"             take the 2nd entry from the right
func ReadFile(path string, proxies int, visit func(Entry)) (int64, error) {
	f, err := os.Open(path) // #nosec G304 -- explicit operator CLI access log input
	if err != nil {
		return 0, fmt.Errorf("open access log: %w", err)
	}
	defer func() { _ = f.Close() }()

	src := bufio.NewReaderSize(f, maxLineBytes)
	if head, _ := src.Peek(len(gzipMagic)); bytes.Equal(head, gzipMagic) {
		gz, gzErr := gzip.NewReader(src)
		if gzErr != nil {
			return 0, fmt.Errorf("open gzip access log %q: %w", path, gzErr)
		}
		defer func() { _ = gz.Close() }()
		src = bufio.NewReaderSize(gz, maxLineBytes)
	}

	var skipped int64
	for {
		line, readErr := readLine(src)
		if text := strings.TrimSpace(string(line)); text != "" {
			entry, parseErr := parseLine(text, proxies)
			if parseErr != nil {
				skipped++
			} else {
				visit(entry)
			}
		}

		if errors.Is(readErr, bufio.ErrBufferFull) {
			skipped++
			continue
		}
		if errors.Is(readErr, io.EOF) {
			return skipped, nil
		}
		if readErr != nil {
			return skipped, fmt.Errorf("read access log %q: %w", path, readErr)
		}
	}
}

// readLine returns the next line. It drops a line over maxLineBytes and reports ErrBufferFull, so
// one oversized request can't stop the whole file from being read.
func readLine(src *bufio.Reader) ([]byte, error) {
	line, err := src.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return line, err
	}

	for errors.Is(err, bufio.ErrBufferFull) {
		_, err = src.ReadSlice('\n')
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return nil, bufio.ErrBufferFull
}

func parseLine(line string, proxies int) (Entry, error) {
	if strings.HasPrefix(line, "{") {
		return parseCloudflare(line)
	}
	return parseCombined(line, proxies)
}

func parseCombined(line string, proxies int) (Entry, error) {
	m := combinedLine.FindStringSubmatch(line)
	if m == nil {
		return Entry{}, errUnreadable
	}
	remote, when, request, status, userAgent, forwarded := m[1], m[2], m[3], m[4], m[5], m[6]

	req := requestLine.FindStringSubmatch(request)
	if req == nil {
		return Entry{}, errUnreadable
	}
	at, err := time.Parse(clfTime, when)
	if err != nil {
		return Entry{}, errUnreadable
	}
	ip, err := visitorIP(remote, forwarded, proxies)
	if err != nil {
		return Entry{}, err
	}
	code, err := strconv.Atoi(status)
	if err != nil {
		return Entry{}, errUnreadable
	}

	return Entry{
		Time:      at.UTC(),
		IP:        ip,
		Method:    req[1],
		URI:       req[2],
		UserAgent: dashIsEmpty(userAgent),
		Status:    code,
	}, nil
}

// visitorIP picks the address of the visitor. A request without X-Forwarded-For reached the server
// directly, so its peer address is the visitor.
func visitorIP(remote, forwarded string, proxies int) (string, error) {
	forwarded = dashIsEmpty(forwarded)
	if proxies <= 0 || forwarded == "" {
		return cleanIP(remote)
	}

	hops := strings.Split(forwarded, ",")
	if len(hops) < proxies {
		return "", errUnreadable
	}
	return cleanIP(hops[len(hops)-proxies])
}

func cleanIP(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String(), nil
	}
	if addrPort, err := netip.ParseAddrPort(raw); err == nil {
		return addrPort.Addr().Unmap().String(), nil
	}
	return "", errUnreadable
}

func dashIsEmpty(field string) string {
	if field == "-" {
		return ""
	}
	return field
}

// cloudflareRecord holds the Logpush http_requests fields this package needs.
type cloudflareRecord struct {
	ClientIP               string
	ClientRequestHost      string
	ClientRequestMethod    string
	ClientRequestURI       string
	ClientRequestPath      string
	ClientRequestUserAgent string
	EdgeResponseStatus     int
	EdgeStartTimestamp     json.RawMessage
}

func parseCloudflare(line string) (Entry, error) {
	var rec cloudflareRecord
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return Entry{}, errUnreadable
	}

	uri := rec.ClientRequestURI
	if uri == "" {
		uri = rec.ClientRequestPath
	}
	at, timeErr := cloudflareTime(rec.EdgeStartTimestamp)
	ip, ipErr := cleanIP(rec.ClientIP)
	if timeErr != nil || ipErr != nil || uri == "" || rec.ClientRequestMethod == "" {
		return Entry{}, errUnreadable
	}

	return Entry{
		Time:      at,
		IP:        ip,
		Host:      rec.ClientRequestHost,
		Method:    strings.ToUpper(rec.ClientRequestMethod),
		URI:       uri,
		UserAgent: rec.ClientRequestUserAgent,
		Status:    rec.EdgeResponseStatus,
	}, nil
}

// cloudflareTime reads the three Logpush timestamp formats: rfc3339, unix and unixnano.
func cloudflareTime(raw json.RawMessage) (time.Time, error) {
	text := strings.Trim(string(raw), `"`)
	if at, err := time.Parse(time.RFC3339Nano, text); err == nil {
		return at.UTC(), nil
	}

	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, errUnreadable
	}
	if n >= minUnixNano {
		return time.Unix(0, n).UTC(), nil
	}
	return time.Unix(n, 0).UTC(), nil
}
