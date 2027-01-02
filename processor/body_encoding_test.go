package processor

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func packBody(s string, codings ...bodyCoding) []byte {
	return (&encodedBody{codings: codings}).encode([]byte(s))
}

func TestDecodeRequestBody(t *testing.T) {
	t.Parallel()
	const doc = "role=admin"
	gz := packBody(doc, codingGzip)
	for _, tc := range []struct {
		enc  string
		body []byte
	}{
		{"gzip", gz},
		{" GZIP ", gz},
		{"x-gzip", gz},
		{"identity, gzip", gz},
		{"gzip, unknown", gz},
		{"deflate", packBody(doc, codingZlib)},
		{"deflate", packBody(doc, codingFlate)},
		{"gzip, deflate", packBody(doc, codingGzip, codingZlib)},
		{"gzip", gz[:len(gz)-8]},
		{"gzip", append(bytes.Clone(gz), "trailing"...)},
	} {
		got, enc, big := decodeRequestBody(tc.enc, nil, tc.body)
		require.NotNil(t, enc, tc.enc)
		assert.False(t, big)
		assert.Equal(t, doc, string(got), tc.enc)
		again, _, _ := decodeRequestBody(tc.enc, nil, enc.encode(got))
		assert.Equal(t, doc, string(again), tc.enc)
	}
	_, enc, _ := decodeRequestBody("gzip", nil, gz)
	assert.False(t, enc.damaged)
	_, enc, _ = decodeRequestBody("deflate", nil, append(packBody(doc, codingZlib), 'x'))
	require.NotNil(t, enc)
	assert.True(t, enc.damaged)
	got, enc, _ := decodeRequestBody("gzip", nil, packBody("", codingGzip))
	assert.NotNil(t, enc)
	assert.Empty(t, got)
	for _, lines := range [][]string{{"gzip", "identity"}, {"gzip", "gzip"}, {"gzip", ""}} {
		got, _, _ := decodeRequestBody(lines[1], lines, gz)
		assert.Equal(t, doc, string(got), lines)
	}
	for _, tc := range []struct{ enc, body string }{
		{"", string(gz)}, {"identity", doc}, {"br", string(gz)}, {"gzip", doc}, {"gzip", ""}, {"deflate", doc}, {"deflate", `{"role":"admin"}`},
	} {
		_, enc, big := decodeRequestBody(tc.enc, nil, []byte(tc.body))
		assert.Nil(t, enc, tc.enc)
		assert.False(t, big)
	}
	for _, c := range []bodyCoding{codingGzip, codingZlib, codingFlate} {
		name := "deflate"
		if c == codingGzip {
			name = "gzip"
		}
		got, _, big := decodeRequestBody(name, nil, packBody(strings.Repeat("a", maxInspectBodyBytes), c))
		assert.Len(t, got, maxInspectBodyBytes)
		assert.False(t, big)
		_, _, big = decodeRequestBody(name, nil, packBody(strings.Repeat("a", maxInspectBodyBytes+1), c))
		assert.True(t, big)
	}
	_, _, big := decodeRequestBody(strings.Repeat("gzip,", maxBodyCodings+1), nil, gz)
	assert.True(t, big)
}

func TestInspectionSeesCompressedAndTolerantBodies(t *testing.T) {
	t.Parallel()
	pol := loadPolicyFromTempYAML(t, t.TempDir(), `
name: body-encoding
hosts: ["portal.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - {method: POST, path: /api/account, action: account_update, require_form_render: false}
    - {method: POST, path: /api/hook, action: hook, require_form_render: false}
    - {method: POST, path: /graphql, action: graphql_write, graphql_mutations_only: true, require_form_render: false}
rules:
  - id: role-change
    action: shadow
    when: 'path == "/api/account" && bodyField(body_fields, "role") == "admin"'
`)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
	t.Cleanup(func() { _ = srv.Close() })

	n := 0
	send := func(path, ct, enc string, body []byte) (*RequestContext, HTTPDecision) {
		n++
		h := map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   fmt.Sprintf("sid=session-%08d", n),
			"content-type":             ct,
			"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			"x-envoy-external-address": fmt.Sprintf("198.51.%d.%d", n/200, n%200+1),
		}
		if enc != "" {
			h["content-encoding"] = enc
		}
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, path, h, false)
		require.True(t, dec.BufferBody)
		return rc, srv.EvaluateHTTPBody(rc, body, false)
	}
	const (
		js    = "application/json"
		form  = "application/x-www-form-urlencoded"
		multi = "multipart/form-data; boundary=b"
	)
	part := func(k, v string) []byte {
		return []byte("--b\r\nContent-Disposition: form-data; name=\"" + k + "\"\r\n\r\n" + v + "\r\n--b--\r\n")
	}

	// Body rules.
	rc, res := send("/api/account", js, "gzip", packBody(`{"role":"admin"}`, codingGzip))
	assert.Equal(t, "role-change", rc.MatchedCELRuleID)
	assert.Equal(t, HTTPActionImmediate, res.Action)
	rc, _ = send("/api/account", js, "deflate", packBody("\uFEFF"+`{"role":"admin"}`, codingZlib))
	assert.Equal(t, "role-change", rc.MatchedCELRuleID)
	_, res = send("/api/account", js, "gzip", packBody(`{"role":"member"}`, codingGzip))
	assert.Equal(t, HTTPActionContinue, res.Action)
	rc, _ = send("/api/account", js, "gzip", []byte(`{"role":"admin"}`))
	assert.Equal(t, "role-change", rc.MatchedCELRuleID, "a plain body labeled gzip is still read")
	rc, _ = send("/api/account", form, "deflate", []byte("role=admin"))
	assert.Equal(t, "role-change", rc.MatchedCELRuleID)
	rc, res = send("/api/account", form, "gzip", packBody("role=member", codingGzip))
	assert.Equal(t, HTTPActionContinue, res.Action)
	assert.Empty(t, rc.bodyReadings)

	// Limits apply to the decoded body.
	_, res = send("/api/account", js, "gzip", packBody(`{"p":"`+strings.Repeat("a", maxInspectBodyBytes)+`"}`, codingGzip))
	require.Equal(t, HTTPActionImmediate, res.Action)
	assert.Equal(t, http.StatusRequestEntityTooLarge, res.Immediate.StatusCode)
	_, res = send("/api/account", js, "gzip", packBody(`{"a":1,"a":2}`, codingGzip))
	require.Equal(t, HTTPActionImmediate, res.Action)
	assert.Equal(t, http.StatusUnprocessableEntity, res.Immediate.StatusCode)

	rc, res = send("/graphql", js, "gzip", packBody(`{"query":"{ viewer }"}`, codingGzip))
	assert.Equal(t, HTTPActionContinue, res.Action)
	assert.False(t, rc.IsProtected)

	type variant struct {
		ct, enc string
		body    []byte
	}
	variants := func(k, v, extra string) map[string]variant {
		doc := `{"` + k + `":"` + v + `"` + extra + `}`
		return map[string]variant{
			"plain":    {js, "", []byte(doc)},
			"gzip":     {js, "gzip", packBody(doc, codingGzip)},
			"bom":      {js, "", []byte("\uFEFF" + doc)},
			"utf16":    {js, "", wideEncode(doc, binary.LittleEndian, 2, true)},
			"nan":      {js, "", []byte(strings.TrimSuffix(doc, "}") + `,"x":NaN}`)},
			"trailing": {js, "", []byte(doc + " x")},
			"as form":  {form, "", []byte(doc)},
		}
	}

	const imds = "http://169.254.169.254/latest/meta-data/"
	ssrf := variants("url", imds, "")
	ssrf["bad form"] = variant{form, "", []byte("x=%zz&url=" + imds)}
	ssrf["after observed"] = variant{form, "", []byte(`{"url":"` + imds + `","q":"&c=https://dev.ngrok.io/hook&"}`)}
	for name, v := range ssrf {
		rc, res := send("/api/hook", v.ct, v.enc, v.body)
		assert.True(t, rc.SSRFSuspicious, name)
		assert.False(t, rc.SSRFObserveOnly, name)
		assert.Equal(t, HTTPActionImmediate, res.Action, name)
	}
	for name, v := range variants("url", "https://example.com/hook", "") {
		rc, res := send("/api/hook", v.ct, v.enc, v.body)
		assert.False(t, rc.SSRFSuspicious, name)
		assert.Equal(t, HTTPActionContinue, res.Action, name)
	}
	// Only body rules read multipart fields and forms guessed under another content type.
	rc, _ = send("/api/hook", multi, "", part("url", imds))
	assert.False(t, rc.SSRFSuspicious)
	rc, _ = send("/api/hook", "text/plain", "", []byte("url="+imds))
	assert.False(t, rc.SSRFSuspicious)

	for name, v := range variants("filename", "shell.php", `,"content":"ok"`) {
		rc, _ := send("/api/hook", v.ct, v.enc, v.body)
		assert.True(t, rc.UploadSuspicious, name)
		assert.False(t, rc.UploadObserveOnly, name)
	}
	for name, v := range variants("cmd", "echo OSPROBE_7731", "") {
		rc, _ := send("/api/hook", v.ct, v.enc, v.body)
		assert.Equal(t, "webshell_os_probe", rc.UploadReason, name)
		assert.False(t, rc.UploadObserveOnly, name)
	}
	rc, _ = send("/api/hook", "text/plain", "", []byte("\uFEFF"+`{"filename":"shell.php","content":"ok"}`))
	assert.False(t, rc.UploadSuspicious, "text/plain stays outside the upload check")

	for name, v := range variants("f", "../../../../etc/passwd", "") {
		rc, _ := send("/api/hook", v.ct, v.enc, v.body)
		assert.Equal(t, 1, rc.WebAttackClassCount, name)
	}
	for name, v := range variants("email", "probe@example.invalid", "") {
		rc, _ := send("/api/hook", v.ct, v.enc, v.body)
		assert.Equal(t, 1, rc.SyntheticFormEmailCount, name)
	}
}

func TestOtherReadingKeepsMultipartEmailCheck(t *testing.T) {
	t.Parallel()
	pol := loadPolicyFromTempYAML(t, t.TempDir(), `
name: mixed-types
hosts: ["portal.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - {method: POST, path: /api/hook, action: hook, require_form_render: false}
`)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
	t.Cleanup(func() { _ = srv.Close() })
	const multi = "multipart/form-data; boundary=b"
	rc, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/hook", map[string]string{
		":authority": "portal.example.test", "cookie": "sid=session-mixed-1", "content-type": multi,
		"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "x-envoy-external-address": "203.0.113.9",
	}, false, HTTPRequestOptions{RepeatedHeaderLines: map[string][]string{"content-type": {formMediaType, multi}}})
	srv.EvaluateHTTPBody(rc, []byte("--b\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nprobe@example.invalid\r\n--b--\r\n"), false)
	require.NotEmpty(t, rc.detectorReadings)
	assert.Equal(t, 1, rc.SyntheticFormEmailCount)
}
