package processor

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func wideEncode(s string, order binary.AppendByteOrder, width int, bom bool) []byte {
	var out []byte
	if bom {
		s = "\uFEFF" + s
	}
	if width == 4 {
		for _, r := range s {
			out = order.AppendUint32(out, uint32(r))
		}
		return out
	}
	for _, u := range utf16.Encode([]rune(s)) {
		out = order.AppendUint16(out, u)
	}
	return out
}

func multipartBody(t *testing.T, name, value string) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	require.NoError(t, w.WriteField(name, value))
	f, err := w.CreateFormFile("upload", "a.txt")
	require.NoError(t, err)
	_, _ = f.Write([]byte("hello"))
	require.NoError(t, w.Close())
	return w.FormDataContentType(), buf.Bytes()
}

func TestBodyRulesReadTolerantEncodings(t *testing.T) {
	t.Parallel()
	pol := loadPolicyFromTempYAML(t, t.TempDir(), `
name: body-readings
hosts: ["portal.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/account
      action: account_update
      require_form_render: false
    - method: POST
      path: /graphql
      action: graphql_write
      graphql_mutations_only: true
      require_form_render: false
rules:
  - id: role-change
    action: shadow
    when: 'path == "/api/account" && (bodyField(body_fields, "role") == "admin" || bodyField(body_fields, "user.role") == "admin")'
  - id: needs-token
    action: observe
    when: 'path == "/api/account" && !hasBodyField(body_fields, "token")'
  - id: gql-admin
    action: shadow
    when: 'path == "/graphql" && bodyField(body_fields, "query").contains("makeAdmin")'
`)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
	t.Cleanup(func() { _ = srv.Close() })

	n := 0
	send := func(path, ct string, body []byte) (string, HTTPDecision) {
		n++
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, path, map[string]string{
			":authority":               "portal.example.test",
			"cookie":                   fmt.Sprintf("sid=session-%08d", n),
			"content-type":             ct,
			"x-envoy-external-address": fmt.Sprintf("198.51.%d.%d", n/200, n%200+1),
		}, false)
		require.Equal(t, HTTPActionContinue, dec.Action)
		require.True(t, dec.BufferBody)
		res := srv.EvaluateHTTPBody(rc, body, false)
		return rc.MatchedCELRuleID, res
	}

	const (
		js   = "application/json"
		form = "application/x-www-form-urlencoded"
	)
	doc := func(role string) string { return `{"token":"t","role":"` + role + `"}` }
	with := func(role, extra string) string { return `{"token":"t","role":"` + role + `",` + extra + `}` }
	many := func(role string) string {
		var b strings.Builder
		for i := range maxInspectJSONKeys + 5 {
			fmt.Fprintf(&b, `"k%d":1,`, i)
		}
		return "\uFEFF" + with(role, strings.TrimSuffix(b.String(), ","))
	}
	variants := map[string]func(role string) (string, []byte){
		"plain":         func(r string) (string, []byte) { return js, []byte(doc(r)) },
		"utf8 bom":      func(r string) (string, []byte) { return js, []byte("\uFEFF" + doc(r)) },
		"utf16le bom":   func(r string) (string, []byte) { return js, wideEncode(doc(r), binary.LittleEndian, 2, true) },
		"utf16be bom":   func(r string) (string, []byte) { return js, wideEncode(doc(r), binary.BigEndian, 2, true) },
		"utf16le":       func(r string) (string, []byte) { return js, wideEncode(" "+doc(r), binary.LittleEndian, 2, false) },
		"utf16be":       func(r string) (string, []byte) { return js, wideEncode(doc(r), binary.BigEndian, 2, false) },
		"utf32le bom":   func(r string) (string, []byte) { return js, wideEncode(doc(r), binary.LittleEndian, 4, true) },
		"utf32be bom":   func(r string) (string, []byte) { return js, wideEncode(doc(r), binary.BigEndian, 4, true) },
		"utf32le":       func(r string) (string, []byte) { return js, wideEncode(doc(r), binary.LittleEndian, 4, false) },
		"utf32be":       func(r string) (string, []byte) { return js, wideEncode(doc(r), binary.BigEndian, 4, false) },
		"nan":           func(r string) (string, []byte) { return js, []byte(with(r, `"x":NaN`)) },
		"infinity":      func(r string) (string, []byte) { return js, []byte(with(r, `"x":[Infinity,-Infinity]`)) },
		"control char":  func(r string) (string, []byte) { return js, []byte(with(r, "\"x\":\"a\tb\"")) },
		"trailing data": func(r string) (string, []byte) { return js, []byte(doc(r) + " x") },
		"nested deep": func(r string) (string, []byte) {
			return js, []byte(with(r, `"x":NaN,"d":`+strings.Repeat("[", 100)+strings.Repeat("]", 100)))
		},
		"many keys": func(r string) (string, []byte) { return js, []byte(many(r)) },
		"dup first": func(r string) (string, []byte) {
			return js, []byte(`{"x":NaN,"token":"t","role":"` + r + `","role":"guest"}`)
		},
		"dup last": func(r string) (string, []byte) {
			return js, []byte(`{"x":NaN,"role":"guest","token":"t","role":"` + r + `"}`)
		},
		"strict dup first": func(r string) (string, []byte) { return js, []byte(with(r, `"role":"guest"`)) },
		"strict dup last":  func(r string) (string, []byte) { return js, []byte(`{"role":"guest","token":"t","role":"` + r + `"}`) },
		"strict many keys": func(r string) (string, []byte) { return js, []byte(strings.TrimPrefix(many(r), "\uFEFF")) },
		"json as form":     func(r string) (string, []byte) { return form, []byte(doc(r)) },
		"form as text":     func(r string) (string, []byte) { return "text/plain", []byte("token=t&role=" + r) },
		"form as json":     func(r string) (string, []byte) { return js, []byte("token=t&r%6Fle=" + r) },
		"form untyped":     func(r string) (string, []byte) { return "", []byte("token=t&role=" + r) },
		"form repeated":    func(r string) (string, []byte) { return "text/plain", []byte("token=t&role=guest&role=" + r) },
		"form bad esc":     func(r string) (string, []byte) { return "text/plain", []byte("token=t&x=%zz&role=" + r) },
		"multipart":        func(r string) (string, []byte) { return multipartBody(t, "role", r) },
	}
	for name, build := range variants {
		ct, body := build("admin")
		id, res := send("/api/account", ct, body)
		assert.Equal(t, "role-change", id, name)
		assert.Equal(t, HTTPActionImmediate, res.Action, name)

		ct, body = build("member")
		id, res = send("/api/account", ct, body)
		assert.NotEqual(t, "role-change", id, name)
		if !strings.HasPrefix(name, "strict") {
			assert.Equal(t, HTTPActionContinue, res.Action, name)
		}
	}

	// A recovered document stands in for the empty parse, so a rule on a missing field sees it.
	id, _ := send("/api/account", js, []byte("\uFEFF"+doc("member")))
	assert.Empty(t, id)
	// Ordinary JSON that contains '=' gets no second reading.
	for _, ct := range []string{js, "text/plain"} {
		id, _ = send("/api/account", ct, []byte(`{"token":"t","next":"/a?b=c"}`))
		assert.Empty(t, id, ct)
	}
	id, _ = send("/api/account", "multipart/form-data; boundary=b", []byte("--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\nt\r\n--b--\r\n"))
	assert.Empty(t, id)
	id, _ = send("/api/account", "multipart/form-data; boundary=b", []byte("--b\r\nContent-Disposition: form-data; name=\"role\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=61dmin\r\n--b--\r\n"))
	assert.Equal(t, "role-change", id)
	id, _ = send("/api/account", js, []byte(`{"user":{"role":"admin"},"x":NaN}`))
	assert.Equal(t, "role-change", id)

	id, res := send("/graphql", form, []byte(`{"query":"mutation { makeAdmin }","x":"&query={viewer}"}`))
	assert.Equal(t, "gql-admin", id)
	assert.Equal(t, HTTPActionImmediate, res.Action)
	_, res = send("/graphql", js, []byte(`{"query":"{ viewer }"}`))
	assert.Equal(t, HTTPActionContinue, res.Action)
}

func TestLenientJSONReadings(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"", "hello", "[1]", "{", `{"a":}`, `{"a":Nope}`, "\xff\xfe", "\x00"} {
		assert.Empty(t, lenientJSONReadings([]byte(raw)), raw)
	}
	got := lenientJSONReadings([]byte(`{"a":"NaN \" Infinity","b":-Infinity}`))
	require.Len(t, got, 1)
	assert.Equal(t, `NaN " Infinity`, got[0]["a"])
	assert.Equal(t, "-Infinity", got[0]["b"])
	mixed := otherBodyReadings("application/json", []string{"application/x-www-form-urlencoded", "application/json"},
		[]byte(`{"a":"&role=admin&"}`), parseInspectableBody("application/json", []byte(`{"a":"&role=admin&"}`)))
	require.Len(t, mixed.others, 1)
	assert.Equal(t, "admin", mixed.others[0]["role"])
	assert.Equal(t, "é😀", string(jsonAsUTF8(wideEncode("é😀", binary.BigEndian, 2, true))))
}
