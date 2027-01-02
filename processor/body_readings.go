package processor

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/quotedprintable"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// bodyReading is another way an origin may read a body besides the strict parse in
// parseInspectableBody. Body rules see all of them and the built-in detectors see the declared
// ones. Every other stage keeps the strict parse.
type bodyReading struct {
	fields map[string]any
	// contentType is the earlier Content-Type line this reading depends on, if any.
	contentType string
	// format is set for JSON and for a declared form, the formats the strict parse reads.
	format BodyFormat
}

type bodyReadings []bodyReading

const (
	formMediaType        = "application/x-www-form-urlencoded"
	multipartMediaType   = "multipart/form-data"
	maxBodyTypeLines     = 8
	maxMultipartAttempts = 4
)

// splitParams splits a header such as `form-data; name="a;b"` into its lowercased leading
// value and its parameters. Unlike mime.ParseMediaType it keeps whatever it can read, as
// tolerant origins do, and keeps every value of a repeated parameter.
func splitParams(h string) (string, map[string][]string) {
	var parts []string
	start, quoted := 0, false
	for i := 0; i < len(h); i++ {
		switch h[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				parts = append(parts, h[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, h[start:])
	params := map[string][]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(v[1 : len(v)-1])
		}
		params[k] = append(params[k], v)
	}
	return strings.ToLower(strings.TrimSpace(parts[0])), params
}

func bodyMediaType(contentType string) (string, []string) {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		return "", nil
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err == nil {
		if b := params["boundary"]; b != "" {
			return mt, []string{b}
		}
		return mt, nil
	}
	mt, all := splitParams(ct)
	mt, _, _ = strings.Cut(mt, ",")
	return strings.TrimSpace(mt), all["boundary"]
}

// otherBodyReadings returns the readings of raw that the strict parse missed. types holds
// every Content-Type line when the request carried several.
func otherBodyReadings(contentType string, types []string, raw []byte, strict parsedBodyResult) bodyReadings {
	return collectBodyReadings(contentType, types, raw, strict, false)
}

// collectBodyReadings is otherBodyReadings. With declaredOnly it skips the readings that
// declared would drop.
func collectBodyReadings(contentType string, types []string, raw []byte, strict parsedBodyResult, declaredOnly bool) bodyReadings {
	if len(raw) == 0 {
		return nil
	}
	var out bodyReadings
	add := func(m map[string]any, from string, format BodyFormat) {
		if len(m) > 0 {
			out = append(out, bodyReading{fields: m, contentType: from, format: format})
		}
	}

	mediaType, boundaries := bodyMediaType(contentType)
	strictForm := mediaType == formMediaType
	strictJSON := strict.parsed && strict.format == BodyFormatJSON

	complete := strictJSON
	if !strictJSON {
		var docs []map[string]any
		docs, complete = lenientJSONReadings(raw)
		for _, d := range docs {
			add(d, "", BodyFormatJSON)
		}
	}

	formDone, multiDone := false, false
	var tried []string
	read := func(mt string, boundaries []string, from string) {
		switch mt {
		case formMediaType:
			if formDone {
				return
			}
			formDone = true
			if !strictForm || !strict.parsed {
				add(lenientForm(string(raw), "&"), from, BodyFormatFormURLEncoded)
				if bytes.IndexByte(raw, ';') >= 0 {
					add(lenientForm(string(raw), "&;"), from, BodyFormatFormURLEncoded)
				}
			}
		case multipartMediaType:
			if declaredOnly {
				return
			}
			for _, b := range boundaries {
				if b == "" || len(tried) == maxMultipartAttempts || slices.Contains(tried, b) || !bytes.Contains(raw, []byte("--"+b)) {
					continue
				}
				tried = append(tried, b)
				fields, decoded, ok := multipartFields(b, raw)
				multiDone = multiDone || ok
				add(fields, from, BodyFormatNone)
				add(decoded, from, BodyFormatNone)
			}
		}
	}
	read(mediaType, boundaries, "")
	seen := []string{contentType}
	for _, t := range types {
		if len(seen) > maxBodyTypeLines {
			break
		}
		if !slices.Contains(seen, t) {
			seen = append(seen, t)
			mt, bs := bodyMediaType(t)
			read(mt, bs, t)
		}
	}
	// Some origins read every body as a form, whatever its label. A body that is one whole
	// JSON object or a multipart form is left to that reading.
	if !declaredOnly && !complete && !formDone && !multiDone && bytes.IndexByte(raw, '=') >= 0 {
		add(lenientForm(string(raw), "&"), "", BodyFormatNone)
	}
	return out
}

// declared returns the readings the built-in detectors check. Multipart fields and forms
// guessed under another content type are left out, because ordinary uploads and text bodies
// would otherwise start to trip those detectors.
func (r bodyReadings) declared() bodyReadings {
	undeclared := func(rd bodyReading) bool { return rd.format == BodyFormatNone }
	if !slices.ContainsFunc(r, undeclared) {
		return r
	}
	return slices.DeleteFunc(slices.Clone(r), undeclared)
}

// typeOr returns the Content-Type this reading was made under.
func (rd bodyReading) typeOr(contentType string) string {
	if rd.contentType != "" {
		return rd.contentType
	}
	return contentType
}

// inspectReadingsForSSRF returns the strictest finding over the strict parse and the other
// readings.
func inspectReadingsForSSRF(found ssrfProbeInfo, readings bodyReadings) ssrfProbeInfo {
	for _, rd := range readings {
		if found.suspicious && !found.observeOnly {
			break
		}
		info := inspectBodyMapForSSRF(rd.fields)
		truncated := found.truncated || info.truncated
		if info.suspicious && (!found.suspicious || !info.observeOnly || found.campaign == "" && info.campaign != "") {
			found = info
		}
		found.truncated = truncated && (!found.suspicious || found.observeOnly)
	}
	return found
}

// lenientForm splits a form the way tolerant parsers do, keeping invalid escapes as written.
func lenientForm(s, seps string) map[string]any {
	vals := map[string][]string{}
	for pair := range strings.FieldsFuncSeq(s, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		k, v, _ := strings.Cut(pair, "=")
		k = tolerantQueryUnescape(k)
		vals[k] = append(vals[k], tolerantQueryUnescape(v))
	}
	return formFields(vals)
}

func formFields(vals map[string][]string) map[string]any {
	if len(vals) == 0 {
		return nil
	}
	out := make(map[string]any, len(vals))
	for k, v := range vals {
		if len(v) == 1 {
			out[k] = v[0]
		} else {
			out[k] = v
		}
	}
	return out
}

// multipartFields returns the plain fields of a multipart form, read as tolerantly as common
// origins read them. decoded holds them with quoted-printable undone when that differs. ok
// reports that the body had parts.
func multipartFields(boundary string, raw []byte) (fields, decoded map[string]any, ok bool) {
	delim := []byte("--" + boundary)
	_, rest, found := bytes.Cut(raw, delim)
	if !found {
		return nil, nil, false
	}
	plain, plainQP := map[string][]string{}, map[string][]string{}
	anyQP := false
	sep := append([]byte("\n"), delim...)
	for !bytes.HasPrefix(rest, []byte("--")) {
		end := bytes.Index(rest, sep)
		if end < 0 {
			break // a part without its closing boundary is incomplete
		}
		part := bytes.TrimSuffix(rest[:end], []byte("\r"))
		rest = rest[end+len(sep):]
		_, part, found := bytes.Cut(part, []byte("\n"))
		if !found {
			continue
		}
		head, body, found := bytes.Cut(part, []byte("\r\n\r\n"))
		if !found {
			if head, body, found = bytes.Cut(part, []byte("\n\n")); !found {
				continue
			}
		}
		ok = true
		var names []string
		file, qp := false, false
		for line := range strings.Lines(string(head)) {
			k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "content-disposition":
				_, params := splitParams(v)
				names = append(names, params["name"]...)
				// filename* is ignored: several origins still treat that part as a field.
				file = file || len(params["filename"]) > 0 && params["filename"][0] != ""
			case "content-transfer-encoding":
				qp = strings.EqualFold(strings.TrimSpace(v), "quoted-printable")
			}
		}
		if file || len(names) == 0 {
			continue
		}
		val, dec := string(body), string(body)
		if qp {
			if d, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body))); err == nil {
				dec, anyQP = string(d), true
			}
		}
		slices.Sort(names)
		for _, n := range slices.Compact(names) {
			if n != "" {
				plain[n] = append(plain[n], val)
				plainQP[n] = append(plainQP[n], dec)
			}
		}
	}
	if anyQP {
		decoded = formFields(plainQP)
	}
	return formFields(plain), decoded, ok
}

// jsonAsUTF8 converts JSON in UTF-16 or UTF-32 to UTF-8 and drops a byte order mark. The
// detection follows the one Python's json module applies to bytes.
func jsonAsUTF8(b []byte) []byte {
	var order binary.ByteOrder
	width := 0
	switch {
	case bytes.HasPrefix(b, []byte{0, 0, 0xfe, 0xff}):
		order, width, b = binary.BigEndian, 4, b[4:]
	case bytes.HasPrefix(b, []byte{0xff, 0xfe, 0, 0}):
		order, width, b = binary.LittleEndian, 4, b[4:]
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		order, width, b = binary.BigEndian, 2, b[2:]
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		order, width, b = binary.LittleEndian, 2, b[2:]
	case bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}):
		return b[3:]
	case len(b) >= 4 && b[0] == 0 && b[1] != 0:
		order, width = binary.BigEndian, 2
	case len(b) >= 4 && b[0] == 0:
		order, width = binary.BigEndian, 4
	case len(b) >= 4 && b[1] == 0 && (b[2] != 0 || b[3] != 0):
		order, width = binary.LittleEndian, 2
	case len(b) >= 4 && b[1] == 0:
		order, width = binary.LittleEndian, 4
	case len(b) >= 2 && b[0] == 0:
		order, width = binary.BigEndian, 2
	case len(b) >= 2 && b[1] == 0:
		order, width = binary.LittleEndian, 2
	default:
		return b
	}
	out := make([]byte, 0, len(b)/width)
	if width == 4 {
		for i := 0; i+4 <= len(b); i += 4 {
			out = utf8.AppendRune(out, rune(min(order.Uint32(b[i:]), unicode.MaxRune+1)))
		}
		return out
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(units)))
}

// nonFiniteMark prefixes the placeholder strings that stand for NaN and Infinity while
// decoding. It is random, so a body cannot spell it.
var nonFiniteMark = "\x00" + rand.Text() + ":"

// relaxJSON rewrites extensions that lenient parsers accept into strict JSON: NaN and
// Infinity become marked strings, and raw control characters inside strings are escaped.
func relaxJSON(b []byte, mark string) []byte {
	if !bytes.Contains(b, []byte("NaN")) && !bytes.Contains(b, []byte("Infinity")) &&
		!slices.ContainsFunc(b, func(c byte) bool { return c < 0x20 }) {
		return b
	}
	out := make([]byte, 0, len(b)+16)
	inString := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inString {
			switch {
			case c == '\\' && i+1 < len(b) && b[i+1] >= 0x20:
				out = append(out, c, b[i+1])
				i++
			case c == '"':
				inString = false
				out = append(out, c)
			case c < 0x20:
				out = fmt.Appendf(out, `\u%04x`, c)
			default:
				out = append(out, c)
			}
			continue
		}
		if c == '"' {
			inString = true
		} else if lit := nonFiniteLiteral(b[i:]); lit != "" {
			out = append(out, `"\u0000`...)
			out = append(out, mark[1:]...)
			out = append(out, lit...)
			out = append(out, '"')
			i += len(lit) - 1
			continue
		}
		out = append(out, c)
	}
	return out
}

func nonFiniteLiteral(b []byte) string {
	for _, lit := range [...]string{"NaN", "Infinity", "-Infinity"} {
		if bytes.HasPrefix(b, []byte(lit)) {
			return lit
		}
	}
	return ""
}

// lenientJSONReadings decodes the JSON object at the start of raw as tolerant parsers do.
// Data after the object is ignored, and complete reports that there was none. With duplicate
// keys it returns two readings, first and last value winning. The input is bounded, so no
// key or depth limit applies.
func lenientJSONReadings(raw []byte) (docs []map[string]any, complete bool) {
	b := bytes.TrimLeftFunc(jsonAsUTF8(raw), func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
	if len(b) == 0 || b[0] != '{' {
		return nil, false
	}
	mark := nonFiniteMark
	b = relaxJSON(b, mark)
	d := newLenientDecoder(b, mark, false)
	first, err := d.object()
	if err != nil {
		return nil, false
	}
	complete = len(bytes.TrimSpace(b[d.dec.InputOffset():])) == 0
	if !d.dup {
		return []map[string]any{first}, complete
	}
	last, err := newLenientDecoder(b, mark, true).object()
	if err != nil {
		return []map[string]any{first}, complete
	}
	return []map[string]any{first, last}, complete
}

type lenientDecoder struct {
	dec      *json.Decoder
	mark     string
	lastWins bool
	dup      bool
}

func newLenientDecoder(b []byte, mark string, lastWins bool) *lenientDecoder {
	d := &lenientDecoder{dec: json.NewDecoder(bytes.NewReader(b)), mark: mark, lastWins: lastWins}
	d.dec.UseNumber()
	return d
}

func (d *lenientDecoder) object() (map[string]any, error) {
	v, err := d.value()
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("expected JSON object")
	}
	return m, nil
}

func (d *lenientDecoder) value() (any, error) {
	tok, err := d.dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		if s, isStr := tok.(string); isStr {
			switch strings.TrimPrefix(s, d.mark) {
			case s:
			case "NaN":
				return math.NaN(), nil
			case "Infinity":
				return math.Inf(1), nil
			case "-Infinity":
				return math.Inf(-1), nil
			}
		}
		return tok, nil
	}
	if delim == '[' {
		arr := []any{}
		for d.dec.More() {
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		_, err := d.dec.Token()
		return arr, err
	}
	obj := map[string]any{}
	for d.dec.More() {
		keyTok, err := d.dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := keyTok.(string)
		v, err := d.value()
		if err != nil {
			return nil, err
		}
		if _, seen := obj[key]; seen {
			d.dup = true
			if !d.lastWins {
				continue
			}
		}
		obj[key] = v
	}
	_, err = d.dec.Token()
	return obj, err
}

// allReadOnly reports whether every other reading that names a GraphQL query, in any
// letter case, is a read.
func (r bodyReadings) allReadOnly() bool {
	for _, rd := range r {
		for k := range rd.fields {
			if strings.EqualFold(k, "query") {
				if classifyGraphQLBody(rd.fields) != graphqlReadOnly {
					return false
				}
				break
			}
		}
	}
	return true
}

// isReadOnlyGraphQL reports whether a request on a graphql_mutations_only route is a read
// in every reading of its body.
func (rc *RequestContext) isReadOnlyGraphQL() bool {
	return rc.GraphQLMutationsOnly && !rc.BodyOversized && rc.BodyParsed &&
		classifyGraphQLBody(rc.BodyMap) == graphqlReadOnly && rc.bodyReadings.allReadOnly()
}
