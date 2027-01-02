package processor

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	// large marks a reading beyond the bounds the built-in detectors accept.
	large bool
}

type bodyReadings []bodyReading

const (
	formMediaType        = "application/x-www-form-urlencoded"
	multipartMediaType   = "multipart/form-data"
	maxBodyTypeLines     = 8
	maxMultipartAttempts = 4
	// maxDetectorValues bounds each reading built for the built-in detectors, which look at
	// no more than maxSSRFWalkValues of them.
	maxDetectorValues = 1024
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

// collectBodyReadings is otherBodyReadings. With declaredOnly it builds only the readings
// the built-in detectors check, cut down to maxDetectorValues.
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
		var large bool
		docs, complete, large = decodeLenientJSON(raw, declaredOnly)
		for _, d := range docs {
			if len(d) > 0 {
				out = append(out, bodyReading{fields: d, format: BodyFormatJSON, large: large})
			}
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
				seps := []string{"&"}
				if bytes.IndexByte(raw, ';') >= 0 {
					seps = append(seps, "&;")
				}
				for _, sep := range seps {
					m, large := decodeLenientForm(string(raw), sep, declaredOnly)
					if len(m) > 0 {
						out = append(out, bodyReading{fields: m, contentType: from, format: BodyFormatFormURLEncoded, large: large})
					}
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

// forDetectors returns the readings the built-in detectors check. Multipart fields and forms
// guessed under another content type are left out, because ordinary uploads and text bodies
// would otherwise start to trip those detectors. Large readings are cut down.
func (r bodyReadings) forDetectors(contentType string, types []string, raw []byte, strict parsedBodyResult) bodyReadings {
	if slices.ContainsFunc(r, func(rd bodyReading) bool { return rd.large }) {
		return collectBodyReadings(contentType, types, raw, strict, true)
	}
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
		truncated := found.truncated || info.truncated || rd.large
		if info.suspicious && (!found.suspicious || !info.observeOnly || found.campaign == "" && info.campaign != "") {
			found = info
		}
		found.truncated = truncated && (!found.suspicious || found.observeOnly)
	}
	return found
}

// lenientForm splits a form the way tolerant parsers do, keeping invalid escapes as written.
func lenientForm(s, seps string) map[string]any {
	m, _ := decodeLenientForm(s, seps, false)
	return m
}

// decodeLenientForm is lenientForm. large reports more than maxDetectorValues pairs, and
// bounded stops there.
func decodeLenientForm(s, seps string, bounded bool) (m map[string]any, large bool) {
	vals := map[string][]string{}
	n := 0
	for pair := range strings.FieldsFuncSeq(s, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		if n++; n > maxDetectorValues {
			large = true
			if bounded {
				break
			}
		}
		k, v, _ := strings.Cut(pair, "=")
		k = tolerantQueryUnescape(k)
		vals[k] = append(vals[k], tolerantQueryUnescape(v))
	}
	return formFields(vals), large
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
var nonFiniteMark = "\x00" + rand.Text()[:12] + ":"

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
				const hexDigits = "0123456789abcdef"
				out = append(out, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&15])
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
	docs, complete, _ = decodeLenientJSON(raw, false)
	return docs, complete
}

// decodeLenientJSON is lenientJSONReadings. large reports that the document passed
// maxDetectorValues or maxInspectJSONDepth. bounded then keeps the first maxDetectorValues
// values and leaves out what lies deeper.
func decodeLenientJSON(raw []byte, bounded bool) (docs []map[string]any, complete, large bool) {
	b := bytes.TrimLeftFunc(jsonAsUTF8(raw), func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
	if len(b) == 0 || b[0] != '{' {
		return nil, false, false
	}
	mark := nonFiniteMark
	b = relaxJSON(b, mark)
	d := newLenientDecoder(b, mark, false, bounded)
	first, err := d.object()
	if err != nil {
		return nil, false, false
	}
	complete = !d.cut && len(bytes.TrimSpace(b[d.dec.InputOffset():])) == 0
	if !d.dup {
		return []map[string]any{first}, complete, d.large
	}
	last, err := newLenientDecoder(b, mark, true, bounded).object()
	if err != nil {
		return []map[string]any{first}, complete, d.large
	}
	return []map[string]any{first, last}, complete, d.large
}

type lenientDecoder struct {
	dec      *json.Decoder
	mark     string
	lastWins bool
	dup      bool
	bounded  bool
	cut      bool
	skipped  bool // the value just read was left out
	large    bool
	values   int
	depth    int
}

func newLenientDecoder(b []byte, mark string, lastWins, bounded bool) *lenientDecoder {
	d := &lenientDecoder{dec: json.NewDecoder(bytes.NewReader(b)), mark: mark, lastWins: lastWins, bounded: bounded}
	d.dec.UseNumber()
	return d
}

func (d *lenientDecoder) more() bool { return !d.cut && d.dec.More() }

// skip passes over the rest of the container just opened.
func (d *lenientDecoder) skip() error {
	for open := 1; open > 0; {
		tok, err := d.dec.Token()
		if err != nil {
			return err
		}
		if d.values++; d.values > maxDetectorValues {
			d.cut = true
			return nil
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			open++
		case json.Delim('}'), json.Delim(']'):
			open--
		}
	}
	return nil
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
	d.values++
	d.skipped = false
	deep := ok && d.depth >= maxInspectJSONDepth
	if d.values > maxDetectorValues || deep {
		d.large = true
		if d.bounded {
			d.skipped = true
			if d.values > maxDetectorValues {
				d.cut = true
				return nil, nil
			}
			return nil, d.skip()
		}
	}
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
	d.depth++
	defer func() { d.depth-- }()
	if delim == '[' {
		arr := []any{}
		for d.more() {
			v, err := d.value()
			if err != nil {
				return nil, err
			}
			if !d.skipped {
				arr = append(arr, v)
			}
			d.skipped = false
		}
		if d.cut {
			return arr, nil
		}
		_, err := d.dec.Token()
		return arr, err
	}
	obj := map[string]any{}
	for d.more() {
		keyTok, err := d.dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := keyTok.(string)
		v, err := d.value()
		if err != nil {
			return nil, err
		}
		if d.skipped {
			d.skipped = false
			continue
		}
		if _, seen := obj[key]; seen {
			d.dup = true
			if !d.lastWins {
				continue
			}
		}
		obj[key] = v
	}
	if d.cut {
		return obj, nil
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
