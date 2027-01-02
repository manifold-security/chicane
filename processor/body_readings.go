package processor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// bodyReadings holds the ways an origin may read a body besides the strict parse in
// parseInspectableBody. Only body rules see them, so every other stage keeps the strict parse.
type bodyReadings struct {
	// primary replaces an empty strict parse.
	primary map[string]any
	// others are checked as well, and the strictest verdict wins.
	others []map[string]any
}

func bodyMediaType(contentType string) (string, map[string]string) {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		return "", nil
	}
	if mt, params, err := mime.ParseMediaType(ct); err == nil {
		return mt, params
	}
	mt, _, _ := strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(mt)), nil
}

const formMediaType = "application/x-www-form-urlencoded"

// otherBodyReadings returns the readings of raw that the strict parse missed. types holds
// every Content-Type line when the request carried several.
func otherBodyReadings(contentType string, types []string, raw []byte, strict parsedBodyResult) bodyReadings {
	var out bodyReadings
	if len(raw) == 0 {
		return out
	}
	add := func(m map[string]any) {
		if len(m) == 0 {
			return
		}
		if out.primary == nil && !strict.parsed {
			out.primary = m
			return
		}
		out.others = append(out.others, m)
	}

	mediaType, params := bodyMediaType(contentType)
	strictForm := mediaType == formMediaType
	strictJSON := strict.parsed && strict.format == BodyFormatJSON

	var docs []map[string]any
	if !strictJSON {
		docs = lenientJSONReadings(raw)
	}
	for _, d := range docs {
		add(d)
	}
	isJSON := strictJSON || len(docs) > 0

	formDone, multiDone := false, false
	read := func(mt string, params map[string]string) {
		switch {
		case mt == formMediaType && !formDone:
			formDone = true
			if !strictForm || !strict.parsed {
				add(lenientForm(string(raw), "&"))
				if bytes.IndexByte(raw, ';') >= 0 {
					add(lenientForm(string(raw), "&;"))
				}
			}
		case mt == "multipart/form-data" && !multiDone:
			if fields, decoded, ok := multipartFields(params["boundary"], raw); ok {
				multiDone = true
				add(fields)
				add(decoded)
			}
		}
	}
	read(mediaType, params)
	for _, t := range types {
		if formDone && multiDone {
			break
		}
		read(bodyMediaType(t))
	}
	// Some origins read every body as a form, whatever its label.
	if !isJSON && !formDone && !multiDone && bytes.IndexByte(raw, '=') >= 0 {
		add(lenientForm(string(raw), "&"))
	}
	return out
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

// multipartFields returns the plain fields of a multipart form. decoded holds them with
// quoted-printable undone when that differs. ok reports that the body had parts.
func multipartFields(boundary string, raw []byte) (fields, decoded map[string]any, ok bool) {
	if boundary == "" {
		return nil, nil, false
	}
	collect := func(next func() (*multipart.Part, error)) map[string][]string {
		vals := map[string][]string{}
		for {
			part, err := next()
			if err != nil {
				return vals
			}
			ok = true
			name := part.FormName()
			if name == "" || part.FileName() != "" {
				continue
			}
			v, _ := io.ReadAll(io.LimitReader(part, maxInspectBodyBytes))
			vals[name] = append(vals[name], string(v))
		}
	}
	fields = formFields(collect(multipart.NewReader(bytes.NewReader(raw), boundary).NextRawPart))
	if bytes.Contains(bytes.ToLower(raw), []byte("quoted-printable")) {
		decoded = formFields(collect(multipart.NewReader(bytes.NewReader(raw), boundary).NextPart))
	}
	return fields, decoded, ok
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

// relaxJSON rewrites extensions that lenient parsers accept into strict JSON: NaN and
// Infinity become strings, and raw control characters inside strings are escaped.
func relaxJSON(b []byte) []byte {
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
			out = append(out, '"')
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
// Data after the object is ignored. With duplicate keys it returns two readings, first and
// last value winning. The input is bounded, so no key limit applies.
func lenientJSONReadings(raw []byte) []map[string]any {
	b := bytes.TrimLeftFunc(jsonAsUTF8(raw), func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
	if len(b) == 0 || b[0] != '{' {
		return nil
	}
	b = relaxJSON(b)
	first, dup, err := decodeLenientJSON(b, false)
	if err != nil {
		return nil
	}
	if !dup {
		return []map[string]any{first}
	}
	last, _, err := decodeLenientJSON(b, true)
	if err != nil {
		return []map[string]any{first}
	}
	return []map[string]any{first, last}
}

type lenientDecoder struct {
	dec      *json.Decoder
	lastWins bool
	dup      bool
}

func decodeLenientJSON(b []byte, lastWins bool) (map[string]any, bool, error) {
	d := &lenientDecoder{dec: json.NewDecoder(bytes.NewReader(b)), lastWins: lastWins}
	d.dec.UseNumber()
	v, err := d.value(1)
	if err != nil {
		return nil, false, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false, errors.New("expected JSON object")
	}
	return m, d.dup, nil
}

func (d *lenientDecoder) value(depth int) (any, error) {
	tok, err := d.dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if depth > maxInspectJSONDepth {
		// Rules cannot look this deep.
		return nil, d.skip()
	}
	if delim == '[' {
		arr := []any{}
		for d.dec.More() {
			v, err := d.value(depth + 1)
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
		v, err := d.value(depth + 1)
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

func (d *lenientDecoder) skip() error {
	for open := 1; open > 0; {
		tok, err := d.dec.Token()
		if err != nil {
			return err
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

// allReadOnly reports whether every other reading that names a GraphQL query is a read.
func (r bodyReadings) allReadOnly() bool {
	for _, m := range append([]map[string]any{r.primary}, r.others...) {
		if _, ok := m["query"]; ok && classifyGraphQLBody(m) != graphqlReadOnly {
			return false
		}
	}
	return true
}
