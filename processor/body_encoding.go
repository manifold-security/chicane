package processor

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"slices"
	"strings"
)

type bodyCoding int

const (
	codingGzip bodyCoding = iota
	codingZlib
	codingFlate
)

const maxBodyCodings = 4

// encodedBody remembers how a compressed request body arrived, after rc.RawBody was replaced
// by its decoded content.
type encodedBody struct {
	wire    []byte
	codings []bodyCoding // in the order they were applied
	damaged bool         // a stream was cut off, corrupt or followed by other data
}

// bodyCodings lists the compressions named by Content-Encoding lines, in the order applied.
// Unknown names are skipped, so that one cannot hide a known compression beside it.
func bodyCodings(lines ...string) []string {
	var out []string
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ",") {
			switch tok := strings.ToLower(strings.TrimSpace(part)); tok {
			case "gzip", "x-gzip":
				out = append(out, "gzip")
			case "deflate":
				out = append(out, tok)
			}
		}
	}
	return out
}

// decodeRequestBody undoes gzip and deflate compression. enc is nil when the body is not
// compressed or cannot be decoded. tooBig reports that the content exceeds maxInspectBodyBytes.
func decodeRequestBody(header string, lines []string, raw []byte) (decoded []byte, enc *encodedBody, tooBig bool) {
	if len(raw) == 0 || header == "" && len(lines) == 0 {
		return nil, nil, false
	}
	candidates := [][]string{bodyCodings(header)}
	if len(lines) > 1 {
		lines = lines[:min(len(lines), maxBodyTypeLines)]
		candidates = [][]string{bodyCodings(lines...)}
		for _, l := range lines {
			if c := bodyCodings(l); len(c) > 0 && !slices.ContainsFunc(candidates, func(o []string) bool { return slices.Equal(o, c) }) {
				candidates = append(candidates, c)
			}
		}
	}
	for _, names := range candidates {
		if len(names) == 0 {
			continue
		}
		if len(names) > maxBodyCodings {
			return nil, nil, true
		}
		out, e, big := decodeLayers(names, raw)
		if big || e != nil {
			return out, e, big
		}
	}
	return nil, nil, false
}

func decodeLayers(names []string, raw []byte) ([]byte, *encodedBody, bool) {
	e := &encodedBody{wire: raw, codings: make([]bodyCoding, len(names))}
	out := raw
	for i, name := range slices.Backward(names) {
		coding := codingZlib
		if name == "gzip" {
			coding = codingGzip
		}
		next, clean := inflate(coding, out)
		if len(next) > maxInspectBodyBytes {
			return nil, nil, true
		}
		if !clean && coding == codingZlib {
			// Some clients send a bare deflate stream without the zlib wrapper. It has no
			// header, so only a clean one is told apart from plain data.
			if bare, ok := inflate(codingFlate, out); ok {
				if len(bare) > maxInspectBodyBytes {
					return nil, nil, true
				}
				coding, next, clean = codingFlate, bare, true
			}
		}
		if !clean {
			// Some origins accept a damaged stream, so keep what was decoded.
			if len(next) == 0 {
				return nil, nil, false
			}
			e.damaged = true
		}
		e.codings[i] = coding
		out = next
	}
	return out, e, false
}

// inflate decodes one layer, up to one byte past the limit. clean reports a whole, valid
// stream or one cut at that limit.
func inflate(c bodyCoding, b []byte) (out []byte, clean bool) {
	src := bytes.NewReader(b)
	var r io.Reader
	var err error
	switch c {
	case codingGzip:
		r, err = gzip.NewReader(src)
	case codingZlib:
		r, err = zlib.NewReader(src)
	case codingFlate:
		r = flate.NewReader(src)
	}
	if err != nil {
		return nil, false
	}
	out, err = io.ReadAll(io.LimitReader(r, maxInspectBodyBytes+1))
	return out, len(out) > maxInspectBodyBytes || err == nil && src.Len() == 0
}

// encode compresses b the way the request body was compressed.
func (e *encodedBody) encode(b []byte) []byte {
	for _, c := range e.codings {
		var buf bytes.Buffer
		var w io.WriteCloser
		switch c {
		case codingGzip:
			w = gzip.NewWriter(&buf)
		case codingZlib:
			w = zlib.NewWriter(&buf)
		case codingFlate:
			w, _ = flate.NewWriter(&buf, flate.DefaultCompression)
		}
		_, _ = w.Write(b)
		_ = w.Close()
		b = buf.Bytes()
	}
	return b
}

// wireBody returns the body as the client sent it.
func (rc *RequestContext) wireBody() []byte {
	if rc.encodedBody != nil {
		return rc.encodedBody.wire
	}
	return rc.RawBody
}
