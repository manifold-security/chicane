package processor

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"golang.org/x/time/rate"
)

type bodyCoding int

const (
	codingGzip bodyCoding = iota
	codingZlib
	codingFlate
)

const (
	maxBodyCodings = 2

	// A compressed body may unpack to freeExpansion bytes, or freeExpansionRatio times its
	// size on the wire, at no charge. Bytes beyond that come from a budget shared by all
	// requests, so that a stream of tiny bodies cannot buy the work of full-sized ones.
	freeExpansion      = 8 << 10
	freeExpansionRatio = 20
	expansionPerSecond = 8 << 20
	expansionBurst     = 32 << 20
)

const bodyExpansionLimited = "body_expansion_limited"

var staticExpansionLimitedJSON = []byte(`{"error":"service_unavailable","message":"Server busy, retry later."}`)

var (
	gzipReaders  sync.Pool
	flateReaders sync.Pool
	// expansionBudget is shared by every policy in the process.
	expansionBudget = newExpansionBudget()
)

// encodedBody remembers how a compressed request body arrived, after rc.RawBody was replaced
// by its decoded content.
type encodedBody struct {
	wire    []byte
	codings []bodyCoding // in the order they were applied
	damaged bool         // a stream was cut off, corrupt or followed by other data
}

func newExpansionBudget() *rate.Limiter {
	return rate.NewLimiter(expansionPerSecond, expansionBurst)
}

// chargeExpansion takes the excess expansion of a body from the shared budget.
func chargeExpansion(budget *rate.Limiter, wire, decoded int) bool {
	excess := decoded - max(freeExpansion, freeExpansionRatio*wire)
	return excess <= 0 || budget.AllowN(time.Now(), excess)
}

// shedExpansion refuses a protected write whose expansion the budget cannot cover. Letting it
// through unread would let a flood switch inspection off. Elsewhere the caller treats the
// body as oversized, which skips inspection.
func (s *Server) shedExpansion(rc *RequestContext) (Decision, bool) {
	s.metrics.incSignal(bodyExpansionLimited)
	if !rc.IsProtected || !rc.Mode.enforcesRoutes() {
		return Decision{}, false
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.immediateResponse(typev3.StatusCode_ServiceUnavailable, "application/json",
			staticExpansionLimitedJSON, map[string]string{"retry-after": "1"}, nil),
	}, true
}

// bodyCodings lists the compressions named by Content-Encoding lines, in the order applied.
// Unknown names are skipped, so that one cannot hide a known compression beside it. It stops
// one past maxBodyCodings.
func bodyCodings(lines ...string) []string {
	var out []string
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ",") {
			switch tok := strings.ToLower(strings.TrimSpace(part)); tok {
			case "gzip", "x-gzip":
				out = append(out, "gzip")
			case "deflate":
				out = append(out, tok)
			default:
				continue
			}
			if len(out) > maxBodyCodings {
				return out
			}
		}
	}
	return out
}

// decodeRequestBody undoes gzip and deflate compression. enc is nil when the body is not
// compressed or cannot be decoded. tooBig reports that the content exceeds maxInspectBodyBytes
// or sits under too many layers.
func decodeRequestBody(header string, lines []string, raw []byte) (decoded []byte, enc *encodedBody, tooBig bool) {
	if len(raw) == 0 || header == "" && len(lines) == 0 {
		return nil, nil, false
	}
	if len(lines) < 2 {
		lines = []string{header}
	}
	lines = lines[:min(len(lines), maxBodyTypeLines)]
	names := bodyCodings(lines...)
	if len(names) == 0 {
		return nil, nil, false
	}
	if len(raw) > maxInspectBodyBytes || len(names) > maxBodyCodings {
		return nil, nil, true
	}
	out, e, big := decodeLayers(names, raw)
	if e != nil || big || len(lines) < 2 || len(names) < 2 {
		return out, e, big
	}
	// Some origins read a single line. At most two lines can name a coding here.
	for _, l := range lines {
		if one := bodyCodings(l); len(one) == 1 {
			if out, e, big = decodeLayers(one, raw); e != nil || big {
				break
			}
		}
	}
	return out, e, big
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
	defer src.Reset(nil) // pooled readers keep src
	var r io.Reader
	switch c {
	case codingGzip:
		zr, _ := gzipReaders.Get().(*gzip.Reader)
		if zr == nil {
			zr = new(gzip.Reader)
		}
		defer gzipReaders.Put(zr)
		if zr.Reset(src) != nil {
			return nil, false
		}
		r = zr
	case codingZlib:
		zr, err := zlib.NewReader(src)
		if err != nil {
			return nil, false
		}
		r = zr
	case codingFlate:
		fr, _ := flateReaders.Get().(io.ReadCloser)
		if fr == nil {
			fr = flate.NewReader(src)
		} else if rs, ok := fr.(flate.Resetter); !ok || rs.Reset(src, nil) != nil {
			return nil, false
		}
		defer flateReaders.Put(fr)
		r = fr
	}
	out, err := io.ReadAll(io.LimitReader(r, maxInspectBodyBytes+1))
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
