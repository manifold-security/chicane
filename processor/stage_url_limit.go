package processor

import (
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

// staticURITooLongText is the body of the plain 414 that answers a URL over the limit.
var staticURITooLongText = []byte("URI Too Long\n")

// urlLimitStage refuses a request that the rule stage flagged: its URL is over the policy's
// max_url_length, so no rule read it. It runs after every stage that marks a client without
// the rules: a long URL to a canary path, a labyrinth hop or a decoy host keeps its answer and
// its marks, and whatever is left gets the 414. It runs before the entity graph, which would
// reserve a destination for a write that is then refused. A protected route, or a trap that
// waits for the body, is decided in the body phase; any other request on its headers.
//
//	headers: rules flag, read nothing -> labyrinth, canary, gates, shadow, decoy vhost -> 414
//	body:    signature, canary replay, gates, shadow, decoy vhost, watermark, probe    -> 414
type urlLimitStage struct{ srv *Server }

func (s *urlLimitStage) Name() string { return "url_length_limit" }

func (s *urlLimitStage) OnRequestHeaders(rc *RequestContext) Decision {
	// The body decides both: whether a pending trap answers, and whether a protected write
	// replays a canary token. OnRequestBody refuses what is left.
	if !rc.urlOverLimit || rc.IsProtected || rc.HasPendingBodyTrap() {
		return Decision{Kind: DecisionContinue}
	}

	// The adapters count the actor class once the header stages are done, which this answer
	// cuts short.
	s.srv.recordActorClass(rc.Actor.Class)

	return s.refuse()
}

func (s *urlLimitStage) OnRequestBody(rc *RequestContext) Decision {
	if !rc.urlOverLimit {
		return Decision{Kind: DecisionContinue}
	}

	return s.refuse()
}

// refuse answers with a plain 414, not a decoy: no rule matched and nothing is planted.
func (s *urlLimitStage) refuse() Decision {
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_URITooLong,
			"text/plain; charset=utf-8",
			staticURITooLongText,
			nil,
			nil,
		),
	}
}
