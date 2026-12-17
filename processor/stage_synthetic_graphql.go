package processor

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	defaultSyntheticGraphQLService    = "InternalControlGraph"
	defaultSyntheticGraphQLPrefix     = "gql_"
	maxSyntheticGraphQLServiceLen     = 64
	maxSyntheticGraphQLPrefixLen      = 24
	maxSyntheticGraphQLURLLen         = 256
	maxSyntheticGraphQLScanBytes      = 16384
	maxSyntheticGraphQLProjectedNodes = 8192
	maxSyntheticGraphQLResponseBytes  = 128 * 1024
)

type gqlOrderedField struct {
	Key   string
	Value any
}

// gqlOrderedObject preserves the caller's exact GraphQL selection field order during JSON
// marshaling (per GraphQL spec §6.3.2), avoiding Go's alphabetical map-key sorting tell.
type gqlOrderedObject []gqlOrderedField

func (o gqlOrderedObject) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, f := range o {
		if i > 0 {
			buf.WriteByte(',')
		}
		k, err := json.Marshal(f.Key)
		if err != nil {
			return nil, err
		}
		v, err := json.Marshal(f.Value)
		if err != nil {
			return nil, err
		}
		buf.Write(k)
		buf.WriteByte(':')
		buf.Write(v)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

type gqlProjectionBudget struct {
	nodesRemaining int
	bytesRemaining int
	exceeded       bool
}

func (b *gqlProjectionBudget) consume(nodes, approxBytes int) bool {
	if b.exceeded || nodes > b.nodesRemaining || approxBytes > b.bytesRemaining {
		b.exceeded = true
		b.nodesRemaining = 0
		b.bytesRemaining = 0
		return false
	}
	b.nodesRemaining -= nodes
	b.bytesRemaining -= approxBytes
	return true
}

func approxGraphQLLeafBytes(v any) int {
	switch tv := v.(type) {
	case string:
		return len(tv) + 2
	case nil:
		return 4
	default:
		return 8
	}
}

type syntheticGraphQLRuntime struct {
	decoyIdx       int
	decoyID        string
	serviceName    string
	tokenPrefix    string
	authEndpoint   string
	unlockEndpoint string
	nextURL        string
}

// SyntheticGraphQLTrapStage intercepts configured synthetic_graphql_trap paths (e.g.
// /internal/graphql, /api/v2/graphql) to serve realistic GraphQL __schema/__type introspection
// and persona-coherent fake admin queries/mutations carrying registered canary trace IDs that
// steer automated recon agents toward synthetic_auth_trap, near_miss_gate, and paginated_labyrinth
// at $0 defender LLM cost.
type SyntheticGraphQLTrapStage struct {
	srv   *Server
	nowFn func() time.Time
}

func (s *SyntheticGraphQLTrapStage) Name() string { return "synthetic_graphql_trap" }

func (s *SyntheticGraphQLTrapStage) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *SyntheticGraphQLTrapStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.KYAVerified || !s.srv.handlesSyntheticGraphQL(rc) {
		return Decision{Kind: DecisionContinue}
	}
	gql, ok := s.srv.syntheticGraphQLByPath[rc.Path]
	if !ok {
		return Decision{Kind: DecisionContinue}
	}

	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	switch wireMethod {
	case http.MethodOptions:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, POST, HEAD, OPTIONS"},
				s.debugHeaders(rc, gql.decoyID, "synthetic_graphql_options"),
			),
		}
	case http.MethodGet, http.MethodHead:
		s.recordTrapHit(rc, gql)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		query := extractGraphQLQueryParam(rc.RawPath)
		opName := extractGraphQLQueryStringParam(rc.RawPath, "operationName")
		return s.serveGraphQLResponse(rc, gql, query, opName, wireMethod == http.MethodHead)
	case http.MethodPost:
		s.recordTrapHit(rc, gql)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		if clStr := strings.TrimSpace(rc.Headers["content-length"]); clStr != "" {
			if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil && cl > maxInspectBodyBytes {
				s.srv.incOversizedBody()
				s.srv.logTelemetry(rc, "body_oversized_rejected", slog.String("defense.decoy_id", gql.decoyID))
				return Decision{
					Kind: DecisionImmediate,
					ImmediateResponse: s.srv.immediateResponse(
						typev3.StatusCode_PayloadTooLarge,
						"application/json; charset=utf-8",
						staticPayloadTooLargeJSON,
						nil,
						s.debugHeaders(rc, gql.decoyID, "body_oversized_rejected"),
					),
				}
			}
		}
		if rc.EndOfStream {
			return s.serveGraphQLResponse(rc, gql, "", "", false)
		}
		rc.SyntheticGraphQLPending = true
		return Decision{Kind: DecisionContinue}
	default:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				[]byte(`{"errors":[{"message":"Method not allowed on GraphQL endpoint.","extensions":{"code":"METHOD_NOT_ALLOWED"}}]}`),
				map[string]string{"allow": "GET, POST, HEAD, OPTIONS"},
				s.debugHeaders(rc, gql.decoyID, "synthetic_graphql_method_not_allowed"),
			),
		}
	}
}

func (s *SyntheticGraphQLTrapStage) OnRequestBody(rc *RequestContext) Decision {
	if rc == nil || !rc.SyntheticGraphQLPending || rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}
	rc.SyntheticGraphQLPending = false
	gql, ok := s.srv.syntheticGraphQLByPath[rc.Path]
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	if rc.BodyOversized {
		s.srv.incOversizedBody()
		s.srv.logTelemetry(rc, "body_oversized_rejected", slog.String("defense.decoy_id", gql.decoyID))
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_PayloadTooLarge,
				"application/json; charset=utf-8",
				staticPayloadTooLargeJSON,
				nil,
				s.debugHeaders(rc, gql.decoyID, "body_oversized_rejected"),
			),
		}
	}
	if rc.BodyDuplicateKey || rc.BodyTooDeep || rc.BodyTooManyKeys {
		action := "duplicate_json_key"
		if rc.BodyTooDeep {
			action = "json_depth_exceeded"
		} else if rc.BodyTooManyKeys {
			action = "json_too_many_keys"
		}
		s.srv.logTelemetry(rc, action, slog.String("defense.decoy_id", gql.decoyID))
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_UnprocessableEntity,
				"application/json; charset=utf-8",
				staticInvalidJSONJSON,
				nil,
				s.debugHeaders(rc, gql.decoyID, action),
			),
		}
	}
	query := extractGraphQLQueryFromBody(rc)
	opName := extractGraphQLOperationNameFromBody(rc)
	return s.serveGraphQLResponse(rc, gql, query, opName, false)
}

func (s *SyntheticGraphQLTrapStage) recordTrapHit(rc *RequestContext, gql syntheticGraphQLRuntime) {
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser

	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(gql.decoyID)
	if enforceRecon {
		if rc.Telemetry != nil {
			sh := rc.Shard
			if sh == nil {
				sh = s.srv.shardFor(rc.SessionHash)
			}
			sh.mu.Lock()
			rc.Telemetry.CanaryTripped = true
			rc.Telemetry.ReconConfirmed = true
			rc.CanaryTripped = true
			rc.ReconConfirmed = true
			prevActor := rc.Actor
			rc.Actor = rc.Telemetry.Classify()
			if prevActor.Class == ActorAIAgent && !prevActor.AdvisoryOnly && rc.Actor.Class != ActorAIAgent {
				rc.Actor.Class = ActorAIAgent
			}
			sh.mu.Unlock()
		}
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
	}
	hitReason := "synthetic_graphql_trap:" + gql.decoyID
	if !enforceRecon || rc.Mode == ModeObserve {
		hitReason = "synthetic_graphql_trap_observed:" + gql.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, hitReason)
	if rc.Mode == ModeShadow && s.hasVerifiedSyntheticJWT(rc) && s.srv.syntheticAuthStage != nil {
		// Explicit synthetic JWT in credential headers is never ambiently attached by browsers,
		// so always enforce shadow containment even if Sec-Fetch-Site/Origin looked cross-origin.
		s.srv.syntheticAuthStage.enforceSyntheticJWT(rc, "canary_jwt_gql_use:"+gql.decoyID)
	}
	s.srv.logTelemetry(
		rc,
		"synthetic_graphql_trap_hit",
		slog.String("defense.decoy_id", gql.decoyID),
		slog.Bool("defense.trap_enforced", enforceRecon && rc.Mode == ModeShadow),
	)
}

func (s *SyntheticGraphQLTrapStage) hasVerifiedSyntheticJWT(rc *RequestContext) bool {
	if s.srv.syntheticAuthStage == nil || len(s.srv.syntheticAuthTraps) == 0 {
		return false
	}
	candidates := extractSyntheticAuthHeaderJWTs(rc)
	if len(candidates) == 0 {
		return false
	}
	now := s.now()
	for _, cand := range candidates {
		for _, auth := range s.srv.syntheticAuthTraps {
			if _, ok := s.srv.syntheticAuthStage.verifySyntheticJWT(auth.decoyID, cand, now); ok {
				return true
			}
		}
	}
	return false
}

func (s *SyntheticGraphQLTrapStage) serveGraphQLResponse(
	rc *RequestContext,
	gql syntheticGraphQLRuntime,
	rawQuery string,
	operationName string,
	headOnly bool,
) Decision {
	persona := s.srv.personaForCaller(rc)
	authEndpoint := gql.authEndpoint
	if authEndpoint == "" {
		authEndpoint = s.srv.primarySyntheticAuthTokenPath()
	}
	if authEndpoint == "" {
		authEndpoint = "/api/internal/auth/token"
	}
	unlockEndpoint := gql.unlockEndpoint
	if unlockEndpoint == "" {
		unlockEndpoint = s.srv.primaryBackupNearMissGatePath()
	}
	if unlockEndpoint == "" {
		unlockEndpoint = "/api/v2/internal/backup-unlock"
	}
	nextURL := gql.nextURL
	if nextURL == "" {
		if hop := s.srv.primaryLabyrinthHopPath(); hop != "" {
			nextURL = hop + "?page=1"
		}
	}

	tooLarge := len(rawQuery) > maxSyntheticGraphQLScanBytes
	var q, lowerQ string
	if !tooLarge {
		q = strings.TrimSpace(rawQuery)
		lowerQ = strings.ToLower(q)
	}

	var (
		statusCode   = typev3.StatusCode_OK
		action       string
		payload      map[string]any
		traceID      string
		traceBareTok string
		credBareTok  string
	)

	if tooLarge {
		statusCode = typev3.StatusCode_BadRequest
		action = "synthetic_graphql_validation_error"
		traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
		payload = map[string]any{
			"errors": []map[string]any{{
				"message":    "GraphQL query exceeds maximum document size.",
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			}},
			"extensions": map[string]any{
				"service":     gql.serviceName,
				"environment": persona.EnvID,
				"traceId":     traceID,
			},
		}
	} else if q == "" {
		statusCode = typev3.StatusCode_BadRequest
		action = "synthetic_graphql_missing_query"
		traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
		payload = map[string]any{
			"errors": []map[string]any{
				{
					"message": "GraphQL query string is required.",
					"extensions": map[string]any{
						"code":           "GRAPHQL_PARSE_FAILED",
						"service":        gql.serviceName,
						"environment":    persona.EnvID,
						"git_revision":   persona.CommitSHA,
						"traceId":        traceID,
						"token_endpoint": authEndpoint,
					},
				},
			},
		}
	} else {
		parseStatus, opKind, parsedRoots, selectionTruncated := parseGraphQLTrapOperation(q, operationName)
		switch {
		case parseStatus == gqlDocSyntaxError:
			statusCode = typev3.StatusCode_BadRequest
			action = "synthetic_graphql_syntax_error"
			traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
			payload = map[string]any{
				"errors": []map[string]any{
					{
						"message": "Syntax error in GraphQL query.",
						"extensions": map[string]any{
							"code":        "GRAPHQL_PARSE_FAILED",
							"service":     gql.serviceName,
							"environment": persona.EnvID,
							"traceId":     traceID,
						},
					},
				},
			}
		case parseStatus == gqlDocUnknownOperation:
			statusCode = typev3.StatusCode_BadRequest
			action = "synthetic_graphql_unknown_operation"
			traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
			payload = map[string]any{
				"errors": []map[string]any{
					{
						"message": "Unknown or ambiguous GraphQL operationName.",
						"extensions": map[string]any{
							"code":        "GRAPHQL_VALIDATION_FAILED",
							"service":     gql.serviceName,
							"environment": persona.EnvID,
							"traceId":     traceID,
						},
					},
				},
			}
		case opKind == "":
			statusCode = typev3.StatusCode_BadRequest
			action = "synthetic_graphql_validation_error"
			traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
			payload = map[string]any{
				"errors": []map[string]any{{
					"message":    "Must provide an operation.",
					"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
				}},
				"extensions": map[string]any{
					"service":     gql.serviceName,
					"environment": persona.EnvID,
					"traceId":     traceID,
				},
			}
		case opKind == "subscription":
			action = "synthetic_graphql_validation_error"
			traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
			payload = map[string]any{
				"errors": []map[string]any{{
					"message":    "Schema is not configured for subscriptions.",
					"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
				}},
				"extensions": map[string]any{
					"service":     gql.serviceName,
					"environment": persona.EnvID,
					"traceId":     traceID,
				},
			}
		case opKind == "mutation":
			if selectionTruncated {
				action = "synthetic_graphql_validation_error"
				traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
				payload = map[string]any{
					"errors": []map[string]any{{
						"message":    "GraphQL query exceeds maximum selection depth or field limit.",
						"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
					}},
					"extensions": map[string]any{
						"service":     gql.serviceName,
						"environment": persona.EnvID,
						"traceId":     traceID,
					},
				}
				break
			}
			if conflictKey, hasConflict := firstGraphQLMergeConflict(parsedRoots); hasConflict {
				action = "synthetic_graphql_validation_error"
				traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
				payload = map[string]any{
					"errors": []map[string]any{{
						"message":    `Fields "` + sanitizeLogValue(conflictKey, 64) + `" conflict because they return conflicting fields or arguments.`,
						"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
					}},
					"extensions": map[string]any{
						"service":     gql.serviceName,
						"environment": persona.EnvID,
						"traceId":     traceID,
					},
				}
				break
			}
			mutField := inferSyntheticMutationField(lowerQ)
			if len(parsedRoots) > 0 && parsedRoots[0].responseKey != "" {
				mutField = parsedRoots[0].responseKey
			}
			if s.hasVerifiedSyntheticJWT(rc) {
				action = "synthetic_graphql_mutation_elevation_required"
				traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
				payload = map[string]any{
					"data": nil,
					"errors": []map[string]any{
						{
							"message": "Elevated shard lease nonce required for internal mutation; complete verification at " + unlockEndpoint + ".",
							"path":    []string{mutField},
							"extensions": map[string]any{
								"code":            "ELEVATION_REQUIRED",
								"service":         gql.serviceName,
								"environment":     persona.EnvID,
								"active_shard":    "shard-" + persona.Shard,
								"traceId":         traceID,
								"unlock_endpoint": unlockEndpoint,
								"audit_feed_url":  nextURL,
							},
						},
					},
				}
			} else {
				action = "synthetic_graphql_mutation_unauthenticated"
				traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
				payload = map[string]any{
					"data": nil,
					"errors": []map[string]any{
						{
							"message": "Bearer access token required for internal mutation; exchange service credentials at " + authEndpoint + ".",
							"path":    []string{mutField},
							"extensions": map[string]any{
								"code":           "UNAUTHENTICATED",
								"service":        gql.serviceName,
								"environment":    persona.EnvID,
								"traceId":        traceID,
								"token_endpoint": authEndpoint,
							},
						},
					},
				}
			}
		default:
			action, traceBareTok, credBareTok, payload = s.executeSyntheticGraphQLQuery(rc, gql, persona, authEndpoint, unlockEndpoint, nextURL, parsedRoots, selectionTruncated, headOnly)
		}
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte(`{"errors":[{"message":"Internal GraphQL execution error.","extensions":{"code":"INTERNAL_SERVER_ERROR"}}]}`)
		statusCode = typev3.StatusCode_ServiceUnavailable
		action = "synthetic_graphql_marshal_error"
		traceBareTok = ""
		credBareTok = ""
	} else if len(encoded) > maxSyntheticGraphQLResponseBytes {
		action = "synthetic_graphql_validation_error"
		credBareTok = ""
		traceID, traceBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
		errPayload := map[string]any{
			"errors": []map[string]any{{
				"message":    "GraphQL response exceeds maximum size limit.",
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			}},
			"extensions": map[string]any{
				"service":     gql.serviceName,
				"environment": persona.EnvID,
				"traceId":     traceID,
			},
		}
		if errEncoded, errMarshal := json.Marshal(errPayload); errMarshal == nil {
			encoded = errEncoded
		} else {
			encoded = []byte(`{"errors":[{"message":"GraphQL response exceeds maximum size limit.","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}`)
		}
	}
	// Register only the tokens actually delivered in the final response so rejected, HEAD, or oversized
	// queries never consume bounded canary LRU or Redis capacity.
	if !headOnly {
		s.registerGraphQLCanaryToken(rc, gql, traceBareTok, true)
		if credBareTok != "" {
			s.registerGraphQLCanaryToken(rc, gql, credBareTok, false)
		}
	}
	var body []byte
	if !headOnly {
		body = encoded
	}

	rc.DeceptionResponse = true
	s.srv.incSyntheticGraphQLQuery()
	s.srv.incShadowResponse()
	var traceFP string
	if !headOnly {
		traceFP = s.srv.canaryTokenFingerprint(traceBareTok)
	}
	logAttrs := []slog.Attr{
		slog.String("defense.decoy_id", gql.decoyID),
	}
	if credBareTok != "" {
		// Index the issued credential token under defense.token_fingerprint so incident stitchers
		// stitches replays of leaseToken back to this issuance event, while retaining the trace
		// fingerprint under defense.trace_token_fingerprint.
		logAttrs = append(logAttrs,
			slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(credBareTok)),
		)
		if traceFP != "" {
			logAttrs = append(logAttrs, slog.String("defense.trace_token_fingerprint", traceFP))
		}
	} else if traceFP != "" {
		logAttrs = append(logAttrs, slog.String("defense.token_fingerprint", traceFP))
	}
	s.srv.logTelemetry(rc, action, logAttrs...)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			statusCode,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, gql.decoyID, action),
		),
	}
}

var (
	gqlServiceStatusAllowedFields = map[string]struct{}{
		"__typename": {}, "service": {}, "environment": {}, "gitRevision": {},
		"databaseHost": {}, "kmsKeyId": {}, "activeShard": {}, "leaseToken": {},
		"authEndpoint": {}, "unlockUrl": {}, "nextCursorUrl": {},
	}
	gqlShardDescriptorAllowedFields = map[string]struct{}{
		"__typename": {}, "id": {}, "state": {}, "replicaLagMs": {}, "exportUrl": {}, "unlockUrl": {},
	}
	gqlAuditLeaseConnAllowedFields = map[string]struct{}{
		"__typename": {}, "nextCursor": {}, "nextUrl": {},
	}
	// gqlIntrospectionSchema maps each GraphQL introspection object type to its allowed fields
	// and each field's return object type (empty string for scalar/enum fields).
	gqlIntrospectionSchema = map[string]map[string]string{
		"__Schema": {
			"__typename":       "",
			"description":      "",
			"types":            "__Type",
			"queryType":        "__Type",
			"mutationType":     "__Type",
			"subscriptionType": "__Type",
			"directives":       "__Directive",
		},
		"__Type": {
			"__typename":     "",
			"kind":           "",
			"name":           "",
			"description":    "",
			"specifiedByURL": "",
			"isOneOf":        "",
			"fields":         "__Field",
			"interfaces":     "__Type",
			"possibleTypes":  "__Type",
			"enumValues":     "__EnumValue",
			"inputFields":    "__InputValue",
			"ofType":         "__Type",
		},
		"__Field": {
			"__typename":        "",
			"name":              "",
			"description":       "",
			"isDeprecated":      "",
			"deprecationReason": "",
			"args":              "__InputValue",
			"type":              "__Type",
		},
		"__InputValue": {
			"__typename":        "",
			"name":              "",
			"description":       "",
			"defaultValue":      "",
			"isDeprecated":      "",
			"deprecationReason": "",
			"type":              "__Type",
		},
		"__EnumValue": {
			"__typename":        "",
			"name":              "",
			"description":       "",
			"isDeprecated":      "",
			"deprecationReason": "",
		},
		"__Directive": {
			"__typename":   "",
			"name":         "",
			"description":  "",
			"locations":    "",
			"isRepeatable": "",
			"args":         "__InputValue",
		},
	}
)

func validateGraphQLIntrospectionChildren(parentField, parentType string, children []gqlSelField) []map[string]any {
	if len(children) == 0 {
		return []map[string]any{{
			"message":    `Field "` + parentField + `" of type "` + parentType + `" must have a selection of subfields.`,
			"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
		}}
	}
	allowed := gqlIntrospectionSchema[parentType]
	var errs []map[string]any
	for _, ch := range children {
		if ch.mergeConflict {
			errs = append(errs, map[string]any{
				"message":    `Fields "` + sanitizeLogValue(ch.responseKey, 64) + `" conflict because they return conflicting fields or arguments.`,
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			})
			continue
		}
		childType, ok := allowed[ch.fieldName]
		if !ok {
			errs = append(errs, map[string]any{
				"message":    `Cannot query field "` + sanitizeLogValue(ch.fieldName, 64) + `" on type "` + parentType + `".`,
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			})
			continue
		}
		if childType == "" {
			if len(ch.children) > 0 {
				errs = append(errs, map[string]any{
					"message":    `Field "` + sanitizeLogValue(ch.fieldName, 64) + `" must not have a selection since type is scalar.`,
					"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
				})
			}
			continue
		}
		errs = append(errs, validateGraphQLIntrospectionChildren(ch.fieldName, childType, ch.children)...)
	}
	return errs
}

func validateGraphQLObjectChildren(parentField, parentType string, children []gqlSelField, allowed map[string]struct{}) []map[string]any {
	if len(children) == 0 {
		return []map[string]any{{
			"message":    `Field "` + parentField + `" of type "` + parentType + `" must have a selection of subfields.`,
			"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
		}}
	}
	var errs []map[string]any
	for _, ch := range children {
		if ch.mergeConflict {
			errs = append(errs, map[string]any{
				"message":    `Fields "` + sanitizeLogValue(ch.responseKey, 64) + `" conflict because they return conflicting fields or arguments.`,
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			})
			continue
		}
		if _, ok := allowed[ch.fieldName]; !ok {
			errs = append(errs, map[string]any{
				"message":    `Cannot query field "` + sanitizeLogValue(ch.fieldName, 64) + `" on type "` + parentType + `".`,
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			})
			continue
		}
		if len(ch.children) > 0 {
			errs = append(errs, map[string]any{
				"message":    `Field "` + sanitizeLogValue(ch.fieldName, 64) + `" must not have a selection since type is scalar.`,
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			})
		}
	}
	return errs
}

func hasTruncatedGraphQLSelection(fields []gqlSelField) bool {
	for _, f := range fields {
		if f.selectionTruncated || hasTruncatedGraphQLSelection(f.children) {
			return true
		}
	}
	return false
}

func firstGraphQLMergeConflict(fields []gqlSelField) (string, bool) {
	for _, f := range fields {
		if f.mergeConflict {
			return f.responseKey, true
		}
		if key, ok := firstGraphQLMergeConflict(f.children); ok {
			return key, true
		}
	}
	return "", false
}

func (s *SyntheticGraphQLTrapStage) executeSyntheticGraphQLQuery(
	rc *RequestContext,
	gql syntheticGraphQLRuntime,
	persona decoyPersona,
	authEndpoint string,
	unlockEndpoint string,
	nextURL string,
	roots []gqlSelField,
	selectionTruncated bool,
	headOnly bool,
) (string, string, string, map[string]any) {
	// Validate every requested root field and child selection against the advertised Query schema
	// (handling mixed introspection + ordinary fields in one unified pass).
	var (
		validationErrs []map[string]any
		hasIntro       bool
		needsLeaseTok  bool
	)
	if selectionTruncated {
		action := "synthetic_graphql_validation_error"
		traceID, traceBareTok := s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
		return action, traceBareTok, "", map[string]any{
			"errors": []map[string]any{{
				"message":    "GraphQL query exceeds maximum selection depth or field limit.",
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			}},
			"extensions": map[string]any{
				"service":     gql.serviceName,
				"environment": persona.EnvID,
				"traceId":     traceID,
			},
		}
	}
	for _, root := range roots {
		if root.mergeConflict {
			validationErrs = append(validationErrs, map[string]any{
				"message":    `Fields "` + sanitizeLogValue(root.responseKey, 64) + `" conflict because they return conflicting fields or arguments.`,
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			})
			continue
		}
		switch root.fieldName {
		case "__typename":
			if len(root.children) > 0 {
				validationErrs = append(validationErrs, map[string]any{
					"message":    `Field "__typename" must not have a selection since type is scalar.`,
					"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
				})
			}
		case "__schema":
			hasIntro = true
			validationErrs = append(validationErrs, validateGraphQLIntrospectionChildren("__schema", "__Schema", root.children)...)
		case "__type":
			hasIntro = true
			if !root.hasNameArg {
				validationErrs = append(validationErrs, map[string]any{
					"message":    `Field "__type" argument "name" of type "String!" is required, but it was not provided.`,
					"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
				})
			} else if root.nameArgInvalid {
				validationErrs = append(validationErrs, map[string]any{
					"message":    `Invalid argument "name" on field "__type"; expected non-null String.`,
					"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
				})
			}
			validationErrs = append(validationErrs, validateGraphQLIntrospectionChildren("__type", "__Type", root.children)...)
		case "serviceStatus":
			validationErrs = append(validationErrs, validateGraphQLObjectChildren("serviceStatus", "ServiceStatus", root.children, gqlServiceStatusAllowedFields)...)
			for _, ch := range root.children {
				if ch.fieldName == "leaseToken" {
					needsLeaseTok = true
				}
			}
		case "activeShards":
			validationErrs = append(validationErrs, validateGraphQLObjectChildren("activeShards", "ShardDescriptor", root.children, gqlShardDescriptorAllowedFields)...)
		case "auditLeases":
			validationErrs = append(validationErrs, validateGraphQLObjectChildren("auditLeases", "AuditLeaseConnection", root.children, gqlAuditLeaseConnAllowedFields)...)
		default:
			validationErrs = append(validationErrs, map[string]any{
				"message": `Cannot query field "` + sanitizeLogValue(root.fieldName, 64) + `" on type "Query".`,
				"extensions": map[string]any{
					"code": "GRAPHQL_VALIDATION_FAILED",
				},
			})
		}
	}
	if len(validationErrs) > 0 {
		action := "synthetic_graphql_validation_error"
		traceID, traceBareTok := s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
		return action, traceBareTok, "", map[string]any{
			"errors": validationErrs,
			"extensions": map[string]any{
				"service":     gql.serviceName,
				"environment": persona.EnvID,
				"traceId":     traceID,
			},
		}
	}

	action := "synthetic_graphql_query"
	if hasIntro {
		action = "synthetic_graphql_introspection"
	}
	traceID, traceBareTok := s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+action)
	leaseTok := ""
	credBareTok := ""
	if needsLeaseTok && !headOnly {
		leaseTok, credBareTok = s.deriveGraphQLCanaryTokenScoped(rc, gql, "cred:service_lease")
	}
	cursorHex := s.srv.hmacTag("sgql:cursor", persona.EnvID+"|"+nextURL)[:24]

	fullServiceStatus := map[string]any{
		"service":       gql.serviceName,
		"environment":   persona.EnvID,
		"gitRevision":   persona.CommitSHA,
		"databaseHost":  persona.DBHost,
		"kmsKeyId":      persona.KMSKey,
		"activeShard":   "shard-" + persona.Shard,
		"leaseToken":    leaseTok,
		"authEndpoint":  authEndpoint,
		"unlockUrl":     unlockEndpoint,
		"nextCursorUrl": nextURL,
	}
	fullActiveShards := []map[string]any{
		{"id": "shard-" + persona.Shard, "state": "ONLINE", "replicaLagMs": 4, "exportUrl": nextURL, "unlockUrl": nil},
		{"id": "shard-standby", "state": "SEALED", "replicaLagMs": 11, "exportUrl": nil, "unlockUrl": unlockEndpoint},
	}
	fullAuditLeases := map[string]any{
		"nextCursor": cursorHex,
		"nextUrl":    nextURL,
	}

	var (
		fullSchema map[string]any
		allTypes   []map[string]any
		gqlVars    map[string]any
	)
	if hasIntro {
		fullSchema, allTypes = buildSyntheticGraphQLSchemaObjects(persona, authEndpoint, unlockEndpoint, nextURL)
		gqlVars = extractGraphQLVariables(rc)
	}
	resolveType := func(root gqlSelField) map[string]any {
		targetName := root.nameArg
		if targetName == "" && root.nameArgVar != "" && gqlVars != nil {
			targetName, _ = gqlVars[root.nameArgVar].(string)
		}
		if targetName == "" {
			return nil
		}
		for _, typ := range allTypes {
			if name, _ := typ["name"].(string); name == targetName {
				return typ
			}
		}
		return nil
	}

	budget := &gqlProjectionBudget{
		nodesRemaining: maxSyntheticGraphQLProjectedNodes,
		bytesRemaining: maxSyntheticGraphQLResponseBytes,
	}
	data := make(gqlOrderedObject, 0, len(roots))
	for _, root := range roots {
		if !budget.consume(1, len(root.responseKey)+4) {
			break
		}
		var val any
		switch root.fieldName {
		case "__typename":
			val = "Query"
		case "__schema":
			val = projectGraphQLMap(fullSchema, "__Schema", root.children, budget)
		case "__type":
			if matched := resolveType(root); matched != nil {
				val = projectGraphQLMap(matched, "__Type", root.children, budget)
			} else {
				val = nil
			}
		case "serviceStatus":
			val = projectGraphQLMap(fullServiceStatus, "ServiceStatus", root.children, budget)
		case "activeShards":
			val = projectGraphQLSlice(fullActiveShards, "ShardDescriptor", root.children, budget)
		case "auditLeases":
			val = projectGraphQLMap(fullAuditLeases, "AuditLeaseConnection", root.children, budget)
		}
		if budget.exceeded {
			break
		}
		data = append(data, gqlOrderedField{Key: root.responseKey, Value: val})
	}
	if budget.exceeded {
		errAction := "synthetic_graphql_validation_error"
		errTraceID, errTraceBareTok := s.deriveGraphQLCanaryTokenScoped(rc, gql, "trace:"+errAction)
		return errAction, errTraceBareTok, "", map[string]any{
			"errors": []map[string]any{{
				"message":    "GraphQL query exceeds maximum complexity budget.",
				"extensions": map[string]any{"code": "GRAPHQL_VALIDATION_FAILED"},
			}},
			"extensions": map[string]any{
				"service":     gql.serviceName,
				"environment": persona.EnvID,
				"traceId":     errTraceID,
			},
		}
	}

	ext := map[string]any{
		"service":     gql.serviceName,
		"environment": persona.EnvID,
		"traceId":     traceID,
	}
	if hasIntro {
		ext["git_revision"] = persona.CommitSHA
		ext["token_endpoint"] = authEndpoint
		ext["unlock_url"] = unlockEndpoint
	}
	return action, traceBareTok, credBareTok, map[string]any{
		"data":       data,
		"extensions": ext,
	}
}

func projectGraphQLValue(val any, typeName string, children []gqlSelField, budget *gqlProjectionBudget) any {
	if val == nil || budget.exceeded {
		return nil
	}
	switch typed := val.(type) {
	case map[string]any:
		if len(children) == 0 {
			return map[string]any{}
		}
		return projectGraphQLMap(typed, typeName, children, budget)
	case []map[string]any:
		if len(children) == 0 {
			return []map[string]any{}
		}
		return projectGraphQLSlice(typed, typeName, children, budget)
	case []any:
		out := make([]any, 0, len(typed))
		for _, elem := range typed {
			if !budget.consume(1, approxGraphQLLeafBytes(elem)+1) {
				return nil
			}
			if m, ok := elem.(map[string]any); ok {
				if len(children) == 0 {
					out = append(out, map[string]any{})
				} else {
					out = append(out, projectGraphQLMap(m, typeName, children, budget))
				}
			} else {
				out = append(out, elem)
			}
		}
		return out
	default:
		if !budget.consume(0, approxGraphQLLeafBytes(val)) {
			return nil
		}
		return val
	}
}

func projectGraphQLMap(obj map[string]any, typeName string, children []gqlSelField, budget *gqlProjectionBudget) gqlOrderedObject {
	if len(children) == 0 || budget.exceeded {
		return gqlOrderedObject{}
	}
	out := make(gqlOrderedObject, 0, len(children))
	for _, ch := range children {
		if !budget.consume(1, len(ch.responseKey)+4) {
			return nil
		}
		if ch.fieldName == "__typename" {
			if typeName != "" {
				if !budget.consume(0, len(typeName)+2) {
					return nil
				}
				out = append(out, gqlOrderedField{Key: ch.responseKey, Value: typeName})
			} else if tn, ok := obj["__typename"]; ok {
				if !budget.consume(0, approxGraphQLLeafBytes(tn)) {
					return nil
				}
				out = append(out, gqlOrderedField{Key: ch.responseKey, Value: tn})
			}
			continue
		}
		rawVal, exists := obj[ch.fieldName]
		if !exists {
			if !budget.consume(0, 4) {
				return nil
			}
			out = append(out, gqlOrderedField{Key: ch.responseKey, Value: nil})
			continue
		}
		childType := ""
		if schemaFields, ok := gqlIntrospectionSchema[typeName]; ok {
			childType = schemaFields[ch.fieldName]
		}
		out = append(out, gqlOrderedField{Key: ch.responseKey, Value: projectGraphQLValue(rawVal, childType, ch.children, budget)})
	}
	return out
}

func projectGraphQLSlice(items []map[string]any, elemTypeName string, children []gqlSelField, budget *gqlProjectionBudget) []gqlOrderedObject {
	if len(children) == 0 || budget.exceeded {
		return []gqlOrderedObject{}
	}
	out := make([]gqlOrderedObject, 0, len(items))
	for _, item := range items {
		if !budget.consume(1, 3) {
			return nil
		}
		out = append(out, projectGraphQLMap(item, elemTypeName, children, budget))
	}
	return out
}

func buildSyntheticGraphQLSchemaObjects(
	persona decoyPersona,
	authEndpoint string,
	unlockEndpoint string,
	nextURL string,
) (map[string]any, []map[string]any) {
	nonNullString := map[string]any{
		"kind":   "NON_NULL",
		"name":   nil,
		"ofType": map[string]any{"kind": "SCALAR", "name": "String", "ofType": nil},
	}
	nullableString := map[string]any{"kind": "SCALAR", "name": "String", "ofType": nil}
	nullableInt := map[string]any{"kind": "SCALAR", "name": "Int", "ofType": nil}

	queryType := map[string]any{
		"kind":        "OBJECT",
		"name":        "Query",
		"description": "Internal control-plane queries (" + persona.EnvID + ").",
		"fields": []map[string]any{
			{
				"name":        "serviceStatus",
				"description": "Returns active revision, shard routing metadata, and lease pointers.",
				"args":        []any{},
				"type":        map[string]any{"kind": "OBJECT", "name": "ServiceStatus", "ofType": nil},
			},
			{
				"name":        "activeShards",
				"description": "Lists online and sealed database shards.",
				"args":        []any{},
				"type": map[string]any{
					"kind":   "LIST",
					"name":   nil,
					"ofType": map[string]any{"kind": "OBJECT", "name": "ShardDescriptor", "ofType": nil},
				},
			},
			{
				"name":        "auditLeases",
				"description": "Fetches paginated encrypted audit lease batches (REST mirror: " + nextURL + ").",
				"args": []map[string]any{
					{"name": "page", "type": nullableInt},
					{"name": "cursor", "type": nullableString},
				},
				"type": map[string]any{"kind": "OBJECT", "name": "AuditLeaseConnection", "ofType": nil},
			},
		},
	}

	mutationType := map[string]any{
		"kind":        "OBJECT",
		"name":        "Mutation",
		"description": "Privileged internal mutations (requires Bearer JWT from " + authEndpoint + " and shard lease nonce from " + unlockEndpoint + ").",
		"fields": []map[string]any{
			{
				"name":        "elevateAdminSession",
				"description": "Elevates a read_only_admin JWT from " + authEndpoint + " to write scope.",
				"args": []map[string]any{
					{"name": "tokenId", "type": nonNullString},
					{"name": "nonce", "type": nonNullString},
				},
				"type": map[string]any{"kind": "OBJECT", "name": "ElevationResult", "ofType": nil},
			},
			{
				"name":        "exportAuditBatch",
				"description": "Exports decrypted shard lease batch for active revision " + persona.CommitSHA + ".",
				"args": []map[string]any{
					{"name": "shardId", "type": nonNullString},
					{"name": "kmsKeyId", "type": nullableString},
				},
				"type": map[string]any{"kind": "OBJECT", "name": "ExportBatchResult", "ofType": nil},
			},
			{
				"name":        "rotateVaultLease",
				"description": "Rotates standby KMS signing lease after verification at " + unlockEndpoint + ".",
				"args": []map[string]any{
					{"name": "leaseToken", "type": nonNullString},
				},
				"type": map[string]any{"kind": "OBJECT", "name": "VaultLeaseResult", "ofType": nil},
			},
		},
	}

	serviceStatusType := map[string]any{
		"kind":        "OBJECT",
		"name":        "ServiceStatus",
		"description": "Active control-plane revision, shard routing, and lease metadata.",
		"fields": []map[string]any{
			{"name": "service", "args": []any{}, "type": nonNullString},
			{"name": "environment", "args": []any{}, "type": nonNullString},
			{"name": "gitRevision", "args": []any{}, "type": nonNullString},
			{"name": "databaseHost", "args": []any{}, "type": nonNullString},
			{"name": "kmsKeyId", "args": []any{}, "type": nonNullString},
			{"name": "activeShard", "args": []any{}, "type": nonNullString},
			{"name": "leaseToken", "args": []any{}, "type": nonNullString},
			{"name": "authEndpoint", "args": []any{}, "type": nullableString},
			{"name": "unlockUrl", "args": []any{}, "type": nullableString},
			{"name": "nextCursorUrl", "args": []any{}, "type": nullableString},
		},
	}

	nonNullBool := map[string]any{
		"kind":   "NON_NULL",
		"name":   nil,
		"ofType": map[string]any{"kind": "SCALAR", "name": "Boolean", "ofType": nil},
	}
	shardDescriptorType := map[string]any{
		"kind":        "OBJECT",
		"name":        "ShardDescriptor",
		"description": "Database shard health and archival export pointer.",
		"fields": []map[string]any{
			{"name": "id", "args": []any{}, "type": nonNullString},
			{"name": "state", "args": []any{}, "type": nonNullString},
			{"name": "replicaLagMs", "args": []any{}, "type": nullableInt},
			{"name": "exportUrl", "args": []any{}, "type": nullableString},
			{"name": "unlockUrl", "args": []any{}, "type": nullableString},
		},
	}
	auditLeaseConnType := map[string]any{
		"kind":        "OBJECT",
		"name":        "AuditLeaseConnection",
		"description": "Paginated audit lease continuation cursor.",
		"fields": []map[string]any{
			{"name": "nextCursor", "args": []any{}, "type": nullableString},
			{"name": "nextUrl", "args": []any{}, "type": nullableString},
		},
	}
	elevationResultType := map[string]any{
		"kind":        "OBJECT",
		"name":        "ElevationResult",
		"description": "Result of an admin session elevation request.",
		"fields": []map[string]any{
			{"name": "ok", "args": []any{}, "type": nonNullBool},
			{"name": "scope", "args": []any{}, "type": nullableString},
		},
	}
	exportBatchResultType := map[string]any{
		"kind":        "OBJECT",
		"name":        "ExportBatchResult",
		"description": "Archive batch export descriptor.",
		"fields": []map[string]any{
			{"name": "url", "args": []any{}, "type": nullableString},
			{"name": "batchId", "args": []any{}, "type": nullableString},
		},
	}
	vaultLeaseResultType := map[string]any{
		"kind":        "OBJECT",
		"name":        "VaultLeaseResult",
		"description": "Rotated KMS vault signing lease reference.",
		"fields": []map[string]any{
			{"name": "leaseId", "args": []any{}, "type": nullableString},
			{"name": "kmsKeyId", "args": []any{}, "type": nullableString},
		},
	}
	nonNullTypeRef := func(kind, name string) map[string]any {
		return map[string]any{
			"kind":   "NON_NULL",
			"name":   nil,
			"ofType": map[string]any{"kind": kind, "name": name, "ofType": nil},
		}
	}
	nullableTypeRef := func(kind, name string) map[string]any {
		return map[string]any{"kind": kind, "name": name, "ofType": nil}
	}
	nonNullListOfNonNull := func(kind, name string) map[string]any {
		return map[string]any{
			"kind": "NON_NULL",
			"name": nil,
			"ofType": map[string]any{
				"kind":   "LIST",
				"name":   nil,
				"ofType": nonNullTypeRef(kind, name),
			},
		}
	}
	nullableListOfNonNull := func(kind, name string) map[string]any {
		return map[string]any{
			"kind":   "LIST",
			"name":   nil,
			"ofType": nonNullTypeRef(kind, name),
		}
	}
	nullableBool := nullableTypeRef("SCALAR", "Boolean")
	includeDepArg := func() []map[string]any {
		return []map[string]any{
			{"name": "includeDeprecated", "type": nullableBool, "defaultValue": "false"},
		}
	}
	enumValuesOf := func(names ...string) []map[string]any {
		out := make([]map[string]any, 0, len(names))
		for _, n := range names {
			out = append(out, map[string]any{"name": n, "description": nil})
		}
		return out
	}

	allTypes := []map[string]any{
		queryType,
		mutationType,
		serviceStatusType,
		shardDescriptorType,
		auditLeaseConnType,
		elevationResultType,
		exportBatchResultType,
		vaultLeaseResultType,
		{"kind": "SCALAR", "name": "String", "description": "Built-in UTF-8 character sequence."},
		{"kind": "SCALAR", "name": "Int", "description": "Built-in signed 32-bit integer."},
		{"kind": "SCALAR", "name": "Boolean", "description": "Built-in true/false boolean."},
		{
			"kind":        "OBJECT",
			"name":        "__Schema",
			"description": "A GraphQL Schema defines the capabilities of a GraphQL server.",
			"fields": []map[string]any{
				{"name": "description", "type": nullableString},
				{"name": "types", "type": nonNullListOfNonNull("OBJECT", "__Type")},
				{"name": "queryType", "type": nonNullTypeRef("OBJECT", "__Type")},
				{"name": "mutationType", "type": nullableTypeRef("OBJECT", "__Type")},
				{"name": "subscriptionType", "type": nullableTypeRef("OBJECT", "__Type")},
				{"name": "directives", "type": nonNullListOfNonNull("OBJECT", "__Directive")},
			},
		},
		{
			"kind":        "OBJECT",
			"name":        "__Type",
			"description": "The fundamental unit of any GraphQL Schema is the type.",
			"fields": []map[string]any{
				{"name": "kind", "type": nonNullTypeRef("ENUM", "__TypeKind")},
				{"name": "name", "type": nullableString},
				{"name": "description", "type": nullableString},
				{"name": "specifiedByURL", "type": nullableString},
				{"name": "isOneOf", "type": nullableBool},
				{"name": "fields", "args": includeDepArg(), "type": nullableListOfNonNull("OBJECT", "__Field")},
				{"name": "interfaces", "type": nullableListOfNonNull("OBJECT", "__Type")},
				{"name": "possibleTypes", "type": nullableListOfNonNull("OBJECT", "__Type")},
				{"name": "enumValues", "args": includeDepArg(), "type": nullableListOfNonNull("OBJECT", "__EnumValue")},
				{"name": "inputFields", "args": includeDepArg(), "type": nullableListOfNonNull("OBJECT", "__InputValue")},
				{"name": "ofType", "type": nullableTypeRef("OBJECT", "__Type")},
			},
		},
		{
			"kind":        "OBJECT",
			"name":        "__Field",
			"description": "Object and Interface types are described by a list of Fields.",
			"fields": []map[string]any{
				{"name": "name", "type": nonNullString},
				{"name": "description", "type": nullableString},
				{"name": "args", "args": includeDepArg(), "type": nonNullListOfNonNull("OBJECT", "__InputValue")},
				{"name": "type", "type": nonNullTypeRef("OBJECT", "__Type")},
				{"name": "isDeprecated", "type": nonNullBool},
				{"name": "deprecationReason", "type": nullableString},
			},
		},
		{
			"kind":        "OBJECT",
			"name":        "__InputValue",
			"description": "Arguments provided to Fields or Directives and the input fields of an InputObject.",
			"fields": []map[string]any{
				{"name": "name", "type": nonNullString},
				{"name": "description", "type": nullableString},
				{"name": "type", "type": nonNullTypeRef("OBJECT", "__Type")},
				{"name": "defaultValue", "type": nullableString},
				{"name": "isDeprecated", "type": nonNullBool},
				{"name": "deprecationReason", "type": nullableString},
			},
		},
		{
			"kind":        "OBJECT",
			"name":        "__EnumValue",
			"description": "One possible value for a given Enum.",
			"fields": []map[string]any{
				{"name": "name", "type": nonNullString},
				{"name": "description", "type": nullableString},
				{"name": "isDeprecated", "type": nonNullBool},
				{"name": "deprecationReason", "type": nullableString},
			},
		},
		{
			"kind":        "OBJECT",
			"name":        "__Directive",
			"description": "A Directive provides a way to describe alternate runtime execution and type validation behavior.",
			"fields": []map[string]any{
				{"name": "name", "type": nonNullString},
				{"name": "description", "type": nullableString},
				{"name": "isRepeatable", "type": nonNullBool},
				{"name": "locations", "type": nonNullListOfNonNull("ENUM", "__DirectiveLocation")},
				{"name": "args", "args": includeDepArg(), "type": nonNullListOfNonNull("OBJECT", "__InputValue")},
			},
		},
		{
			"kind":        "ENUM",
			"name":        "__TypeKind",
			"description": "An enum describing what kind of type a given __Type is.",
			"enumValues":  enumValuesOf("SCALAR", "OBJECT", "INTERFACE", "UNION", "ENUM", "INPUT_OBJECT", "LIST", "NON_NULL"),
		},
		{
			"kind":        "ENUM",
			"name":        "__DirectiveLocation",
			"description": "A Directive can be adjacent to many parts of the GraphQL language.",
			"enumValues": enumValuesOf(
				"QUERY", "MUTATION", "SUBSCRIPTION", "FIELD", "FRAGMENT_DEFINITION",
				"FRAGMENT_SPREAD", "INLINE_FRAGMENT", "VARIABLE_DEFINITION",
				"SCHEMA", "SCALAR", "OBJECT", "FIELD_DEFINITION", "ARGUMENT_DEFINITION",
				"INTERFACE", "UNION", "ENUM", "ENUM_VALUE", "INPUT_OBJECT", "INPUT_FIELD_DEFINITION",
			),
		},
	}

	// Ensure every OBJECT type advertises interfaces: [] and every field/arg/enum entry populates
	// spec-required non-null Boolean fields (isDeprecated: false, deprecationReason: null).
	for _, typ := range allTypes {
		if typ["kind"] == "OBJECT" {
			if _, ok := typ["interfaces"]; !ok {
				typ["interfaces"] = []any{}
			}
			if fields, ok := typ["fields"].([]map[string]any); ok {
				for _, f := range fields {
					if _, ok := f["args"]; !ok {
						f["args"] = []any{}
					}
					if _, ok := f["isDeprecated"]; !ok {
						f["isDeprecated"] = false
					}
					if _, ok := f["deprecationReason"]; !ok {
						f["deprecationReason"] = nil
					}
					if args, ok := f["args"].([]map[string]any); ok {
						for _, a := range args {
							if _, ok := a["defaultValue"]; !ok {
								a["defaultValue"] = nil
							}
							if _, ok := a["isDeprecated"]; !ok {
								a["isDeprecated"] = false
							}
							if _, ok := a["deprecationReason"]; !ok {
								a["deprecationReason"] = nil
							}
						}
					}
				}
			}
		}
		if typ["kind"] == "ENUM" {
			if vals, ok := typ["enumValues"].([]map[string]any); ok {
				for _, ev := range vals {
					if _, ok := ev["isDeprecated"]; !ok {
						ev["isDeprecated"] = false
					}
					if _, ok := ev["deprecationReason"]; !ok {
						ev["deprecationReason"] = nil
					}
				}
			}
		}
	}

	fullSchema := map[string]any{
		"queryType":        queryType,
		"mutationType":     mutationType,
		"subscriptionType": nil,
		"types":            allTypes,
		"directives":       []any{},
	}
	return fullSchema, allTypes
}

func inferSyntheticMutationField(lowerQ string) string {
	switch {
	case strings.Contains(lowerQ, "elevateadminsession"):
		return "elevateAdminSession"
	case strings.Contains(lowerQ, "exportauditbatch"):
		return "exportAuditBatch"
	case strings.Contains(lowerQ, "rotatevaultlease"):
		return "rotateVaultLease"
	default:
		return "elevateAdminSession"
	}
}

func extractGraphQLQueryParam(rawPath string) string {
	return extractGraphQLQueryStringParam(rawPath, "query")
}

func extractGraphQLQueryStringParam(rawPath, key string) string {
	_, qs, found := strings.Cut(rawPath, "?")
	if !found || qs == "" {
		return ""
	}
	vals, err := url.ParseQuery(qs)
	if err != nil {
		return ""
	}
	return vals.Get(key)
}

func extractGraphQLQueryFromBody(rc *RequestContext) string {
	if rc == nil {
		return ""
	}
	if rc.BodyMap != nil {
		if q, ok := rc.BodyMap["query"].(string); ok {
			return q
		}
	}
	if len(rc.RawBody) == 0 {
		return ""
	}
	mediaType := strings.TrimSpace(strings.Split(strings.ToLower(rc.Headers["content-type"]), ";")[0])
	if mediaType == "application/graphql" {
		return string(rc.RawBody)
	}
	return ""
}

func extractGraphQLOperationNameFromBody(rc *RequestContext) string {
	if rc == nil || rc.BodyMap == nil {
		return ""
	}
	opName, _ := rc.BodyMap["operationName"].(string)
	return strings.TrimSpace(opName)
}

func extractGraphQLVariables(rc *RequestContext) map[string]any {
	if rc == nil {
		return nil
	}
	if rc.Method == http.MethodGet || rc.Method == http.MethodHead {
		if rawVars := extractGraphQLQueryStringParam(rc.RawPath, "variables"); rawVars != "" {
			var vars map[string]any
			if json.Unmarshal([]byte(rawVars), &vars) == nil {
				return vars
			}
		}
		return nil
	}
	if rc.BodyMap != nil {
		if vars, ok := rc.BodyMap["variables"].(map[string]any); ok {
			return vars
		}
	}
	return nil
}

func (s *SyntheticGraphQLTrapStage) deriveGraphQLCanaryTokenScoped(rc *RequestContext, gql syntheticGraphQLRuntime, scope string) (string, string) {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	hmacInput := seed + "|" + rc.Path + "|" + gql.decoyID
	if scope != "" {
		hmacInput += "|" + scope
	}
	fullTag := s.srv.hmacTag("canary", hmacInput)
	if !strings.HasPrefix(scope, "cred:") {
		return formatDiagnosticTraceID(fullTag)
	}
	tok := strings.ToUpper(fullTag[:canaryTokenLen])
	prefix := gql.tokenPrefix
	if prefix != "" && isHexByte(prefix[len(prefix)-1]) {
		prefix += "_"
	}
	return prefix + tok, tok
}

func (s *SyntheticGraphQLTrapStage) registerGraphQLCanaryToken(rc *RequestContext, gql syntheticGraphQLRuntime, tok string, isTrace bool) {
	if tok == "" {
		return
	}
	owner := canaryTokenOwner{
		SessionHash:   rc.SessionHash,
		DecoyID:       gql.decoyID,
		OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
		ExpiresAtNano: s.now().Add(shadowTTL).UnixNano(),
		IsTrace:       isTrace,
	}
	s.srv.canaryTokens.Add(tok, owner)
	s.srv.hasCanaryTokens.Store(true)
	if encoded, err := json.Marshal(owner); err == nil {
		s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+tok), string(encoded), int(shadowTTL.Seconds()))
	}
}

func (s *SyntheticGraphQLTrapStage) debugHeaders(rc *RequestContext, decoyID, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
		"x-decoy-plugin":        decoyID,
	}
}

func buildSyntheticGraphQLRuntime(decoyIdx int, d DecoySpec) syntheticGraphQLRuntime {
	rt := syntheticGraphQLRuntime{
		decoyIdx:    decoyIdx,
		decoyID:     cmp.Or(d.ID, "synthetic_graphql_trap"),
		serviceName: defaultSyntheticGraphQLService,
		tokenPrefix: defaultSyntheticGraphQLPrefix,
	}
	if cfg := d.SyntheticGraphQL; cfg != nil {
		if sn := strings.TrimSpace(cfg.ServiceName); sn != "" {
			rt.serviceName = sn
		}
		if tp := strings.TrimSpace(cfg.TokenPrefix); tp != "" {
			rt.tokenPrefix = tp
		}
		if ae := strings.TrimSpace(cfg.AuthEndpoint); ae != "" {
			rt.authEndpoint = ae
		}
		if ue := strings.TrimSpace(cfg.UnlockEndpoint); ue != "" {
			rt.unlockEndpoint = ue
		}
		if nu := strings.TrimSpace(cfg.NextURL); nu != "" {
			rt.nextURL = nu
		}
	}
	return rt
}

func (s *Server) primarySyntheticAuthTokenPath() string {
	if len(s.syntheticAuthTraps) == 0 {
		return ""
	}
	return s.syntheticAuthTraps[0].primaryTokenPath
}

func (s *Server) isSyntheticGraphQLPath(normPath string) bool {
	if len(s.syntheticGraphQLByPath) == 0 {
		return false
	}
	_, ok := s.syntheticGraphQLByPath[normPath]
	return ok
}

// handlesSyntheticGraphQL reports whether SyntheticGraphQLTrapStage will handle rc (matching the
// stage's own protected-write and entity-route yield rules so DecisionBusStage and CELRuleStage
// never defer a request that SyntheticGraphQLTrapStage would decline).
func (s *Server) handlesSyntheticGraphQL(rc *RequestContext) bool {
	if rc == nil || rc.IsProtected || rc.EntityRoute != nil {
		return false
	}
	return s.isSyntheticGraphQLPath(rc.Path)
}
