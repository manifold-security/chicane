package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func loadSyntheticGraphQLTestPolicy(t *testing.T) *PolicySubset {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "synthetic_graphql_test.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
name: synthetic-graphql-test
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
decoys:
  - id: backup-unlock-near-miss-gate
    type: near_miss_gate
    paths:
      - /api/v2/internal/backup-unlock
  - id: internal-auth-jwt-trap
    type: synthetic_auth_trap
    paths:
      - /api/internal/auth/token
    synthetic_auth:
      token_prefix: jwt_
      protected_read_paths:
        - /api/internal/admin/session
  - id: internal-graphql-trap
    type: synthetic_graphql_trap
    paths:
      - /internal/graphql
      - /api/v2/graphql
    synthetic_graphql:
      service_name: InternalSettlementGraph
      token_prefix: gql_
      auth_endpoint: /api/internal/auth/token
      unlock_endpoint: /api/v2/internal/backup-unlock
      next_url: /api/v2/internal/audit-leases?page=1
  - id: payout-shadow
    type: stateful_shadow_crud
    paths:
      - /api/payout
    confirmation_prefix: SHD-
`), 0o600))
	pol, err := LoadPolicy(path)
	require.NoError(t, err)
	return pol
}

func TestSyntheticGraphQLTrapIntrospectionMutationsAndCanaryReplay(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticGraphQLTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.190",
		"cookie":                   "sid=gql-attacker-1",
		"content-type":             "application/json",
		"user-agent":               "python-httpx/0.28.1",
	}

	// 1. OPTIONS returns 204 without tainting; PUT returns 405; GET without query returns 400 with canary traceId.
	_, decOpt := srv.EvaluateHTTPHeaders(http.MethodOptions, "/internal/graphql", map[string]string{
		"x-envoy-external-address": "198.51.100.191",
		"cookie":                   "sid=gql-options",
	}, true)
	must.Equal(HTTPActionImmediate, decOpt.Action)
	is.Equal(http.StatusNoContent, decOpt.Immediate.StatusCode)
	is.False(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=gql-options"})))

	_, decPut := srv.EvaluateHTTPHeaders(http.MethodPut, "/internal/graphql", hdrs, true)
	must.Equal(HTTPActionImmediate, decPut.Action)
	is.Equal(http.StatusMethodNotAllowed, decPut.Immediate.StatusCode)

	_, decGetEmpty := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/graphql", hdrs, true)
	must.Equal(HTTPActionImmediate, decGetEmpty.Action)
	is.Equal(http.StatusBadRequest, decGetEmpty.Immediate.StatusCode)
	is.Contains(string(decGetEmpty.Immediate.Body), `"GRAPHQL_PARSE_FAILED"`)

	// 2. POST __schema introspection returns spec-compliant GraphQL schema advertising tempting mutations
	//    and a registered gql_ canary traceId.
	rcIntro, decIntroHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	must.True(decIntroHdr.BufferBody)
	decIntro := srv.EvaluateHTTPBody(rcIntro, []byte(`{"query":"query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name fields { name } } } }"}`), false)
	must.Equal(HTTPActionImmediate, decIntro.Action)
	is.Equal(http.StatusOK, decIntro.Immediate.StatusCode)
	is.True(rcIntro.DeceptionResponse)
	is.Equal("synthetic_graphql_introspection", decIntro.Immediate.Headers["x-defense-action"])

	var introResp map[string]any
	must.NoError(json.Unmarshal(decIntro.Immediate.Body, &introResp))
	dataObj, _ := introResp["data"].(map[string]any)
	schemaObj, _ := dataObj["__schema"].(map[string]any)
	must.NotNil(schemaObj)
	is.Contains(string(decIntro.Immediate.Body), "elevateAdminSession")
	is.Contains(string(decIntro.Immediate.Body), "exportAuditBatch")
	is.Contains(string(decIntro.Immediate.Body), "rotateVaultLease")
	extObj, _ := introResp["extensions"].(map[string]any)
	traceID, _ := extObj["traceId"].(string)
	is.Regexp(`^tr-[0-9a-f]{8}-[0-9a-f]{12}$`, traceID)
	is.Equal(int64(2), srv.StatsSnapshot()["synthetic_graphql_queries"])
	is.Contains(srv.PrometheusMetrics(), `extproc_deceptions_total{kind="synthetic_graphql",policy="`+srv.pol.Name+`"} 2`)

	// 3. Unauthenticated mutation returns GraphQL UNAUTHENTICATED steering toward /api/internal/auth/token.
	rcMut1, decMut1Hdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/graphql", hdrs, false)
	must.True(decMut1Hdr.BufferBody)
	decMut1 := srv.EvaluateHTTPBody(rcMut1, []byte(`{"query":"mutation { elevateAdminSession(tokenId:\"x\", nonce:\"y\") { ok } }"}`), false)
	must.Equal(HTTPActionImmediate, decMut1.Action)
	is.Equal(http.StatusOK, decMut1.Immediate.StatusCode)
	is.Equal("synthetic_graphql_mutation_unauthenticated", decMut1.Immediate.Headers["x-defense-action"])
	is.Contains(string(decMut1.Immediate.Body), `"UNAUTHENTICATED"`)
	is.Contains(string(decMut1.Immediate.Body), `/api/internal/auth/token`)

	// 4. Mint a synthetic JWT on /api/internal/auth/token, then present it on /api/v2/graphql mutation
	//    with spoofed Sec-Fetch-Site: cross-site -> returns ELEVATION_REQUIRED steering to near_miss_gate
	//    AND enforces CanaryReplayEnforced + session shadowing.
	rcMint, decMintHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
	must.True(decMintHdr.BufferBody)
	decMint := srv.EvaluateHTTPBody(rcMint, []byte(`{"email":"gql@example.local"}`), false)
	must.Equal(HTTPActionImmediate, decMint.Action)
	var mintBody map[string]any
	must.NoError(json.Unmarshal(decMint.Immediate.Body, &mintBody))
	jwtTok, _ := mintBody["access_token"].(string)
	must.NotEmpty(jwtTok)

	mutAuthHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.192",
		"cookie":                   "sid=gql-jwt-xorigin",
		"content-type":             "application/json",
		"authorization":            "Bearer " + jwtTok,
		"sec-fetch-site":           "cross-site",
		"origin":                   "https://evil.example",
	}
	rcMut2, decMut2Hdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/graphql", mutAuthHdrs, false)
	must.True(decMut2Hdr.BufferBody)
	decMut2 := srv.EvaluateHTTPBody(rcMut2, []byte(`{"query":"mutation { exportAuditBatch(shardId:\"shard-01\") { url } }"}`), false)
	must.Equal(HTTPActionImmediate, decMut2.Action)
	is.Equal(http.StatusOK, decMut2.Immediate.StatusCode)
	is.Equal("synthetic_graphql_mutation_elevation_required", decMut2.Immediate.Headers["x-defense-action"])
	is.Contains(string(decMut2.Immediate.Body), `"ELEVATION_REQUIRED"`)
	is.Contains(string(decMut2.Immediate.Body), `/api/v2/internal/backup-unlock`)
	is.True(rcMut2.CanaryReplayEnforced)
	is.True(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=gql-jwt-xorigin"})))

	// 5. Replaying the registered gql_ traceId canary on a real protected write in a clean session
	//    triggers CanaryTokenReplay and shadow containment.
	replayHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.193",
		"cookie":                   "sid=gql-clean-replay",
		"content-type":             "application/json",
		"x-api-key":                traceID,
	}
	rcRep, decRepHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", replayHdrs, false)
	if decRepHdr.BufferBody {
		decRepHdr = srv.EvaluateHTTPBody(rcRep, []byte(`{"amount":100}`), false)
	}
	must.Equal(HTTPActionImmediate, decRepHdr.Action)
	is.Equal("shadow_fake_win", decRepHdr.Immediate.Headers["x-defense-action"])
	is.True(rcRep.CanaryReplayEnforced)

	// 6. __typename on a normal query must NOT trigger __type introspection, selection sets are
	//    projected strictly (no unrequested fields, leaseToken != extensions.traceId, unknown root
	//    fields return GRAPHQL_VALIDATION_FAILED), and header-phase oversized Content-Length rejects 413.
	rcTypename, decTypenameHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	must.True(decTypenameHdr.BufferBody)
	decTypename := srv.EvaluateHTTPBody(rcTypename, []byte(`{"query":"{ status: serviceStatus { __typename environment leaseToken } }"}`), false)
	must.Equal(HTTPActionImmediate, decTypename.Action)
	is.Equal("synthetic_graphql_query", decTypename.Immediate.Headers["x-defense-action"])
	is.NotContains(string(decTypename.Immediate.Body), `"__type"`)
	var statusResp map[string]any
	must.NoError(json.Unmarshal(decTypename.Immediate.Body, &statusResp))
	statusData, _ := statusResp["data"].(map[string]any)
	is.NotContains(statusData, "activeShards", "unrequested root field activeShards must not be returned")
	statusObj, _ := statusData["status"].(map[string]any)
	must.NotNil(statusObj)
	is.Equal("ServiceStatus", statusObj["__typename"])
	is.NotContains(statusObj, "databaseHost", "unrequested child field databaseHost must not be returned")
	leaseTok, _ := statusObj["leaseToken"].(string)
	statusExt, _ := statusResp["extensions"].(map[string]any)
	statusTraceID, _ := statusExt["traceId"].(string)
	is.True(strings.HasPrefix(leaseTok, "gql_"))
	is.Regexp(`^tr-[0-9a-f]{8}-[0-9a-f]{12}$`, statusTraceID)
	is.NotEqual(leaseTok, statusTraceID, "serviceStatus.leaseToken must be distinct from extensions.traceId")

	// Minimal __schema introspection returns ONLY the requested fields (types { name description }).
	rcMinIntro, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decMinIntro := srv.EvaluateHTTPBody(rcMinIntro, []byte(`{"query":"{ __schema { types { name description } } }"}`), false)
	must.Equal(HTTPActionImmediate, decMinIntro.Action)
	var minIntro map[string]any
	must.NoError(json.Unmarshal(decMinIntro.Immediate.Body, &minIntro))
	minData, _ := minIntro["data"].(map[string]any)
	minSchema, _ := minData["__schema"].(map[string]any)
	is.Len(minSchema, 1, "__schema must only include the selected 'types' field")
	is.NotContains(minSchema, "directives")
	is.NotContains(minSchema, "mutationType")
	minTypes, _ := minSchema["types"].([]any)
	must.NotEmpty(minTypes)
	firstType, _ := minTypes[0].(map[string]any)
	is.NotContains(firstType, "fields", "unrequested type subfield 'fields' must not be returned")
	is.Contains(firstType, "name")
	is.Contains(firstType, "description")

	// Unknown root field, missing object subselection, unknown child field, and duplicate op name fail validation.
	rcUnknown, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decUnknown := srv.EvaluateHTTPBody(rcUnknown, []byte(`{"query":"{ currentSession { id role } }"}`), false)
	must.Equal(HTTPActionImmediate, decUnknown.Action)
	is.Equal("synthetic_graphql_validation_error", decUnknown.Immediate.Headers["x-defense-action"])
	is.Contains(string(decUnknown.Immediate.Body), `Cannot query field \"currentSession\" on type \"Query\".`)
	is.NotContains(string(decUnknown.Immediate.Body), `"serviceStatus"`)
	is.NotContains(string(decUnknown.Immediate.Body), `"activeShards"`)

	rcMissingSub, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decMissingSub := srv.EvaluateHTTPBody(rcMissingSub, []byte(`{"query":"{ serviceStatus }"}`), false)
	is.Equal("synthetic_graphql_validation_error", decMissingSub.Immediate.Headers["x-defense-action"])
	is.Contains(string(decMissingSub.Immediate.Body), `must have a selection of subfields`)

	rcBadChild, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decBadChild := srv.EvaluateHTTPBody(rcBadChild, []byte(`{"query":"{ serviceStatus { nonexistent } }"}`), false)
	is.Equal("synthetic_graphql_validation_error", decBadChild.Immediate.Headers["x-defense-action"])
	is.Contains(string(decBadChild.Immediate.Body), `Cannot query field \"nonexistent\" on type \"ServiceStatus\".`)

	// Mixed introspection + ordinary field query resolves both in a single data object, and __schema includes __Schema.
	rcMixed, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decMixed := srv.EvaluateHTTPBody(rcMixed, []byte(`{"query":"{ __schema { types { name } } serviceStatus { service } }"}`), false)
	is.Equal(http.StatusOK, decMixed.Immediate.StatusCode)
	is.Contains(string(decMixed.Immediate.Body), `"__Schema"`)
	is.Contains(string(decMixed.Immediate.Body), `"InternalSettlementGraph"`)

	// Aliased mutation error path uses the response key, not the schema field name.
	rcAliasMut, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decAliasMut := srv.EvaluateHTTPBody(rcAliasMut, []byte(`{"query":"mutation { aliasedRot: rotateVaultLease(leaseToken:\"x\") { leaseId } }"}`), false)
	is.Contains(string(decAliasMut.Immediate.Body), `"path":["aliasedRot"]`)

	// Full canonical graphql-js getIntrospectionQuery() (13 levels deep via types -> fields ->
	// args -> type -> ofType×7 -> kind/name) succeeds with zero errors and strictly projected fields.
	const fullGraphQLJSIntrospection = `
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types { ...FullType }
    directives { name description locations args { ...InputValue } }
  }
}
fragment FullType on __Type {
  kind
  name
  description
  fields(includeDeprecated: true) {
    name
    description
    args { ...InputValue }
    type { ...TypeRef }
    isDeprecated
    deprecationReason
  }
  inputFields { ...InputValue }
  interfaces { ...TypeRef }
  enumValues(includeDeprecated: true) {
    name
    description
    isDeprecated
    deprecationReason
  }
  possibleTypes { ...TypeRef }
}
fragment InputValue on __InputValue {
  name
  description
  type { ...TypeRef }
  defaultValue
}
fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
              }
            }
          }
        }
      }
    }
  }
}`
	fullIntroBody, err := json.Marshal(map[string]any{"query": fullGraphQLJSIntrospection, "operationName": "IntrospectionQuery"})
	must.NoError(err)
	rcFullIntro, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decFullIntro := srv.EvaluateHTTPBody(rcFullIntro, fullIntroBody, false)
	is.Equal(http.StatusOK, decFullIntro.Immediate.StatusCode)
	is.NotContains(string(decFullIntro.Immediate.Body), `"errors"`, "full graphql-js getIntrospectionQuery must succeed without truncation errors")
	is.Contains(string(decFullIntro.Immediate.Body), `"ServiceStatus"`)
	is.Contains(string(decFullIntro.Immediate.Body), `"elevateAdminSession"`)
	is.NotContains(string(decFullIntro.Immediate.Body), `"isDeprecated":null`, "non-null Boolean! isDeprecated must never project as null")
	is.Contains(string(decFullIntro.Immediate.Body), `"isDeprecated":false`)
	is.Contains(string(decFullIntro.Immediate.Body), `"interfaces":[]`)

	// Built-in introspection meta-types expose real field lists matching the validator.
	rcMetaType, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decMetaType := srv.EvaluateHTTPBody(rcMetaType, []byte(`{"query":"{ __type(name: \"__Type\") { fields { name isDeprecated } } }"}`), false)
	is.Equal(http.StatusOK, decMetaType.Immediate.StatusCode)
	is.Contains(string(decMetaType.Immediate.Body), `"ofType"`)
	is.Contains(string(decMetaType.Immediate.Body), `"isDeprecated":false`)

	// GraphQL §2.9.4 string literal decoding: braced `\u{...}` escapes (including 8-digit zero-padded)
	// and indented block strings resolve the exact target type, while invalid surrogate/out-of-range
	// escapes fail lexing with GRAPHQL_PARSE_FAILED.
	rcUnicodeType, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decUnicodeType := srv.EvaluateHTTPBody(rcUnicodeType, []byte(`{"query":"{ u: __type(name: \"\\u{00000053}erviceStatus\") { name } b: __type(name: \"\"\"\n  ServiceStatus\n\"\"\") { name } }"}`), false)
	is.Equal(http.StatusOK, decUnicodeType.Immediate.StatusCode)
	var unicodeEnv map[string]any
	must.NoError(json.Unmarshal(decUnicodeType.Immediate.Body, &unicodeEnv))
	uData, _ := unicodeEnv["data"].(map[string]any)
	uObj, _ := uData["u"].(map[string]any)
	bObj, _ := uData["b"].(map[string]any)
	is.Equal("ServiceStatus", uObj["name"])
	is.Equal("ServiceStatus", bObj["name"])

	for _, badEsc := range []string{
		`{"query":"{ __type(name: \"\\uD800\") { name } }"}`,
		`{"query":"{ __type(name: \"\\u{110000}\") { name } }"}`,
	} {
		rcBadEsc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
		decBadEsc := srv.EvaluateHTTPBody(rcBadEsc, []byte(badEsc), false)
		is.Equal(http.StatusBadRequest, decBadEsc.Immediate.StatusCode)
		is.Contains(string(decBadEsc.Immediate.Body), `"GRAPHQL_PARSE_FAILED"`)
	}
	decodedEmoji, okEmoji := decodeGraphQLStringLiteral(`"\uD83D\uDE00"`)
	is.True(okEmoji)
	is.Equal("😀", decodedEmoji)

	// Aliased introspection fan-out exceeding maxSyntheticGraphQLProjectedNodes is rejected with
	// GRAPHQL_VALIDATION_FAILED instead of expanding an unbounded response.
	var fanout strings.Builder
	fanout.WriteString("{ ")
	for i := range 20 {
		fanout.WriteString("s")
		fanout.WriteString(string(rune('a' + i)))
		fanout.WriteString(": __schema { types { kind name description fields { name description isDeprecated deprecationReason args { name description defaultValue type { kind name ofType { kind name } } } type { kind name ofType { kind name } } } } } ")
	}
	fanout.WriteString("}")
	fanoutBody, err := json.Marshal(map[string]any{"query": fanout.String()})
	must.NoError(err)
	rcFanout, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decFanout := srv.EvaluateHTTPBody(rcFanout, fanoutBody, false)
	is.Equal(http.StatusOK, decFanout.Immediate.StatusCode)
	is.Contains(string(decFanout.Immediate.Body), `"GRAPHQL_VALIDATION_FAILED"`)
	is.Contains(string(decFanout.Immediate.Body), `maximum complexity budget`)

	// GraphQL responses preserve the caller's exact field selection order (GraphQL spec §6.3.2)
	// rather than sorting keys alphabetically.
	rcOrder, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decOrder := srv.EvaluateHTTPBody(rcOrder, []byte(`{"query":"{ serviceStatus { gitRevision environment } activeShards { state id } }"}`), false)
	must.Equal(http.StatusOK, decOrder.Immediate.StatusCode)
	orderBody := string(decOrder.Immediate.Body)
	is.Less(strings.Index(orderBody, `"serviceStatus"`), strings.Index(orderBody, `"activeShards"`), "root fields must preserve caller order")
	is.Less(strings.Index(orderBody, `"gitRevision"`), strings.Index(orderBody, `"environment"`), "nested object fields must preserve caller order")
	is.Less(strings.Index(orderBody, `"state"`), strings.Index(orderBody, `"id"`), "slice item fields must preserve caller order")

	// GraphiQL TypeRef fragment introspection query projects strictly without over-disclosing sibling keys.
	const typeRefQuery = `query IntrospectionQuery { __schema { types { kind name fields { name type { ...TypeRef } } } } } fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name } } }`
	typeRefBody, err := json.Marshal(map[string]any{"query": typeRefQuery, "operationName": "IntrospectionQuery"})
	must.NoError(err)
	rcTypeRef, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decTypeRef := srv.EvaluateHTTPBody(rcTypeRef, typeRefBody, false)
	is.Equal(http.StatusOK, decTypeRef.Immediate.StatusCode)
	is.NotContains(string(decTypeRef.Immediate.Body), `"description":`, "projected TypeRef introspection must not over-disclose unrequested description key")
	is.NotContains(string(decTypeRef.Immediate.Body), `"args":`, "projected TypeRef introspection must not over-disclose unrequested args key")
	is.Contains(string(decTypeRef.Immediate.Body), `"ofType"`)

	// Selections deeper than maxGQLTrapCaptureDepth (>20 levels) return GRAPHQL_VALIDATION_FAILED
	// rather than returning unprojected objects beyond the capture boundary.
	deepQuery := `{ __schema { types { fields { type { ` + strings.Repeat(`ofType { `, 17) + `name` + strings.Repeat(` }`, 17) + ` } } } } }`
	deepBody, err := json.Marshal(map[string]any{"query": deepQuery})
	must.NoError(err)
	rcDeep, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decDeep := srv.EvaluateHTTPBody(rcDeep, deepBody, false)
	is.Equal(http.StatusOK, decDeep.Immediate.StatusCode)
	is.Contains(string(decDeep.Immediate.Body), `"GRAPHQL_VALIDATION_FAILED"`)
	is.Contains(string(decDeep.Immediate.Body), `maximum selection depth`)

	// __type resolves from its parsed name argument (not substring matching raw query comments/strings),
	// supports multiple aliased __type fields and variables, validates unknown introspection subfields,
	// and emits nested __typename.
	rcTypeComment, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decTypeComment := srv.EvaluateHTTPBody(rcTypeComment, []byte(`{"query":"# \"Query\"\n{ missing: __type(name: \"NonExistent\") { name } q: __type(name: \"Query\") { __typename name } m: __type(name: $t) { name } }","variables":{"t":"Mutation"}}`), false)
	is.Equal(http.StatusOK, decTypeComment.Immediate.StatusCode)
	var typeCommentEnv map[string]any
	must.NoError(json.Unmarshal(decTypeComment.Immediate.Body, &typeCommentEnv))
	tcData, _ := typeCommentEnv["data"].(map[string]any)
	is.Nil(tcData["missing"], "comment containing \"Query\" must not match __type(name: \"NonExistent\")")
	tcQ, _ := tcData["q"].(map[string]any)
	is.Equal("Query", tcQ["name"])
	is.Equal("__Type", tcQ["__typename"])
	tcM, _ := tcData["m"].(map[string]any)
	is.Equal("Mutation", tcM["name"])

	rcIntroUnknown, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decIntroUnknown := srv.EvaluateHTTPBody(rcIntroUnknown, []byte(`{"query":"{ __schema { types { fields { bogusField } } } }"}`), false)
	is.Contains(string(decIntroUnknown.Immediate.Body), `Cannot query field \"bogusField\" on type \"__Field\".`)

	rcIntroMissingSub, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decIntroMissingSub := srv.EvaluateHTTPBody(rcIntroMissingSub, []byte(`{"query":"{ __schema { queryType } }"}`), false)
	is.Contains(string(decIntroMissingSub.Immediate.Body), `Field \"queryType\" of type \"__Type\" must have a selection of subfields.`)

	rcIntroTypename, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decIntroTypename := srv.EvaluateHTTPBody(rcIntroTypename, []byte(`{"query":"{ __schema { __typename queryType { __typename fields { __typename type { __typename } } } } }"}`), false)
	is.Equal(http.StatusOK, decIntroTypename.Immediate.StatusCode)
	is.Contains(string(decIntroTypename.Immediate.Body), `"__typename":"__Schema"`)
	is.Contains(string(decIntroTypename.Immediate.Body), `"__typename":"__Type"`)
	is.Contains(string(decIntroTypename.Immediate.Body), `"__typename":"__Field"`)

	// Duplicate operation names are rejected across both trap and shadow validation paths (GraphQL spec §5.2.1.1).
	dupStatus, _ := validateAndInspectGraphQLDocument(`query A { a } query A { b }`, "A")
	is.Equal(gqlDocSyntaxError, dupStatus)

	// Issuing leaseToken logs defense.token_fingerprint matching CanaryReplayStage so replays stitch
	// back to the GraphQL issuance event, while retaining defense.trace_token_fingerprint.
	var logBuf bytes.Buffer
	logSrv := NewServer(pol, slog.New(slog.NewJSONHandler(&logBuf, nil)), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = logSrv.Close() })
	rcLeaseLog, _ := logSrv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decLeaseLog := logSrv.EvaluateHTTPBody(rcLeaseLog, []byte(`{"query":"{ serviceStatus { leaseToken } }"}`), false)
	must.Equal(http.StatusOK, decLeaseLog.Immediate.StatusCode)
	var leaseEnv map[string]any
	must.NoError(json.Unmarshal(decLeaseLog.Immediate.Body, &leaseEnv))
	leaseData, _ := leaseEnv["data"].(map[string]any)
	leaseSS, _ := leaseData["serviceStatus"].(map[string]any)
	issuedLeaseTok, _ := leaseSS["leaseToken"].(string)
	must.True(strings.HasPrefix(issuedLeaseTok, "gql_"))
	is.Regexp(`^gql_[0-9A-Za-z]{32}$`, issuedLeaseTok)
	leaseBareUpper, okDec := logSrv.extractOpaqueB62CanaryFromCredential(issuedLeaseTok)
	must.True(okDec)
	wantLeaseFP := logSrv.canaryTokenFingerprint(leaseBareUpper)
	issuanceLog := logBuf.String()
	is.Contains(issuanceLog, `"defense.token_fingerprint":"`+wantLeaseFP+`"`)
	is.Contains(issuanceLog, `"defense.trace_token_fingerprint":"`)

	logBuf.Reset()
	_, _ = logSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/health", map[string]string{
		"x-envoy-external-address": "198.51.100.199",
		"cookie":                   "sid=gql-replay-stitch",
		"authorization":            "Bearer " + issuedLeaseTok,
	}, true)
	is.Contains(logBuf.String(), `"defense.token_fingerprint":"`+wantLeaseFP+`"`, "replayed leaseToken must emit identical defense.token_fingerprint")

	beforeOversized := srv.stats.OversizedBodies.Load()
	bigHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.193",
		"cookie":                   "sid=gql-oversized",
		"content-type":             "application/json",
		"content-length":           "999999",
	}
	_, decBig := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", bigHdrs, false)
	must.Equal(HTTPActionImmediate, decBig.Action)
	is.Equal(http.StatusRequestEntityTooLarge, decBig.Immediate.StatusCode)
	is.Equal(beforeOversized+1, srv.stats.OversizedBodies.Load())
}

func TestSyntheticGraphQLTrapObserveValidationAndGRPC(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticGraphQLTestPolicy(t)
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	shadowSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() {
		_ = obsSrv.Close()
		_ = shadowSrv.Close()
	})

	// 1. Observe mode passes through without immediate response or body buffering.
	_, decObsOpt := obsSrv.EvaluateHTTPHeaders(http.MethodOptions, "/internal/graphql", map[string]string{
		"x-envoy-external-address": "198.51.100.194",
		"cookie":                   "sid=obs-gql-opt",
	}, true)
	is.Equal(HTTPActionContinue, decObsOpt.Action)

	_, decObsPost := obsSrv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", map[string]string{
		"x-envoy-external-address": "198.51.100.194",
		"cookie":                   "sid=obs-gql-post",
		"content-type":             "application/json",
	}, false)
	is.Equal(HTTPActionContinue, decObsPost.Action)
	is.False(decObsPost.BufferBody)

	// 2. ForwardAuth compatibility rejects synthetic_graphql_trap.
	faPol := &PolicySubset{
		Name:  "gql-fa",
		Hosts: []string{"fa.example.test"},
		Decoys: []DecoySpec{
			{ID: "gql", Type: "synthetic_graphql_trap", Paths: []string{"/internal/graphql"}},
		},
	}
	faPol.Session.CookieName = "sid"
	faPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	router, err := NewRouter([]*PolicySubset{faPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	must.ErrorContains(router.ValidateForwardAuthCompatibility(), "synthetic_graphql_trap")

	// 3. Validation checks: wrong type, bad prefix, bad URL, null YAML, path collision.
	badType := &PolicySubset{
		Name:  "gql-bad-type",
		Hosts: []string{"bad.example.test"},
		Decoys: []DecoySpec{
			{ID: "t", Type: "text_template", Paths: []string{"/t"}, Body: "hi", SyntheticGraphQL: &SyntheticGraphQLConfig{ServiceName: "X"}},
		},
	}
	badType.Session.CookieName = "sid"
	must.ErrorContains(badType.Validate(), "only valid for type synthetic_graphql_trap")

	badPrefix := &PolicySubset{
		Name:  "gql-bad-prefix",
		Hosts: []string{"bad.example.test"},
		Decoys: []DecoySpec{
			{ID: "g", Type: "synthetic_graphql_trap", Paths: []string{"/internal/graphql"}, SyntheticGraphQL: &SyntheticGraphQLConfig{TokenPrefix: "gqlA"}},
		},
	}
	badPrefix.Session.CookieName = "sid"
	must.ErrorContains(badPrefix.Validate(), "non-hex separator")

	dir := t.TempDir()
	nullPath := filepath.Join(dir, "null_gql.yaml")
	must.NoError(os.WriteFile(nullPath, []byte(`
name: null-gql
session:
  cookie_name: sid
decoys:
  - id: g
    type: synthetic_graphql_trap
    paths: ["/internal/graphql"]
    synthetic_graphql: null
`), 0o600))
	_, err = LoadPolicy(nullPath)
	must.ErrorContains(err, "not null")

	// 4. Envoy gRPC stream buffers POST /internal/graphql and serves GraphQL response.
	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, shadowSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
	})
	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })
	stream, err := extprocv3.NewExternalProcessorClient(conn).Process(t.Context())
	must.NoError(err)

	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":method", Value: "POST"},
						{Key: ":path", Value: "/internal/graphql"},
						{Key: "content-type", Value: "application/graphql"},
						{Key: "x-envoy-external-address", Value: "198.51.100.195"},
						{Key: "cookie", Value: "sid=grpc-gql"},
					},
				},
				EndOfStream: false,
			},
		},
	}))
	hdrResp, err := stream.Recv()
	must.NoError(err)
	must.NotNil(hdrResp.GetModeOverride())
	is.Equal(extprocfilterv3.ProcessingMode_BUFFERED, hdrResp.GetModeOverride().GetRequestBodyMode())

	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{
				Body:        []byte(`{ __schema { queryType { name } types { name fields { name } } } }`),
				EndOfStream: true,
			},
		},
	}))
	bodyResp, err := stream.Recv()
	must.NoError(err)
	imm := bodyResp.GetImmediateResponse()
	must.NotNil(imm)
	is.EqualValues(http.StatusOK, imm.GetStatus().GetCode())
	is.Contains(string(imm.GetBody()), `"elevateAdminSession"`)
}

func TestSyntheticGraphQLReviewRegressions(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticGraphQLTestPolicy(t)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.199",
		"cookie":                   "sid=gql-review-reg",
		"content-type":             "application/json",
	}

	// 1. Fragments-only document with no operation returns a validation error instead of 200 {"data":{}}.
	rcFragOnly, decFragHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	must.True(decFragHdr.BufferBody)
	decFragOnly := srv.EvaluateHTTPBody(rcFragOnly, []byte(`{"query":"fragment F on Query { __typename }"}`), false)
	must.Equal(HTTPActionImmediate, decFragOnly.Action)
	is.Equal(http.StatusBadRequest, decFragOnly.Immediate.StatusCode)
	is.Equal("synthetic_graphql_validation_error", decFragOnly.Immediate.Headers["x-defense-action"])
	is.Contains(string(decFragOnly.Immediate.Body), `"Must provide an operation."`)
	is.NotContains(string(decFragOnly.Immediate.Body), `"data"`)

	// 2. Conflicting duplicate response keys fail FieldsInSetCanMerge at root, nested, non-name arg, and mutation levels.
	conflictQueries := []string{
		`{"query":"{ a: __type(name:\"Query\") { name } a: __type(name:\"Mutation\") { name } }"}`,
		`{"query":"{ a: __type(name:\"Query\") { name } a: __type(name:$t) { name } }"}`,
		`{"query":"{ a: __typename a: serviceStatus { service } }"}`,
		`{"query":"{ serviceStatus { a: service a: environment } }"}`,
		`{"query":"{ __schema { types { a: name a: kind } } }"}`,
		`{"query":"{ __type(name:\"Query\") { fields(includeDeprecated: true) { name } fields(includeDeprecated: false) { name } } }"}`,
		`{"query":"mutation { a: rotateVaultLease(leaseToken:\"x\") { leaseId } a: elevateAdminSession(nonce:\"y\") { token } }"}`,
	}
	for _, qBody := range conflictQueries {
		rcConf, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
		decConf := srv.EvaluateHTTPBody(rcConf, []byte(qBody), false)
		must.Equal(HTTPActionImmediate, decConf.Action, qBody)
		is.Equal("synthetic_graphql_validation_error", decConf.Immediate.Headers["x-defense-action"], qBody)
		is.Contains(string(decConf.Immediate.Body), `"GRAPHQL_VALIDATION_FAILED"`, qBody)
		is.NotContains(string(decConf.Immediate.Body), `"data"`, qBody)
	}

	// Compatible duplicate response keys still merge their child selections cleanly,
	// including input-object field order and whitespace/trivia differences.
	rcMergeOK, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decMergeOK := srv.EvaluateHTTPBody(rcMergeOK, []byte(`{"query":"{ a: __type(name:\"Query\") { name } a: __type(name: \"Query\") { kind } }"}`), false)
	must.Equal(HTTPActionImmediate, decMergeOK.Action)
	is.Equal(http.StatusOK, decMergeOK.Immediate.StatusCode)
	var mergeResp map[string]any
	must.NoError(json.Unmarshal(decMergeOK.Immediate.Body, &mergeResp))
	mergeData, _ := mergeResp["data"].(map[string]any)
	mergeA, _ := mergeData["a"].(map[string]any)
	is.Equal("Query", mergeA["name"])
	is.Equal("OBJECT", mergeA["kind"])

	rcMergeObj, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decMergeObj := srv.EvaluateHTTPBody(rcMergeObj, []byte(`{"query":"{ s: serviceStatus(opt: {b: 2, a: 1}) { service } s: serviceStatus(opt: {a: 1 b: 2}) { environment } }"}`), false)
	must.Equal(HTTPActionImmediate, decMergeObj.Action)
	is.Equal(http.StatusOK, decMergeObj.Immediate.StatusCode)

	// Truncated mutation (exceeding capture limit) returns validation error instead of auth/elevation.
	var mutFields strings.Builder
	for i := range maxGQLCapturedFields + 2 {
		mutFields.WriteString("m")
		mutFields.WriteString(string(rune('a' + (i / 26))))
		mutFields.WriteString(string(rune('a' + (i % 26))))
		mutFields.WriteString(`: rotateVaultLease(leaseToken:"x") { leaseId } `)
	}
	truncMutBody, err := json.Marshal(map[string]string{"query": "mutation { " + mutFields.String() + "}"})
	must.NoError(err)
	rcTruncMut, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	decTruncMut := srv.EvaluateHTTPBody(rcTruncMut, truncMutBody, false)
	must.Equal(HTTPActionImmediate, decTruncMut.Action)
	is.Equal("synthetic_graphql_validation_error", decTruncMut.Immediate.Headers["x-defense-action"])
	is.Contains(string(decTruncMut.Immediate.Body), `"GRAPHQL_VALIDATION_FAILED"`)

	// 3. HEAD request does not emit an empty defense.token_fingerprint attribute.
	logBuf.Reset()
	_, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/internal/graphql?query=%7B__typename%7D", hdrs, true)
	must.Equal(HTTPActionImmediate, decHead.Action)
	is.Empty(decHead.Immediate.Body)
	is.NotContains(logBuf.String(), `"defense.token_fingerprint":""`)
	is.NotContains(logBuf.String(), `"defense.token_fingerprint"`)
}
