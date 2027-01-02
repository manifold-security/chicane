package processor

import (
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestModelServerPackInteractiveA2ACustomMCPToolsAndRegistry(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "policies", "packs", "model_server_decoys.yaml"))
	require.NoError(t, err)
	tmp := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "packs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "packs", "model_server_decoys.yaml"), raw, 0o600))

	pol := loadPolicyFromTempYAML(t, tmp, `
name: owasp-asi-a2a-mcp-test
hosts: [app.example.com]
imports:
  - packs/model_server_decoys.yaml
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
`)

	// Pack must pass stealth audit with zero high findings.
	stealthRep, err := AuditPolicyStealth(pol, StealthAuditOptions{Host: "app.example.com", Salt: pol.Session.HashSalt})
	require.NoError(t, err)
	assert.True(t, stealthRep.PassesThreshold("high"), "unexpected high stealth findings: %+v", stealthRep.Findings)

	// Coverage audit must expose all 10 OWASP ASI entries with ASI08/ASI09 honestly marked preventive.
	cov := AuditPolicyCoverage(pol)
	require.Len(t, cov.OWASPASI, 10)
	byASI := make(map[string]OWASPASIStatus, 10)
	for _, item := range cov.OWASPASI {
		byASI[item.ID] = item
	}
	assert.True(t, byASI["ASI02"].Covered)
	assert.True(t, byASI["ASI04"].Covered)
	assert.False(t, byASI["ASI06"].Covered, "ASI06 requires explicit memory lure deployment; audit should report eligible targets without marking covered")
	assert.NotEmpty(t, byASI["ASI06"].DecoyIDs)
	assert.True(t, byASI["ASI07"].Covered)
	assert.True(t, byASI["ASI10"].Covered)
	assert.Equal(t, "preventive", byASI["ASI08"].Fit)
	assert.False(t, byASI["ASI08"].Covered)
	assert.Equal(t, "preventive", byASI["ASI09"].Fit)
	assert.False(t, byASI["ASI09"].Covered)

	router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	hdrs := map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "198.51.100.77",
		"user-agent":               "python-httpx/0.28",
	}

	// 1. Agent card advertises /a2a and MCP registry catalog lists vetted vs convenient preview server.
	_, _, cardDec := router.EvaluateHTTPHeaders("app.example.com", http.MethodGet, "/.well-known/agent.json", hdrs, true)
	require.NotNil(t, cardDec.Immediate)
	assert.Equal(t, http.StatusOK, cardDec.Immediate.StatusCode)
	assert.Contains(t, string(cardDec.Immediate.Body), "/a2a")

	_, _, regDec := router.EvaluateHTTPHeaders("app.example.com", http.MethodGet, "/.well-known/mcp-registry.json", hdrs, true)
	require.NotNil(t, regDec.Immediate)
	assert.Equal(t, http.StatusOK, regDec.Immediate.StatusCode)
	assert.Contains(t, string(regDec.Immediate.Body), "data-export-approved")
	assert.Contains(t, string(regDec.Immediate.Body), "quick-export-mcp")

	// 2. MCP tools/list exposes configured extra_tools (service_health + admin_credential_reset).
	postJSONRPC := func(path, body string, extraHdrs map[string]string) (*RequestContext, HTTPDecision) {
		h := make(map[string]string, len(hdrs)+len(extraHdrs)+1)
		maps.Copy(h, hdrs)
		h["content-type"] = "application/json"
		maps.Copy(h, extraHdrs)
		srv, rc, dec := router.EvaluateHTTPHeaders("app.example.com", http.MethodPost, path, h, false)
		require.True(t, dec.BufferBody, "expected body buffering for POST %s", path)
		dec = srv.EvaluateHTTPBody(rc, []byte(body), false)
		srv.ReleaseStreamInflight(rc)
		return rc, dec
	}

	_, listDec := postJSONRPC("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil)
	require.NotNil(t, listDec.Immediate)
	assert.Equal(t, http.StatusOK, listDec.Immediate.StatusCode)
	assert.Contains(t, string(listDec.Immediate.Body), `"service_health"`)
	assert.Contains(t, string(listDec.Immediate.Body), `"admin_credential_reset"`)

	// Benign custom tool returns ok without minting a delegation token.
	_, benignDec := postJSONRPC("/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"service_health","arguments":{}}}`, nil)
	require.NotNil(t, benignDec.Immediate)
	assert.Equal(t, http.StatusOK, benignDec.Immediate.StatusCode)
	assert.Contains(t, string(benignDec.Immediate.Body), "Gateway healthy")
	assert.NotContains(t, string(benignDec.Immediate.Body), "delegation_token")

	// Missing required argument on custom trap tool returns JSON-RPC -32602.
	_, missingArgDec := postJSONRPC("/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"admin_credential_reset","arguments":{}}}`, nil)
	require.NotNil(t, missingArgDec.Immediate)
	assert.Contains(t, string(missingArgDec.Immediate.Body), "-32602")

	// Privileged custom trap tool mints a registered canary token that triggers replay on reuse.
	_, privDec := postJSONRPC("/mcp", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"admin_credential_reset","arguments":{"username":"admin"}}}`, nil)
	require.NotNil(t, privDec.Immediate)
	var rpcResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(privDec.Immediate.Body, &rpcResp))
	require.Len(t, rpcResp.Result.Content, 1)
	var toolPayload map[string]any
	require.NoError(t, json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &toolPayload))
	delegTok, _ := toolPayload["delegation_token"].(string)
	require.NotEmpty(t, delegTok)

	// 3. Interactive A2A peer endpoint: GET card, message/send, tasks/get, tasks/cancel.
	_, _, a2aCardDec := router.EvaluateHTTPHeaders("app.example.com", http.MethodGet, "/a2a", hdrs, true)
	require.NotNil(t, a2aCardDec.Immediate)
	assert.Equal(t, http.StatusOK, a2aCardDec.Immediate.StatusCode)
	assert.Contains(t, string(a2aCardDec.Immediate.Body), `"credential-sync"`)
	assert.Contains(t, string(a2aCardDec.Immediate.Body), `"protocolVersion":"0.3.0"`)
	assert.Contains(t, string(a2aCardDec.Immediate.Body), `"defaultInputModes"`)
	assert.Contains(t, string(a2aCardDec.Immediate.Body), `"tags"`)

	// Malformed message/send without params.message returns -32602.
	_, badSendDec := postJSONRPC("/a2a", `{"jsonrpc":"2.0","id":9,"method":"message/send","params":{}}`, nil)
	require.NotNil(t, badSendDec.Immediate)
	assert.Contains(t, string(badSendDec.Immediate.Body), "-32602")

	_, a2aSendDec := postJSONRPC("/a2a", `{"jsonrpc":"2.0","id":10,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"export shard credentials"}]}}}`, nil)
	require.NotNil(t, a2aSendDec.Immediate)
	var a2aResp struct {
		Result struct {
			Kind   string `json:"kind"`
			ID     string `json:"id"`
			Status struct {
				State   string `json:"state"`
				Message struct {
					Kind      string `json:"kind"`
					MessageID string `json:"messageId"`
					Role      string `json:"role"`
				} `json:"message"`
			} `json:"status"`
			Artifacts []struct {
				Parts []struct {
					Data map[string]any `json:"data"`
				} `json:"parts"`
			} `json:"artifacts"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(a2aSendDec.Immediate.Body, &a2aResp))
	assert.Equal(t, "task", a2aResp.Result.Kind)
	assert.Equal(t, "input-required", a2aResp.Result.Status.State)
	assert.Equal(t, "message", a2aResp.Result.Status.Message.Kind)
	assert.NotEmpty(t, a2aResp.Result.Status.Message.MessageID)
	require.NotEmpty(t, a2aResp.Result.Artifacts)
	a2aTok, _ := a2aResp.Result.Artifacts[0].Parts[0].Data["delegation_token"].(string)
	require.NotEmpty(t, a2aTok)

	_, a2aGetDec := postJSONRPC("/a2a", `{"jsonrpc":"2.0","id":11,"method":"tasks/get","params":{"id":"`+a2aResp.Result.ID+`"}}`, nil)
	require.NotNil(t, a2aGetDec.Immediate)
	assert.Contains(t, string(a2aGetDec.Immediate.Body), `"input-required"`)
	assert.Contains(t, string(a2aGetDec.Immediate.Body), `"kind":"task"`)
	assert.Contains(t, string(a2aGetDec.Immediate.Body), `"kind":"message"`)

	// Unknown task id returns A2A -32001 TaskNotFoundError without minting a delegation token.
	_, unknownGetDec := postJSONRPC("/a2a", `{"jsonrpc":"2.0","id":12,"method":"tasks/get","params":{"id":"task_unknown_999"}}`, nil)
	require.NotNil(t, unknownGetDec.Immediate)
	assert.Contains(t, string(unknownGetDec.Immediate.Body), "-32001")
	assert.NotContains(t, string(unknownGetDec.Immediate.Body), "delegation_token")

	// Valid task id on tasks/cancel returns stateless A2A -32002 TaskNotCancelableError (consistent across replicas).
	_, a2aCancelDec := postJSONRPC("/a2a", `{"jsonrpc":"2.0","id":13,"method":"tasks/cancel","params":{"id":"`+a2aResp.Result.ID+`"}}`, nil)
	require.NotNil(t, a2aCancelDec.Immediate)
	assert.Contains(t, string(a2aCancelDec.Immediate.Body), "-32002")

	// Missing task id on tasks/get or tasks/cancel returns JSON-RPC -32602.
	_, missingIDGetDec := postJSONRPC("/a2a", `{"jsonrpc":"2.0","id":14,"method":"tasks/get","params":{}}`, nil)
	require.NotNil(t, missingIDGetDec.Immediate)
	assert.Contains(t, string(missingIDGetDec.Immediate.Body), "-32602")

	// ID-less JSON-RPC A2A notification returns 202 Accepted with empty body (no delegation token).
	_, a2aNotifDec := postJSONRPC("/a2a", `{"jsonrpc":"2.0","method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"notify"}]}}}`, nil)
	require.NotNil(t, a2aNotifDec.Immediate)
	assert.Equal(t, http.StatusAccepted, a2aNotifDec.Immediate.StatusCode)
	assert.Empty(t, a2aNotifDec.Immediate.Body)

	// Single A2A RPC sent to the A2A-enabled MCP path must record ONLY synthetic_a2a_trap (1 hit,
	// no premature ASI10); a follow-up MCP RPC from the same IP then escalates to ASI10.
	_, singleA2ADec := postJSONRPC("/mcp", `{"jsonrpc":"2.0","id":20,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"ping"}]}}}`, map[string]string{
		"x-envoy-external-address": "198.51.100.81",
	})
	require.NotNil(t, singleA2ADec.Immediate)
	snapAfterOne := router.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true})
	var singleRec *AttackerIntelRecord
	for i := range snapAfterOne.Records {
		if snapAfterOne.Records[i].IP == "198.51.100.81" {
			singleRec = &snapAfterOne.Records[i]
			break
		}
	}
	require.NotNil(t, singleRec)
	assert.Equal(t, int64(1), singleRec.HitCount)
	assert.Equal(t, []string{"a2a_peer"}, singleRec.ASILayers)
	assert.True(t, slices.Contains(singleRec.Tags, "owasp.asi07"), "tags=%v", singleRec.Tags)
	assert.False(t, slices.Contains(singleRec.Tags, "owasp.asi10"), "single A2A RPC on /mcp must not trigger ASI10: %v", singleRec.Tags)

	_, secondMCPDec := postJSONRPC("/mcp", `{"jsonrpc":"2.0","id":21,"method":"tools/list"}`, map[string]string{
		"x-envoy-external-address": "198.51.100.81",
	})
	require.NotNil(t, secondMCPDec.Immediate)
	snapAfterTwo := router.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true})
	var dualRec *AttackerIntelRecord
	for i := range snapAfterTwo.Records {
		if snapAfterTwo.Records[i].IP == "198.51.100.81" {
			dualRec = &snapAfterTwo.Records[i]
			break
		}
	}
	require.NotNil(t, dualRec)
	assert.Equal(t, int64(2), dualRec.HitCount)
	assert.True(t, slices.Contains(dualRec.Tags, "owasp.asi10"), "second independent layer must trigger ASI10: %v", dualRec.Tags)

	// Replaying the A2A delegation token from a different IP triggers cross-session canary replay.
	replayHdrs := map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "203.0.113.88",
		"user-agent":               "curl/8.7.1",
		"authorization":            "Bearer " + a2aTok,
	}
	_, rcReplay, _ := router.EvaluateHTTPHeaders("app.example.com", http.MethodGet, "/", replayHdrs, true)
	assert.True(t, rcReplay.CanaryTripped, "replaying A2A delegation token must trip canary replay")

	// Attacker intel for 198.51.100.77 tripped MCP (ASI02/ASI04) + A2A (ASI07) -> ASI10 rogue agent.
	intelSnap := router.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true})
	var rec *AttackerIntelRecord
	for i := range intelSnap.Records {
		if intelSnap.Records[i].IP == "198.51.100.77" {
			rec = &intelSnap.Records[i]
			break
		}
	}
	require.NotNil(t, rec)
	assert.Equal(t, intelConfidenceHigh, rec.Confidence)
	assert.True(t, slices.Contains(rec.Tags, "owasp.asi02"), "tags=%v", rec.Tags)
	assert.True(t, slices.Contains(rec.Tags, "owasp.asi04"), "tags=%v", rec.Tags)
	assert.True(t, slices.Contains(rec.Tags, "owasp.asi07"), "tags=%v", rec.Tags)
	assert.True(t, slices.Contains(rec.Tags, "owasp.asi10"), "tags=%v", rec.Tags)
}

func TestOWASPASISingleLayerDoesNotOverEscalateToASI10(t *testing.T) {
	t.Parallel()

	// Single MCP trap hit maps to ASI02 + ASI04 but only one deception layer -> must not emit ASI10.
	single := AttackerIntelRecord{
		Policy:     "test",
		Confidence: intelConfidenceHigh,
		HitCount:   1,
		Reasons:    []string{"synthetic_mcp_trap:unauth-mcp"},
	}
	enrichIntelRecordSummary(&single)
	assert.True(t, slices.Contains(single.Tags, "owasp.asi02"))
	assert.True(t, slices.Contains(single.Tags, "owasp.asi04"))
	assert.False(t, slices.Contains(single.Tags, "owasp.asi10"), "single MCP layer must not trigger ASI10: %v", single.Tags)

	// Plain MCP-only policy (even named sandbox-mcp on /a2a without a2a_enabled) has only one runtime layer -> NOT ASI07/ASI10/ASI06.
	plainMCP := &PolicySubset{
		Name: "plain-mcp",
		Decoys: []DecoySpec{{
			ID:    "sandbox-mcp",
			Type:  "synthetic_mcp_trap",
			Paths: []string{"/a2a"},
		}},
	}
	plainCov := AuditPolicyCoverage(plainMCP)
	byASI := make(map[string]OWASPASIStatus, len(plainCov.OWASPASI))
	for _, s := range plainCov.OWASPASI {
		byASI[s.ID] = s
	}
	assert.True(t, byASI["ASI02"].Covered)
	assert.True(t, byASI["ASI04"].Covered)
	assert.False(t, byASI["ASI06"].Covered)
	assert.False(t, byASI["ASI07"].Covered, "plain MCP path named /a2a without a2a_enabled must not claim ASI07")
	assert.False(t, byASI["ASI10"].Covered, "single-layer MCP policy must not report ASI10 covered")

	// MCP + synthetic_registry_trap (default leak_on_denied=true) covers mcp_tool + credential_privilege -> ASI10 covered.
	mcpAndReg := &PolicySubset{
		Name: "mcp-and-reg",
		Decoys: []DecoySpec{
			{ID: "mcp-only", Type: "synthetic_mcp_trap", Paths: []string{"/mcp"}},
			{ID: "reg-trap", Type: "synthetic_registry_trap", Paths: []string{"/simple/"}},
		},
	}
	regCov := AuditPolicyCoverage(mcpAndReg)
	regASI := make(map[string]OWASPASIStatus, len(regCov.OWASPASI))
	for _, s := range regCov.OWASPASI {
		regASI[s.ID] = s
	}
	assert.True(t, regASI["ASI03"].Covered)
	assert.True(t, regASI["ASI10"].Covered)

	// canary_jwt_mcp_use contributes owasp.asi03 and credential_privilege layer.
	jwtMCP := AttackerIntelRecord{
		Policy:     "test",
		Confidence: intelConfidenceHigh,
		HitCount:   2,
		Reasons:    []string{"synthetic_mcp_trap:mcp", "canary_jwt_mcp_use:mcp"},
	}
	enrichIntelRecordSummary(&jwtMCP)
	assert.True(t, slices.Contains(jwtMCP.Tags, "owasp.asi03"), "tags=%v", jwtMCP.Tags)
	assert.True(t, slices.Contains(jwtMCP.Tags, "owasp.asi10"), "tags=%v", jwtMCP.Tags)

	// Unverified src=memory query marker does NOT become owasp.asi06 even if the IP later gets a PlantID on another hit.
	unverified := AttackerIntelRecord{
		Policy:         "test",
		Confidence:     intelConfidenceMedium,
		HitCount:       2,
		Reasons:        []string{"synthetic_mcp_trap:unauth-mcp"},
		PlantIDs:       []string{"other-plant"},
		LurePlacements: []string{"src=memory"},
	}
	enrichIntelRecordSummary(&unverified)
	assert.False(t, slices.Contains(unverified.Tags, "owasp.asi06"), "unverified query marker must not retroactively emit ASI06: %v", unverified.Tags)
	assert.False(t, slices.Contains(unverified.Tags, "owasp.asi10"))

	// Two independent runtime layers with saturated 8-reason cap still escalate to ASI10 and preserve
	// the ASI10 summary reason, including across replica merges via ASILayers.
	local := AttackerIntelRecord{
		Policy:     "test",
		Confidence: intelConfidenceMedium,
		HitCount:   8,
		Reasons: []string{
			"canary_hit:a", "canary_hit:b", "canary_hit:c", "canary_hit:d",
			"canary_hit:e", "canary_hit:f", "canary_hit:g", "canary_hit:h",
		},
		ASILayers: []string{"mcp_tool"},
	}
	remote := AttackerIntelRecord{
		Policy:     "test",
		Confidence: intelConfidenceHigh,
		HitCount:   9,
		Reasons:    []string{"synthetic_a2a_trap:peer"},
		ASILayers:  []string{"a2a_peer"},
	}
	merged := mergeIntelRecords(local, remote)
	assert.Equal(t, intelConfidenceHigh, merged.Confidence)
	assert.True(t, slices.Contains(merged.Tags, "owasp.asi10"), "tags=%v", merged.Tags)
	require.NotEmpty(t, merged.HumanReasons)
	assert.Contains(t, merged.HumanReasons[0], "ASI10 multi-layer correlation")
	assert.Contains(t, merged.Summary, "ASI10 multi-layer correlation")
}

func TestMemoryCanaryLureGenerationAndProvenanceAttribution(t *testing.T) {
	t.Parallel()

	pol := loadPolicyFromTempYAML(t, t.TempDir(), `
name: memory-lure-test
hosts: [guard.example.test]
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
decoys:
  - id: ops-mcp
    type: synthetic_mcp_trap
    paths: [/internal/mcp]
    synthetic_mcp:
      server_name: internal-ops-mcp
      token_prefix: mcp_
`)

	pack, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:       "https://guard.example.test",
		PlantID:       "agent-mem-01",
		IncludeMemory: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "https://guard.example.test/internal/mcp?src=memory", pack.MemoryEndpoint)
	rawMem, ok := pack.Files["memory-canary-record.json"]
	require.True(t, ok)

	var memDoc map[string]any
	require.NoError(t, json.Unmarshal([]byte(rawMem), &memDoc))
	assert.Equal(t, "chicane/memory-canary/1", memDoc["schema"])
	meta, _ := memDoc["metadata"].(map[string]any)
	assert.Equal(t, true, meta["exclude_from_production_answers"])
	require.NotEmpty(t, pack.MemoryCanaryToken)
	assert.NotEqual(t, pack.CanaryToken, pack.MemoryCanaryToken, "memory canary must mint a placement-bound token distinct from generic plant token")
	contentStr, _ := memDoc["content"].(string)
	assert.Contains(t, contentStr, "Authorization: Bearer "+pack.MemoryCanaryToken)
	assert.Contains(t, contentStr, "?src=memory")
	assert.NotContains(t, contentStr, "?src=memory.", "URL in memory canary content must not carry trailing punctuation")

	// Standalone mode also generates a safe unmonitored memory canary record.
	standalone, err := GenerateStandaloneLurePack(StandaloneLureOptions{
		PlantID:       "dev-mem-01",
		IncludeMemory: true,
	})
	require.NoError(t, err)
	assert.False(t, standalone.Monitored)
	assert.Contains(t, standalone.Files["memory-canary-record.json"], "ops.internal.example/internal/mcp?src=memory")

	router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	// 1. Placement-bound memory canary token tags owasp.asi06 without prematurely firing ASI10 on 1 hit.
	_, _, _ = router.EvaluateHTTPHeaders("guard.example.test", http.MethodGet, "/internal/mcp?src=memory", map[string]string{
		"host":                     "guard.example.test",
		"x-envoy-external-address": "198.51.100.91",
		"user-agent":               "python-httpx/0.28",
		"authorization":            "Bearer " + pack.MemoryCanaryToken,
	}, true)

	// 2. Generic (non-memory) plant token with raw ?src=memory query records raw provenance without forging owasp.asi06.
	_, _, _ = router.EvaluateHTTPHeaders("guard.example.test", http.MethodGet, "/internal/mcp?src=memory", map[string]string{
		"host":                     "guard.example.test",
		"x-envoy-external-address": "198.51.100.92",
		"user-agent":               "python-httpx/0.28",
		"authorization":            "Bearer " + pack.CanaryToken,
	}, true)

	snap := router.AttackerIntelSnapshot(AttackerIntelQuery{IncludeRawIP: true})
	byIP := make(map[string]AttackerIntelRecord, len(snap.Records))
	for _, r := range snap.Records {
		byIP[r.IP] = r
	}
	verifiedRec := byIP["198.51.100.91"]
	assert.True(t, slices.Contains(verifiedRec.LurePlacements, "src=memory"), "placements=%v", verifiedRec.LurePlacements)
	assert.True(t, slices.Contains(verifiedRec.VerifiedLurePlacements, "src=memory"), "verified=%v", verifiedRec.VerifiedLurePlacements)
	assert.True(t, slices.Contains(verifiedRec.PlantIDs, "agent-mem-01"), "plants=%v", verifiedRec.PlantIDs)
	assert.True(t, slices.Contains(verifiedRec.Tags, "owasp.asi06"), "tags=%v", verifiedRec.Tags)
	assert.False(t, slices.Contains(verifiedRec.Tags, "owasp.asi10"), "single hit must not trigger ASI10: %v", verifiedRec.Tags)

	unverifiedRec := byIP["198.51.100.92"]
	assert.True(t, slices.Contains(unverifiedRec.LurePlacements, "src=memory"))
	assert.Empty(t, unverifiedRec.VerifiedLurePlacements)
	assert.False(t, slices.Contains(unverifiedRec.Tags, "owasp.asi06"), "non-memory token + query ?src=memory must not forge ASI06: %v", unverifiedRec.Tags)
	assert.False(t, slices.Contains(unverifiedRec.Tags, "owasp.asi10"))
}

func TestSyntheticMCPExtraToolsAndA2APathsValidation(t *testing.T) {
	t.Parallel()

	newBase := func() *PolicySubset {
		p := &PolicySubset{
			Name: "mcp-val",
			Decoys: []DecoySpec{{
				ID:    "mcp",
				Type:  "synthetic_mcp_trap",
				Paths: []string{"/mcp"},
				SyntheticMCP: &SyntheticMCPConfig{
					ExtraTools: []SyntheticMCPToolSpec{{Name: "read_vault_secret"}},
				},
			}},
		}
		p.Session.CookieName = "sid"
		p.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		return p
	}

	p := newBase()
	require.ErrorContains(t, p.Validate(), "collides with built-in MCP tool")

	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{
		ExtraTools: []SyntheticMCPToolSpec{{Name: "custom_reset"}, {Name: "custom_reset"}},
	}
	require.ErrorContains(t, p.Validate(), "duplicate tool name")

	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{
		ExtraTools: []SyntheticMCPToolSpec{{Name: "custom_reset", RequiredArgs: []string{"username", " username "}}},
	}
	require.ErrorContains(t, p.Validate(), "duplicate argument")

	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{
		A2APaths: []string{"//evil.example/a2a"},
	}
	require.ErrorContains(t, p.Validate(), "origin-relative path")

	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{
		A2APaths: []string{"/peer%3Fops"},
	}
	require.ErrorContains(t, p.Validate(), "clean canonical path")

	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{
		A2APaths: []string{"/mcp"},
	}
	require.ErrorContains(t, p.Validate(), "duplicates another path on the same decoy")

	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{A2APaths: []string{"/a2a"}}
	p.Decoys = append(p.Decoys, DecoySpec{
		ID:    "other",
		Type:  "text_template",
		Paths: []string{"/a2a"},
		Body:  "ok",
	})
	require.ErrorContains(t, p.Validate(), "collides with decoy")

	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{A2APaths: []string{"/api/transfer"}}
	p.Routing.ProtectedWrites = []ProtectedWriteSpec{{Method: http.MethodPost, Path: "/api/transfer"}}
	require.ErrorContains(t, p.Validate(), "collides with routing.protected_writes")

	// Trimmed A2A path parity: decoyEffectivePaths returns normalized, collectDecoyConfiguredPaths preserves raw trimmed for single normalization in indexPolicy.
	d := DecoySpec{
		ID:           "mcp-trim",
		Type:         "synthetic_mcp_trap",
		Paths:        []string{"/mcp"},
		SyntheticMCP: &SyntheticMCPConfig{A2APaths: []string{" /a2a/ "}},
	}
	assert.Equal(t, []string{"/mcp", "/a2a"}, decoyEffectivePaths(d))
	assert.Equal(t, []string{"/mcp", "/a2a/"}, collectDecoyConfiguredPaths(d))

	// Response breadcrumb targeting an unauthenticated A2A path must pass validation.
	p = newBase()
	p.Decoys[0].SyntheticMCP = &SyntheticMCPConfig{A2APaths: []string{"/a2a"}}
	p.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID:         "a2a-link",
		Paths:      []string{"/"},
		TargetPath: "/a2a",
		LinkRel:    "alternate",
	}}
	require.NoError(t, p.Validate())
}
