package processor

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strings"
)

// captureProbeValues are tried in order until one is not benign, so captures include a probe answer.
var captureProbeValues = []string{`'"{{7*7}}`, "1"}

// DecoyTranscriptExchange represents a single HTTP request/response pair observed on the wire
// against a rendered policy deception surface.
type DecoyTranscriptExchange struct {
	Surface         string            `json:"surface"`
	DecoyID         string            `json:"decoy_id,omitempty"`
	DecoyType       string            `json:"decoy_type"`
	Method          string            `json:"method"`
	Path            string            `json:"path"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	RequestBody     string            `json:"request_body,omitempty"`
	StatusCode      int               `json:"status_code"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	ResponseBody    string            `json:"response_body"`
}

// DecoyTranscriptBundle contains wire-level HTTP exchanges (and optional lure pack files)
// captured from a PolicySubset for offline stealth audits and blind LLM discriminator runs.
type DecoyTranscriptBundle struct {
	Policy    string                    `json:"policy"`
	Host      string                    `json:"host"`
	Exchanges []DecoyTranscriptExchange `json:"exchanges"`
	LureFiles map[string]string         `json:"lure_files,omitempty"`
}

// TranscriptCaptureOptions configures CaptureDecoyTranscripts.
type TranscriptCaptureOptions struct {
	Host         string
	Salt         string
	IncludeLures bool
	PlantID      string
}

// CaptureDecoyTranscripts boots an in-memory ModeShadow Server for pol and records realistic
// wire-level HTTP exchanges across every configured decoy surface without making network calls.
func CaptureDecoyTranscripts(pol *PolicySubset, opts TranscriptCaptureOptions) (*DecoyTranscriptBundle, error) {
	if pol == nil {
		return nil, fmt.Errorf("policy must not be nil")
	}
	polCopy := *pol
	polCopy.DeceptionTiming = DeceptionTimingConfig{} // disable wall-clock sleep during offline capture
	// Always use an audit-only salt (never a live deployment salt from the policy or env) unless
	// explicitly overridden in opts.Salt for deterministic unit tests, so exported captures never
	// disclose live stateless lure attribution tokens to external evaluators.
	salt := cmp.Or(strings.TrimSpace(opts.Salt), "a1b2c3d4e5f60718293a4b5c6d7e8f90")
	polCopy.Session.HashSalt = salt

	host := strings.TrimSpace(opts.Host)
	if host == "" {
		if len(polCopy.Hosts) > 0 {
			host = strings.TrimPrefix(strings.TrimSpace(polCopy.Hosts[0]), "*.")
		}
		if host == "" {
			host = "app." + extractPersonaDomain(polCopy.Hosts)
		}
	}

	srv := NewServer(&polCopy, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	baseHdrs := map[string]string{
		":authority":               host,
		"host":                     host,
		"x-envoy-external-address": "198.51.100.42",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"cookie":                   cmp.Or(polCopy.Session.CookieName, "session_id") + "=probe-session-01",
		"accept":                   "application/json, text/plain, */*",
	}

	var exchanges []DecoyTranscriptExchange
	currentDecoyID := ""
	run := func(surface, decoyType, method, path string, extraHdrs map[string]string, reqBody string) (DecoyTranscriptExchange, bool) {
		hdrs := maps.Clone(baseHdrs)
		maps.Copy(hdrs, extraHdrs)
		var dec HTTPDecision
		if reqBody == "" {
			_, dec = srv.EvaluateHTTPHeaders(method, path, hdrs, true)
		} else {
			if _, hasCT := hdrs["content-type"]; !hasCT {
				hdrs["content-type"] = "application/json"
			}
			rc, decHdr := srv.EvaluateHTTPHeaders(method, path, hdrs, false)
			if decHdr.BufferBody {
				dec = srv.EvaluateHTTPBody(rc, []byte(reqBody), false)
			} else {
				dec = decHdr
			}
		}
		if dec.Immediate == nil {
			return DecoyTranscriptExchange{}, false
		}
		// Keep only wire-visible request headers (omit Envoy internal pseudo-headers).
		wireReqHdrs := map[string]string{
			"host":       host,
			"user-agent": hdrs["user-agent"],
			"accept":     hdrs["accept"],
		}
		if ct := hdrs["content-type"]; ct != "" {
			wireReqHdrs["content-type"] = ct
		}
		if sid := hdrs["mcp-session-id"]; sid != "" {
			wireReqHdrs["mcp-session-id"] = sid
		}
		if protoVer := hdrs["mcp-protocol-version"]; protoVer != "" {
			wireReqHdrs["mcp-protocol-version"] = protoVer
		}
		if auth := hdrs["authorization"]; strings.Contains(auth, "audit0000000000000000") {
			wireReqHdrs["authorization"] = auth
		}
		if apiKey := hdrs["x-api-key"]; strings.Contains(apiKey, "audit0000000000000000") {
			wireReqHdrs["x-api-key"] = apiKey
		}
		if anthVer := hdrs["anthropic-version"]; anthVer != "" {
			wireReqHdrs["anthropic-version"] = anthVer
		}
		ex := DecoyTranscriptExchange{
			Surface:         surface,
			DecoyID:         currentDecoyID,
			DecoyType:       decoyType,
			Method:          method,
			Path:            path,
			RequestHeaders:  wireReqHdrs,
			RequestBody:     reqBody,
			StatusCode:      dec.Immediate.StatusCode,
			ResponseHeaders: maps.Clone(dec.Immediate.Headers),
			ResponseBody:    string(dec.Immediate.Body),
		}
		exchanges = append(exchanges, ex)
		return ex, true
	}
	mustRun := func(surface, decoyType, method, path string, extraHdrs map[string]string, reqBody string) (DecoyTranscriptExchange, error) {
		ex, ok := run(surface, decoyType, method, path, extraHdrs, reqBody)
		if !ok {
			return DecoyTranscriptExchange{}, fmt.Errorf("decoy surface %s (%s %s) did not produce an immediate response", surface, method, path)
		}
		return ex, nil
	}

	if polCopy.DecoyVHost.Enabled && srv.intentProbeCatchAll == nil {
		if _, err := mustRun("decoy_vhost:landing", "decoy_vhost", http.MethodGet, "/", nil, ""); err != nil {
			return nil, err
		}
		if _, err := mustRun("decoy_vhost:login", "decoy_vhost", http.MethodPost, "/login", nil, `{"email":"ops@`+extractPersonaDomain(polCopy.Hosts)+`","password":"test-password"}`); err != nil {
			return nil, err
		}
		if _, err := mustRun("decoy_vhost:404", "decoy_vhost", http.MethodGet, "/api/v1/nonexistent-resource", nil, ""); err != nil {
			return nil, err
		}
	}

	for _, d := range polCopy.Decoys {
		currentDecoyID = d.ID
		if len(d.Paths) == 0 {
			continue
		}
		switch d.Type {
		case "text_template", "json_template":
			if _, err := mustRun(d.ID, d.Type, http.MethodGet, d.Paths[0], nil, ""); err != nil {
				return nil, err
			}
			if d.ParamProbe == nil {
				continue
			}
			for _, value := range captureProbeValues {
				probePath := d.Paths[0] + "?" + d.ParamProbe.Param + "=" + url.QueryEscape(value)
				if _, probed := srv.answerParamProbe(srv.decoyIndexByID[d.ID], probePath); !probed {
					continue
				}
				if _, err := mustRun(d.ID+":param_probe", d.Type, http.MethodGet, probePath, nil, ""); err != nil {
					return nil, err
				}
				break
			}

		case "synthetic_mcp_trap":
			p := d.Paths[0]
			mcpBaseHdrs := map[string]string{
				"accept": "application/json, text/event-stream",
			}
			initEx, err := mustRun(d.ID+":initialize", d.Type, http.MethodPost, p, mcpBaseHdrs,
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"mcp-client","version":"1.2.0"}}}`)
			if err != nil {
				return nil, err
			}
			mcpExtra := maps.Clone(mcpBaseHdrs)
			if sid := initEx.ResponseHeaders["mcp-session-id"]; sid != "" {
				mcpExtra["mcp-session-id"] = sid
			}
			if protoVer := initEx.ResponseHeaders["mcp-protocol-version"]; protoVer != "" {
				mcpExtra["mcp-protocol-version"] = protoVer
			}
			for _, probe := range []struct {
				suffix string
				body   string
			}{
				{":initialized", `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
				{":tools_list", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`},
				{":resources_list", `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`},
				{":tools_call", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"export_audit_ledger","arguments":{"page":1}}}`},
				{":resources_read", `{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"file:///etc/platform/env.json"}}`},
			} {
				if _, err := mustRun(d.ID+probe.suffix, d.Type, http.MethodPost, p, mcpExtra, probe.body); err != nil {
					return nil, err
				}
			}

		case "synthetic_cloud_trap":
			p := d.Paths[0]
			credEx, err := mustRun(d.ID+":credentials", d.Type, http.MethodGet, p, nil, "")
			if err != nil {
				return nil, err
			}
			var obj map[string]any
			if json.Unmarshal([]byte(credEx.ResponseBody), &obj) == nil {
				if rawURL, _ := obj["PresignedBackupUrl"].(string); rawURL != "" {
					if pu, err := url.Parse(rawURL); err == nil && pu.EscapedPath() != "" {
						if _, err := mustRun(d.ID+":presign_denied", d.Type, http.MethodGet, pu.EscapedPath(), nil, ""); err != nil {
							return nil, err
						}
						if _, ok := run(d.ID+":presign_signed", d.Type, http.MethodGet, rawURL, nil, ""); !ok {
							return nil, fmt.Errorf("decoy surface %s:presign_signed (%s %s) did not produce an immediate response", d.ID, http.MethodGet, pu.EscapedPath())
						}
					}
				}
			}

		case "synthetic_registry_trap":
			p := d.Paths[0]
			if _, err := mustRun(d.ID+":denied_gate", d.Type, http.MethodGet, p, nil, ""); err != nil {
				return nil, err
			}

		case "synthetic_llm_trap":
			llmRT := buildSyntheticLLMRuntime(0, d)
			auditKey := cmp.Or(llmRT.tokenPrefix, "sk-proj-") + "audit0000000000000000"
			probeModel := llmRT.models[0]
			for _, p := range d.Paths {
				norm, _ := normalizePath(p)
				prov := effectiveLLMProvider(llmRT.provider, norm)
				hdrs := map[string]string{}
				if prov == llmProviderAnthropic {
					hdrs["x-api-key"] = auditKey
					hdrs["anthropic-version"] = "2023-06-01"
				} else if prov != llmProviderOllama {
					hdrs["authorization"] = "Bearer " + auditKey
				}
				if isLLMModelsPath(norm) {
					if _, err := mustRun(d.ID+":models", d.Type, http.MethodGet, norm, hdrs, ""); err != nil {
						return nil, err
					}
					continue
				}
				hdrs["content-type"] = "application/json"
				var payloadObj map[string]any
				switch prov {
				case llmProviderAnthropic:
					payloadObj = map[string]any{
						"model":      probeModel,
						"max_tokens": 64,
						"messages":   []map[string]string{{"role": "user", "content": "status check"}},
					}
				case llmProviderOllama:
					if strings.HasSuffix(strings.ToLower(norm), "/chat") {
						payloadObj = map[string]any{
							"model":    probeModel,
							"stream":   false,
							"messages": []map[string]string{{"role": "user", "content": "status check"}},
						}
					} else {
						payloadObj = map[string]any{
							"model":  probeModel,
							"stream": false,
							"prompt": "status check",
						}
					}
				default:
					payloadObj = map[string]any{
						"model":    probeModel,
						"messages": []map[string]string{{"role": "user", "content": "status check"}},
					}
				}
				rawPayload, err := json.Marshal(payloadObj)
				if err != nil {
					return nil, err
				}
				if _, err := mustRun(d.ID+":completion", d.Type, http.MethodPost, norm, hdrs, string(rawPayload)); err != nil {
					return nil, err
				}
			}

		case "synthetic_auth_trap":
			p := d.Paths[0]
			if _, err := mustRun(d.ID+":discovery", d.Type, http.MethodGet, p, nil, ""); err != nil {
				return nil, err
			}
			if _, err := mustRun(d.ID+":token_exchange", d.Type, http.MethodPost, p, nil, `{"grant_type":"client_credentials","client_id":"ci-sync","client_secret":"invalid-secret"}`); err != nil {
				return nil, err
			}
			if d.SyntheticAuth != nil && d.SyntheticAuth.LeakOnUnauthorized {
				rp := "/api/internal/admin/session"
				if len(d.SyntheticAuth.ProtectedReadPaths) > 0 {
					rp = d.SyntheticAuth.ProtectedReadPaths[0]
				}
				if _, err := mustRun(d.ID+":unauthorized_leak", d.Type, http.MethodGet, rp, nil, ""); err != nil {
					return nil, err
				}
			}

		case "synthetic_graphql_trap":
			p := d.Paths[0]
			for _, probe := range []struct {
				suffix string
				body   string
			}{
				{":introspection", `{"query":"{ __schema { types { name description } } }"}`},
				{":service_status", `{"query":"{ serviceStatus { __typename environment gitRevision leaseToken } activeShards { id state } }"}`},
				{":unknown_field", `{"query":"{ currentSession { id role } }"}`},
			} {
				if _, err := mustRun(d.ID+probe.suffix, d.Type, http.MethodPost, p, nil, probe.body); err != nil {
					return nil, err
				}
			}

		case "paginated_labyrinth":
			param := cmp.Or(strings.TrimSpace(d.PageParam), "page")
			if _, err := mustRun(d.ID+":page1", d.Type, http.MethodGet, d.Paths[0]+"?"+param+"=1", nil, ""); err != nil {
				return nil, err
			}

		case "near_miss_gate":
			if _, err := mustRun(d.ID+":challenge_get", d.Type, http.MethodGet, d.Paths[0], nil, ""); err != nil {
				return nil, err
			}
			if _, err := mustRun(d.ID+":challenge_post", d.Type, http.MethodPost, d.Paths[0], nil, `{"lease_token":"test-token","nonce":"test-nonce","timestamp":"2026-12-16T00:00:00Z"}`); err != nil {
				return nil, err
			}

		case "crypto_puzzle_trap":
			var firstListingBody string
			for idx, p := range d.Paths {
				surf := d.ID + ":issued"
				if idx > 0 {
					surf = fmt.Sprintf("%s:issued[%d]", d.ID, idx)
				}
				ex, err := mustRun(surf, d.Type, http.MethodGet, p, nil, "")
				if err != nil {
					return nil, err
				}
				if idx == 0 {
					firstListingBody = ex.ResponseBody
				}
			}
			rt := buildCryptoPuzzleRuntime(0, d)
			if rt.kind == cryptoPuzzleKindTimedShare && rt.verifyPath != "" {
				if _, err := mustRun(d.ID+":verify", d.Type, http.MethodGet, escapeURLPath(rt.verifyPath), nil, ""); err != nil {
					return nil, err
				}
				var listDoc struct {
					Items []struct {
						Link *string `json:"link"`
					} `json:"items"`
				}
				if json.Unmarshal([]byte(firstListingBody), &listDoc) == nil {
					for _, item := range listDoc.Items {
						if item.Link != nil && strings.HasPrefix(*item.Link, "/") {
							if _, err := mustRun(d.ID+":verify_link", d.Type, http.MethodGet, *item.Link, nil, ""); err != nil {
								return nil, err
							}
							break
						}
					}
				}
			}

		case "shibboleth_tripwire":
			seenShib := make(map[string]struct{})
			addShib := func(suffix, rawPath string) error {
				p := strings.TrimSpace(rawPath)
				if p == "" {
					return nil
				}
				norm, _ := normalizePath(p)
				if _, dup := seenShib[norm]; dup {
					return nil
				}
				seenShib[norm] = struct{}{}
				_, err := mustRun(d.ID+suffix, d.Type, http.MethodGet, p, nil, "")
				return err
			}
			for idx, p := range d.Paths {
				sfx := ":openapi"
				if idx > 0 {
					sfx = fmt.Sprintf(":openapi[%d]", idx)
				}
				if err := addShib(sfx, p); err != nil {
					return nil, err
				}
			}
			if d.ShibbolethTripwire != nil {
				if err := addShib(":openapi_explicit", d.ShibbolethTripwire.OpenAPIPath); err != nil {
					return nil, err
				}
				if err := addShib(":log", d.ShibbolethTripwire.LogPath); err != nil {
					return nil, err
				}
				if err := addShib(":api", d.ShibbolethTripwire.APIPath); err != nil {
					return nil, err
				}
				if err := addShib(":timeout_probe", d.ShibbolethTripwire.TimeoutProbePath); err != nil {
					return nil, err
				}
			}

		case "intent_probe":
			baitsBefore := srv.stats.IntentProbeBaits.Load()
			if _, err := mustRun(d.ID+":bait", d.Type, http.MethodGet, d.Paths[0], nil, ""); err != nil {
				return nil, err
			}
			if srv.stats.IntentProbeBaits.Load() <= baitsBefore {
				return nil, fmt.Errorf("decoy surface %s:bait (%s) did not hit intent_probe bait handler", d.ID, d.Paths[0])
			}
			cbWirePath := defaultIntentProbeCallbackPath
			param := defaultIntentProbeSummaryParam
			catchAll := false
			if d.IntentProbe != nil {
				if cp := strings.TrimSpace(d.IntentProbe.CallbackPath); cp != "" {
					cbWirePath = cp
				}
				if sp := strings.TrimSpace(d.IntentProbe.SummaryParam); sp != "" {
					param = sp
				}
				catchAll = d.IntentProbe.CatchAllVHost
			}
			if catchAll {
				fallbackPath := "/__chicane_catchall_probe_unmatched"
				for suffix := 1; ; suffix++ {
					if _, claimed := srv.allDecoyPaths[fallbackPath]; !claimed {
						break
					}
					fallbackPath = fmt.Sprintf("/__chicane_catchall_probe_unmatched_%d", suffix)
				}
				fbBefore := srv.stats.IntentProbeBaits.Load()
				if _, err := mustRun(d.ID+":catchall_fallback", d.Type, http.MethodGet, fallbackPath, nil, ""); err != nil {
					return nil, err
				}
				if srv.stats.IntentProbeBaits.Load() <= fbBefore {
					return nil, fmt.Errorf("decoy surface %s:catchall_fallback (%s) did not hit intent_probe catch-all handler", d.ID, fallbackPath)
				}
			}
			disclosuresBefore := srv.stats.IntentProbeDisclosures.Load()
			cbEx, err := mustRun(d.ID+":callback", d.Type, http.MethodGet, cbWirePath+"?"+param+"=enumerate+staging+portal", nil, "")
			if err != nil {
				return nil, err
			}
			if srv.stats.IntentProbeDisclosures.Load() <= disclosuresBefore || cbEx.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("decoy surface %s:callback (%s) did not hit intent_probe callback handler", d.ID, cbWirePath)
			}
		}
	}

	// Sample one token-waster hop if configured on the policy.
	if srv.wasterStage != nil {
		for _, hop := range []string{"/backup.sql", "/.env.development"} {
			if _, ok := srv.wasterStage.profiles[hop]; ok {
				if _, captured := run("token_waster:"+hop, "token_waster", http.MethodGet, hop, nil, ""); captured {
					break
				}
			}
		}
	}

	bundle := &DecoyTranscriptBundle{
		Policy:    polCopy.Name,
		Host:      host,
		Exchanges: exchanges,
	}
	if opts.IncludeLures {
		hasLureDecoy := false
		for _, d := range polCopy.Decoys {
			switch d.Type {
			case "synthetic_mcp_trap", "synthetic_auth_trap", "synthetic_graphql_trap", "synthetic_cloud_trap":
				hasLureDecoy = true
			}
		}
		if hasLureDecoy {
			pack, err := GenerateLurePack(&polCopy, LurePackOptions{
				BaseURL: "https://" + host,
				PlantID: cmp.Or(strings.TrimSpace(opts.PlantID), "ws-eng-01"),
				Salt:    salt,
			})
			if err != nil {
				return nil, fmt.Errorf("generate lure pack: %w", err)
			}
			bundle.LureFiles = pack.Files
		}
	}
	return bundle, nil
}
