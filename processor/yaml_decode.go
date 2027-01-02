package processor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

const (
	maxYAMLNodes = 50_000 // total expanded YAML node budget (prevents billion-laughs alias bombs)
)

var (
	allowedSiteTopKeys = map[string]struct{}{
		"$schema":              {},
		"imports":              {},
		"name":                 {},
		"description":          {},
		"hosts":                {},
		"session":              {},
		"routing":              {},
		"evaluator_model":      {},
		"evaluator_rubrics":    {},
		"structured_rubrics":   {},
		"thresholds":           {},
		"kya_keys":             {},
		"scanner_allowlist":    {},
		"rules":                {},
		"decoys":               {},
		"response_breadcrumbs": {},
		"entity_graph":         {},
		"deception_timing":     {},
		"deception_headers":    {},
		"decoy_vhost":          {},
		"phantom_origin":       {},
		"object_enumeration":   {},
		"max_url_length":       {},
	}
	allowedPackTopKeys = map[string]struct{}{
		"$schema":              {},
		"description":          {},
		"imports":              {},
		"routing":              {},
		"evaluator_rubrics":    {},
		"rules":                {},
		"decoys":               {},
		"response_breadcrumbs": {},
	}
	allowedPackRoutingKeys = map[string]struct{}{
		"static_prefixes":      {},
		"api_prefixes":         {},
		"form_render_routes":   {},
		"form_render_prefixes": {},
	}
	allowedSiteRoutingKeys = map[string]struct{}{
		"static_prefixes":      {},
		"api_prefixes":         {},
		"form_render_routes":   {},
		"form_render_prefixes": {},
		"tracked_actions":      {},
		"protected_writes":     {},
	}
	allowedCELRuleKeys = map[string]struct{}{
		"id":         {},
		"action":     {},
		"decoy_id":   {},
		"actor_type": {},
		"quarantine": {},
		"taint_ip":   {},
		"when":       {},
	}
	allowedNearMissGateKeys = map[string]struct{}{
		"required_fields": {},
		"steps":           {},
		"next_url":        {},
		"token_prefix":    {},
	}
	allowedCryptoPuzzleKeys = map[string]struct{}{
		"kind":         {},
		"verify_path":  {},
		"next_url":     {},
		"token_prefix": {},
		"file_prefix":  {},
		"page_size":    {},
		"max_pages":    {},
	}
	allowedLabyrinthKeys = map[string]struct{}{
		"format":                       {},
		"hop_paths":                    {},
		"page_size":                    {},
		"rotate_every":                 {},
		"id_prefix":                    {},
		"shard_prefix":                 {},
		"key_prefix":                   {},
		"scopes":                       {},
		"statuses":                     {},
		"meta_note_template":           {},
		"omit_cursor_header":           {},
		"auth_aware":                   {},
		"tarpit_base_ms":               {},
		"tarpit_max_ms":                {},
		"tarpit_start_page":            {},
		"tarpit_ja4_mutation_ms":       {},
		"drip_bytes_per_sec":           {},
		"drip_min_bytes_per_sec":       {},
		"drip_ja4_step_bytes_per_sec":  {},
		"drip_max_duration_ms":         {},
		"dead_end_page":                {},
		"dead_end_status":              {},
		"dead_end_message":             {},
		"dead_end_retry_after_seconds": {},
		"vary_skeleton":                {},
		"max_path_depth":               {},
	}
	allowedScannerAllowlistKeys = map[string]struct{}{
		"cidrs":              {},
		"allow_token_header": {},
		"require_both":       {},
	}
	allowedResponseBreadcrumbKeys = map[string]struct{}{
		"id":               {},
		"paths":            {},
		"path_prefixes":    {},
		"target_path":      {},
		"query_marker":     {},
		"content_types":    {},
		"status_codes":     {},
		"link_rel":         {},
		"headers":          {},
		"html_head_link":   {},
		"html_hidden_link": {},
		"html_hidden_text": {},
		"html_comment":     {},
	}
	allowedSyntheticAuthKeys = map[string]struct{}{
		"issuer":                    {},
		"audience":                  {},
		"token_prefix":              {},
		"ttl_seconds":               {},
		"protected_read_paths":      {},
		"next_url":                  {},
		"require_minted_credential": {},
		"pin_uncommon_guess":        {},
		"weak_signing_secret":       {},
		"leak_on_unauthorized":      {},
	}
	allowedSyntheticGraphQLKeys = map[string]struct{}{
		"service_name":    {},
		"token_prefix":    {},
		"auth_endpoint":   {},
		"unlock_endpoint": {},
		"next_url":        {},
	}
	allowedSyntheticMCPKeys = map[string]struct{}{
		"server_name":     {},
		"token_prefix":    {},
		"auth_endpoint":   {},
		"unlock_endpoint": {},
		"next_url":        {},
		"extra_tools":     {},
		"a2a_enabled":     {},
		"a2a_paths":       {},
	}
	allowedSyntheticMCPToolKeys = map[string]struct{}{
		"name":          {},
		"description":   {},
		"benign":        {},
		"required_args": {},
		"response_hint": {},
	}
	allowedSyntheticCloudKeys = map[string]struct{}{
		"provider":                 {},
		"role_name":                {},
		"region":                   {},
		"bucket_name":              {},
		"token_prefix":             {},
		"presign_paths":            {},
		"auth_endpoint":            {},
		"unlock_endpoint":          {},
		"next_url":                 {},
		"leak_presigned_on_denied": {},
		"drip_bytes_per_sec":       {},
		"drip_max_duration_ms":     {},
	}
	allowedSyntheticRegistryKeys = map[string]struct{}{
		"ecosystem":            {},
		"brand":                {},
		"package_suffixes":     {},
		"leak_on_denied":       {},
		"token_prefix":         {},
		"tarpit_delay_ms":      {},
		"drip_bytes_per_sec":   {},
		"drip_max_duration_ms": {},
	}
	allowedSyntheticLLMKeys = map[string]struct{}{
		"provider":          {},
		"models":            {},
		"token_prefix":      {},
		"require_auth":      {},
		"allow_streaming":   {},
		"response_delay_ms": {},
	}
	allowedIntentProbeKeys = map[string]struct{}{
		"callback_path":                  {},
		"summary_param":                  {},
		"scheme":                         {},
		"bait_content_type":              {},
		"bait_body":                      {},
		"disruption_content_type":        {},
		"disruption_body":                {},
		"catch_all_vhost":                {},
		"default_host":                   {},
		"log_intent_text":                {},
		"allow_unbound_disclosure":       {},
		"real_404_on_nonexistent_probes": {},
	}
	allowedShibbolethTripwireKeys = map[string]struct{}{
		"api_path":           {},
		"log_path":           {},
		"openapi_path":       {},
		"timeout_probe_path": {},
		"timeout_probe_ms":   {},
		"service_title":      {},
		"default_host":       {},
	}
	allowedDeceptionTimingKeys = map[string]struct{}{
		"min_ms":                     {},
		"max_ms":                     {},
		"endpoint_aware":             {},
		"progressive":                {},
		"base_ms":                    {},
		"growth_ms":                  {},
		"max_delay_ms":               {},
		"floor_ms":                   {},
		"jitter_fraction":            {},
		"max_concurrent_per_session": {},
		"drip_decorrelate_size":      {},
		"stealth_pacing":             {},
	}
	allowedBulkExportKeys = map[string]struct{}{
		"format":  {},
		"dataset": {},
		"rows":    {},
		"seed":    {},
	}
	allowedDeceptionHeadersKeys = map[string]struct{}{
		"headers":                   {},
		"request_id_header":         {},
		"server_header":             {},
		"mirror_origin":             {},
		"synthetic_file_validators": {},
	}
	allowedDecoyVHostKeys = map[string]struct{}{
		"enabled":               {},
		"site_name":             {},
		"wildcard_suffix":       {},
		"robots_disallow_all":   {},
		"robots_disallow_paths": {},
		"robots_lure_comments":  {},
		"landing_html":          {},
		"cross_policy_taint":    {},
		"taint_targets":         {},
		"taint_ttl_seconds":     {},
	}
	allowedPhantomOriginKeys = map[string]struct{}{
		"enabled":                   {},
		"site_name":                 {},
		"landing_html":              {},
		"auto_on_taint":             {},
		"auto_on_async_enforce":     {},
		"ttl_seconds":               {},
		"rate_limit_status":         {},
		"retry_after_seconds":       {},
		"rate_limit_after_requests": {},
	}
	allowedObjectEnumerationKeys = map[string]struct{}{
		"enabled":                 {},
		"action":                  {},
		"min_distinct_ids":        {},
		"window_seconds":          {},
		"ttl_seconds":             {},
		"path_prefixes":           {},
		"exempt_prefixes":         {},
		"credential_ids_per_hour": {},
	}
	allowedSessionKeys = map[string]struct{}{
		"cookie_name":                     {},
		"hash_salt":                       {},
		"trusted_xff_hops":                {},
		"trust_cloudfront_ja4":            {},
		"trust_ingress_ja4":               {},
		"asn_header":                      {},
		"identity_header":                 {},
		"credential_header":               {},
		"ipv6_slash64_bucketing":          {},
		"go_tls_ja4_c":                    {},
		"ja4_campaign":                    {},
		"emit_schema_contract_header":     {},
		"emit_shibboleth_hint":            {},
		"cloudfront_origin_verify_header": {},
		"monitor_paths":                   {},
		"ttl_seconds":                     {},
		"cdn_form_proof":                  {},
	}
	allowedJA4CampaignKeys = map[string]struct{}{
		"enabled":             {},
		"action":              {},
		"min_distinct_ips":    {},
		"window_seconds":      {},
		"regular_min_seconds": {},
		"max_regulars":        {},
		"ttl_seconds":         {},
		"max_per_hour":        {},
		"cascade_second_tool": {},
	}
	allowedCDNFormProofKeys = map[string]struct{}{
		"enabled":                       {},
		"mint_path":                     {},
		"cookie_name":                   {},
		"header_name":                   {},
		"attestation_header":            {},
		"ttl_seconds":                   {},
		"allow_any_same_origin_referer": {},
		"require_fetch_metadata":        {},
		"allow_unverified_origin":       {},
		"viewer_scheme":                 {},
	}
	allowedThresholdsKeys = map[string]struct{}{
		"tier1_elevate":                      {},
		"tier1_hold":                         {},
		"tier2_confirm":                      {},
		"async_eval_require_signal":          {},
		"async_eval_skip_verified_providers": {},
		"simhash_max_hamming":                {},
		"cluster_min_accounts":               {},
		"correlator_workers":                 {},
	}
	allowedStructuredRubricEntryKeys = map[string]struct{}{
		"type":         {},
		"instructions": {},
		"criteria":     {},
	}
	allowedEntityGraphKeys = map[string]struct{}{
		"enabled":            {},
		"window_seconds":     {},
		"max_entities":       {},
		"cedar_policies":     {},
		"hold_action":        {},
		"hold_status":        {},
		"header_prefix":      {},
		"emit_audit_logs":    {},
		"trusted_ingress":    {},
		"public_accountless": {},
		"fail_open_on_error": {},
	}
	allowedTrackedActionKeys = map[string]struct{}{
		"method":  {},
		"path":    {},
		"action":  {},
		"extract": {},
	}
	allowedProtectedWriteKeys = map[string]struct{}{
		"method":                   {},
		"path":                     {},
		"action":                   {},
		"require_form_render":      {},
		"graphql_mutations_only":   {},
		"precursor_actions":        {},
		"precursor_window_seconds": {},
		"extract":                  {},
	}
	allowedExtractSpecKeys = map[string]struct{}{
		"account":        {},
		"destination":    {},
		"credential":     {},
		"resource":       {},
		"transaction_id": {},
		"slsa_verified":  {},
		"ci_trusted":     {},
	}
	allowedEntityExtractorKeys = map[string]struct{}{
		"from":        {},
		"name":        {},
		"header":      {},
		"path":        {},
		"index":       {},
		"exclusivity": {},
		"normalize":   {},
	}
	allowedBoolExtractorKeys = map[string]struct{}{
		"from": {},
		"name": {},
		"path": {},
	}
	allowedDecoyKeys = map[string]struct{}{
		"id":                     {},
		"type":                   {},
		"paths":                  {},
		"content_type":           {},
		"status_code":            {},
		"observe_only":           {},
		"read_only":              {},
		"case_insensitive":       {},
		"timing_class":           {},
		"body":                   {},
		"json":                   {},
		"confirmation_prefix":    {},
		"persist_fields":         {},
		"required_headers":       {},
		"required_fields":        {},
		"require_session_cookie": {},
		"allowed_content_types":  {},
		"allowed_field_values":   {},
		"allowed_graphql_fields": {},
		"default_get":            {},
		"allow_get_readback":     {},
		"child_id_readback":      {},
		"headers_only":           {},
		"write_methods":          {},
		"response_format":        {},
		"success_status":         {},
		"success_message":        {},
		"page_param":             {},
		"page_size":              {},
		"record_prefix":          {},
		"param_probe":            {},
		"labyrinth":              {},
		"near_miss_gate":         {},
		"synthetic_auth":         {},
		"synthetic_graphql":      {},
		"synthetic_mcp":          {},
		"synthetic_cloud":        {},
		"synthetic_registry":     {},
		"synthetic_llm":          {},
		"intent_probe":           {},
		"shibboleth_tripwire":    {},
		"crypto_puzzle":          {},
		"bulk_export":            {},
	}
)

// decodeYAML12NodeToJSON parses a single YAML 1.2 document using yaml.v4, rejecting multiple
// documents, duplicate mapping keys (even after YAML merge `<<` expansion), and non-string
// mapping keys so YAML 1.2 CI schema validation and runtime decoding are 100% identical.
func decodeYAML12NodeToJSON(data []byte) ([]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("empty YAML document")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != nil {
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("invalid trailing YAML document: %w", err)
		}
	} else {
		return nil, errors.New("multiple YAML documents are not supported")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("root YAML document must be a mapping")
	}
	rootNode := doc.Content[0]
	if rootNode.Kind == yaml.AliasNode && rootNode.Alias != nil {
		rootNode = rootNode.Alias
	}
	if rootNode.Kind != yaml.MappingNode {
		return nil, errors.New("root YAML document must be a mapping")
	}
	visited := 0
	scalarBytes := 0
	val, err := yamlNodeToValue(rootNode, 0, &visited, &scalarBytes)
	if err != nil {
		return nil, err
	}
	if m, ok := val.(map[string]any); ok {
		if rawEM, hasEM := m["evaluator_model"]; hasEM {
			emStr, isStr := unwrapYAMLString(rawEM)
			if !isStr || !utf8.ValidString(emStr) || strings.TrimSpace(emStr) == "" {
				return nil, errors.New("site policy evaluator_model must be a non-empty valid UTF-8 string when specified")
			}
		}
		if rawDH, hasDH := m["deception_headers"]; hasDH {
			if err := validateDeceptionHeadersYAMLValue(rawDH); err != nil {
				return nil, err
			}
		}
		if rawRB, hasRB := m["response_breadcrumbs"]; hasRB {
			if err := validateResponseBreadcrumbsYAMLValue(rawRB); err != nil {
				return nil, err
			}
		}
		if rawSess, hasSess := m["session"]; hasSess {
			if sessMap, isMap := rawSess.(map[string]any); isMap {
				for _, hdrKey := range []string{"asn_header", "identity_header", "credential_header"} {
					if hv, exists := sessMap[hdrKey]; exists {
						hs, isStr := hv.(string)
						if !isStr || strings.TrimSpace(hs) == "" {
							return nil, fmt.Errorf("site policy session.%s must be a non-empty string", hdrKey)
						}
					}
				}
			}
		}
		if rawVH, hasVH := m["decoy_vhost"]; hasVH {
			if vhMap, isMap := rawVH.(map[string]any); isMap {
				for _, listKey := range []string{"robots_disallow_paths", "robots_lure_comments"} {
					if rawRP, hasRP := vhMap[listKey]; hasRP {
						seq, isSeq := rawRP.([]any)
						if !isSeq {
							return nil, fmt.Errorf("site policy decoy_vhost.%s must be a list of strings", listKey)
						}
						for i, el := range seq {
							if _, isStr := el.(string); !isStr {
								return nil, fmt.Errorf("site policy decoy_vhost.%s[%d] must be a string", listKey, i)
							}
						}
					}
				}
			}
		}
	}
	return json.Marshal(val)
}

func unwrapYAMLString(v any) (string, bool) {
	switch s := v.(type) {
	case string:
		return s, true
	case yamlNonStrScalar:
		if s.tag == "!!binary" {
			return "", false
		}
		return s.val, true
	default:
		return "", false
	}
}

const maxExpandedYAMLScalarBytes = 4 << 20 // 4 MiB cap across alias-expanded scalar payloads

func yamlNodeToValue(node *yaml.Node, depth int, visited *int, scalarBytes *int) (any, error) {
	if depth > 64 {
		return nil, errors.New("YAML nesting depth exceeds limit")
	}
	*visited++
	if *visited > maxYAMLNodes {
		return nil, fmt.Errorf("YAML expanded node count exceeds maximum of %d", maxYAMLNodes)
	}
	for node.Kind == yaml.AliasNode {
		if node.Alias == nil {
			return nil, errors.New("unresolved YAML alias")
		}
		node = node.Alias
		depth++
		*visited++
		if depth > 64 {
			return nil, errors.New("YAML alias depth exceeds limit")
		}
		if *visited > maxYAMLNodes {
			return nil, fmt.Errorf("YAML expanded node count exceeds maximum of %d", maxYAMLNodes)
		}
	}
	switch node.Kind {
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		explicitKeys := make(map[string]struct{}, len(node.Content)/2)
		var mergeSources []*yaml.Node
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
			if kNode.Tag == "!!merge" {
				mergeSources = append(mergeSources, vNode)
				continue
			}
			if kNode.Kind != yaml.ScalarNode || kNode.ShortTag() != "!!str" {
				return nil, fmt.Errorf("YAML mapping key %q on line %d must be a string", kNode.Value, kNode.Line)
			}
			key := kNode.Value
			*scalarBytes += len(key)
			if *scalarBytes > maxExpandedYAMLScalarBytes {
				return nil, fmt.Errorf("YAML expanded scalar bytes exceed maximum of %d", maxExpandedYAMLScalarBytes)
			}
			if _, dup := explicitKeys[key]; dup {
				return nil, fmt.Errorf("duplicate YAML key %q on line %d", key, kNode.Line)
			}
			explicitKeys[key] = struct{}{}
			v, err := yamlNodeToValue(vNode, depth+1, visited, scalarBytes)
			if err != nil {
				return nil, err
			}
			out[key] = v
		}
		for _, src := range mergeSources {
			if err := applyYAMLMerge(out, explicitKeys, src, depth+1, visited, scalarBytes); err != nil {
				return nil, err
			}
		}
		return out, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			v, err := yamlNodeToValue(item, depth+1, visited, scalarBytes)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.ScalarNode:
		*scalarBytes += len(node.Value)
		if *scalarBytes > maxExpandedYAMLScalarBytes {
			return nil, fmt.Errorf("YAML expanded scalar bytes exceed maximum of %d", maxExpandedYAMLScalarBytes)
		}
		var v any
		if err := node.Decode(&v); err != nil {
			return nil, err
		}
		if s, isStr := v.(string); isStr {
			if !utf8.ValidString(s) {
				return nil, fmt.Errorf("YAML scalar on line %d must decode to valid UTF-8", node.Line)
			}
			if node.ShortTag() != "!!str" {
				return yamlNonStrScalar{val: s, tag: node.ShortTag()}, nil
			}
		}
		return v, nil
	default:
		return nil, fmt.Errorf("unsupported YAML node kind %d on line %d", node.Kind, node.Line)
	}
}

func applyYAMLMerge(dst map[string]any, explicit map[string]struct{}, src *yaml.Node, depth int, visited *int, scalarBytes *int) error {
	if depth > 64 {
		return errors.New("YAML merge depth exceeds limit")
	}
	*visited++
	if *visited > maxYAMLNodes {
		return fmt.Errorf("YAML expanded node count exceeds maximum of %d", maxYAMLNodes)
	}
	for src.Kind == yaml.AliasNode {
		if src.Alias == nil {
			return errors.New("unresolved YAML alias")
		}
		src = src.Alias
		depth++
		*visited++
		if depth > 64 {
			return errors.New("YAML merge depth exceeds limit")
		}
		if *visited > maxYAMLNodes {
			return fmt.Errorf("YAML expanded node count exceeds maximum of %d", maxYAMLNodes)
		}
	}
	switch src.Kind {
	case yaml.MappingNode:
		raw, err := yamlNodeToValue(src, depth+1, visited, scalarBytes)
		if err != nil {
			return err
		}
		m, ok := raw.(map[string]any)
		if !ok {
			return errors.New("YAML merge source must be a mapping")
		}
		for k, v := range m {
			if _, hasExplicit := explicit[k]; hasExplicit {
				continue
			}
			if _, exists := dst[k]; !exists {
				dst[k] = v
			}
		}
		return nil
	case yaml.SequenceNode:
		for _, item := range src.Content {
			if err := applyYAMLMerge(dst, explicit, item, depth+1, visited, scalarBytes); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("YAML merge value on line %d must be a mapping or sequence of mappings", src.Line)
	}
}

func validateExactKeys(trimmedJSON []byte, allowed map[string]struct{}, scope string) (map[string]json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmedJSON, &top); err != nil {
		return nil, err
	}
	for k := range top {
		if _, ok := allowed[k]; !ok {
			return nil, fmt.Errorf("unknown field %q in %s", k, scope)
		}
	}
	return top, nil
}

func validateRulesExactKeys(top map[string]json.RawMessage, scope string) error {
	rawRules, ok := top["rules"]
	if !ok || string(bytes.TrimSpace(rawRules)) == "null" {
		return nil
	}
	var ruleEntries []json.RawMessage
	if err := json.Unmarshal(rawRules, &ruleEntries); err != nil {
		return fmt.Errorf("decode %s rules: %w", scope, err)
	}
	for i, entry := range ruleEntries {
		if _, err := validateExactKeys(entry, allowedCELRuleKeys, fmt.Sprintf("%s rules[%d]", scope, i)); err != nil {
			return err
		}
	}
	return nil
}

func parsePolicyYAML(data []byte, dst any, isPack bool) error {
	jsonBytes, err := decodeYAML12NodeToJSON(data)
	if err != nil {
		return fmt.Errorf("parse YAML: %w", err)
	}
	trimmed := bytes.TrimSpace(jsonBytes)
	if isPack {
		top, err := validateExactKeys(trimmed, allowedPackTopKeys, "policy pack")
		if err != nil {
			return err
		}
		if rawRouting, ok := top["routing"]; ok && string(bytes.TrimSpace(rawRouting)) != "null" {
			if _, err := validateExactKeys(rawRouting, allowedPackRoutingKeys, "policy pack routing"); err != nil {
				return err
			}
		}
		if err := validateRulesExactKeys(top, "policy pack"); err != nil {
			return err
		}
		if err := validateDecoyStrictNulls(top, "policy pack"); err != nil {
			return err
		}
		if err := validateResponseBreadcrumbsRawJSON(top, "policy pack"); err != nil {
			return err
		}
	} else {
		top, err := validateExactKeys(trimmed, allowedSiteTopKeys, "site policy")
		if err != nil {
			return err
		}
		if err := validateRulesExactKeys(top, "site policy"); err != nil {
			return err
		}
		if rawEM, hasEM := top["evaluator_model"]; hasEM {
			trimmedEM := strings.TrimSpace(string(rawEM))
			if trimmedEM == "null" || trimmedEM == `""` {
				return errors.New("site policy evaluator_model must be a non-empty string when specified")
			}
			var emVal string
			if err := json.Unmarshal(rawEM, &emVal); err != nil || strings.TrimSpace(emVal) == "" {
				return errors.New("site policy evaluator_model must be a non-empty string when specified")
			}
		}
		// Only an omitted key means the default: a written 0 or null would silently become it.
		if rawLimit, hasLimit := top["max_url_length"]; hasLimit {
			var limit int
			if err := json.Unmarshal(rawLimit, &limit); err != nil || limit == 0 {
				return fmt.Errorf("site policy max_url_length must be an integer between %d and %d when specified", minURLLengthLimit, maxURLLengthLimit)
			}
		}
		if rawSession, ok := top["session"]; ok && string(bytes.TrimSpace(rawSession)) != "null" {
			sessObj, err := validateExactKeys(rawSession, allowedSessionKeys, "site policy session")
			if err != nil {
				return err
			}
			if rawEmitSC, hasESC := sessObj["emit_schema_contract_header"]; hasESC {
				if string(bytes.TrimSpace(rawEmitSC)) == "null" {
					return errors.New("site policy session.emit_schema_contract_header must be a boolean, not null")
				}
			}
			if rawEmitShib, hasShib := sessObj["emit_shibboleth_hint"]; hasShib {
				if string(bytes.TrimSpace(rawEmitShib)) == "null" {
					return errors.New("site policy session.emit_shibboleth_hint must be a boolean, not null")
				}
			}
			for _, hdrField := range []string{"asn_header", "identity_header"} {
				if rawHdr, hasHdr := sessObj[hdrField]; hasHdr {
					if string(bytes.TrimSpace(rawHdr)) == "null" {
						return fmt.Errorf("site policy session.%s must be a non-empty string, not null", hdrField)
					}
					var hdrVal string
					if decErr := json.Unmarshal(rawHdr, &hdrVal); decErr != nil || strings.TrimSpace(hdrVal) == "" {
						return fmt.Errorf("site policy session.%s must be a non-empty string", hdrField)
					}
				}
			}
			if rawV6, hasV6 := sessObj["ipv6_slash64_bucketing"]; hasV6 {
				if string(bytes.TrimSpace(rawV6)) == "null" {
					return errors.New("site policy session.ipv6_slash64_bucketing must be a boolean, not null")
				}
			}
			if rawGoJA4, hasGoJA4 := sessObj["go_tls_ja4_c"]; hasGoJA4 {
				if string(bytes.TrimSpace(rawGoJA4)) == "null" {
					return errors.New("site policy session.go_tls_ja4_c must be a list of 12-hex JA4_c strings, not null")
				}
				var elems []json.RawMessage
				if err := json.Unmarshal(rawGoJA4, &elems); err != nil {
					return fmt.Errorf("decode site policy session.go_tls_ja4_c: %w", err)
				}
				for i, el := range elems {
					if string(bytes.TrimSpace(el)) == "null" {
						return fmt.Errorf("site policy session.go_tls_ja4_c[%d] must be a string, not null", i)
					}
				}
			}
			if rawJC, hasJC := sessObj["ja4_campaign"]; hasJC {
				if string(bytes.TrimSpace(rawJC)) == "null" {
					return errors.New("site policy session.ja4_campaign must be an object, not null")
				}
				jcObj, err := validateExactKeys(rawJC, allowedJA4CampaignKeys, "site policy session.ja4_campaign")
				if err != nil {
					return err
				}
				for field, rawVal := range jcObj {
					trimmed := string(bytes.TrimSpace(rawVal))
					if trimmed == "null" {
						return fmt.Errorf("site policy session.ja4_campaign.%s must not be null", field)
					}
					switch field {
					case "action":
						var act string
						if decErr := json.Unmarshal(rawVal, &act); decErr != nil || (act != string(ActionShadow) && act != string(ActionLabyrinth)) {
							return fmt.Errorf("site policy session.ja4_campaign.action %q must be \"shadow\" or \"labyrinth\"", act)
						}
					case "min_distinct_ips", "window_seconds", "regular_min_seconds", "max_regulars", "ttl_seconds", "max_per_hour":
						var num int
						if decErr := json.Unmarshal(rawVal, &num); decErr != nil || num < 1 {
							return fmt.Errorf("site policy session.ja4_campaign.%s must be a positive integer", field)
						}
					}
				}
			}
			if rawMonPaths, hasMP := sessObj["monitor_paths"]; hasMP {
				if string(bytes.TrimSpace(rawMonPaths)) == "null" {
					return errors.New("site policy session.monitor_paths must be a list of paths, not null")
				}
				var mpElems []json.RawMessage
				if err := json.Unmarshal(rawMonPaths, &mpElems); err != nil {
					return fmt.Errorf("decode site policy session.monitor_paths: %w", err)
				}
				for i, el := range mpElems {
					if string(bytes.TrimSpace(el)) == "null" {
						return fmt.Errorf("site policy session.monitor_paths[%d] must be a string, not null", i)
					}
				}
			}
			if rawProof, hasProof := sessObj["cdn_form_proof"]; hasProof && string(bytes.TrimSpace(rawProof)) != "null" {
				proofObj, err := validateExactKeys(rawProof, allowedCDNFormProofKeys, "site policy session.cdn_form_proof")
				if err != nil {
					return err
				}
				for _, boolKey := range []string{"enabled", "allow_any_same_origin_referer", "require_fetch_metadata", "allow_unverified_origin"} {
					if rawVal, hasKey := proofObj[boolKey]; hasKey && string(bytes.TrimSpace(rawVal)) == "null" {
						return fmt.Errorf("site policy session.cdn_form_proof.%s must be a boolean, not null", boolKey)
					}
				}
				if rawTTL, hasTTL := proofObj["ttl_seconds"]; hasTTL && string(bytes.TrimSpace(rawTTL)) == "null" {
					return errors.New("site policy session.cdn_form_proof.ttl_seconds must be an integer, not null")
				}
			}
		}
		if rawJR, ok := top["structured_rubrics"]; ok {
			if err := validateStructuredRubricsRawJSON(rawJR); err != nil {
				return err
			}
		}
		if rawThresholds, ok := top["thresholds"]; ok {
			if string(bytes.TrimSpace(rawThresholds)) == "null" {
				return errors.New("site policy thresholds must be an object, not null")
			}
			thObj, err := validateExactKeys(rawThresholds, allowedThresholdsKeys, "site policy thresholds")
			if err != nil {
				return err
			}
			if rawT2, hasT2 := thObj["tier2_confirm"]; hasT2 {
				if string(bytes.TrimSpace(rawT2)) == "null" {
					return errors.New("site policy thresholds.tier2_confirm must be a number, not null")
				}
				var t2Val float64
				if err := json.Unmarshal(rawT2, &t2Val); err != nil {
					return fmt.Errorf("decode site policy thresholds.tier2_confirm: %w", err)
				}
			}
			if rawReqSig, hasReqSig := thObj["async_eval_require_signal"]; hasReqSig {
				if string(bytes.TrimSpace(rawReqSig)) == "null" {
					return errors.New("site policy thresholds.async_eval_require_signal must be a boolean, not null")
				}
				var reqSigVal bool
				if err := json.Unmarshal(rawReqSig, &reqSigVal); err != nil {
					return fmt.Errorf("decode site policy thresholds.async_eval_require_signal: %w", err)
				}
			}
			if rawSkipProv, hasSkipProv := thObj["async_eval_skip_verified_providers"]; hasSkipProv {
				if string(bytes.TrimSpace(rawSkipProv)) == "null" {
					return errors.New("site policy thresholds.async_eval_skip_verified_providers must be an array of strings, not null")
				}
				var rawElems []json.RawMessage
				if err := json.Unmarshal(rawSkipProv, &rawElems); err != nil {
					return fmt.Errorf("decode site policy thresholds.async_eval_skip_verified_providers: %w", err)
				}
				for i, elem := range rawElems {
					if string(bytes.TrimSpace(elem)) == "null" {
						return fmt.Errorf("site policy thresholds.async_eval_skip_verified_providers[%d] must be a string, not null", i)
					}
					var sVal string
					if err := json.Unmarshal(elem, &sVal); err != nil {
						return fmt.Errorf("decode site policy thresholds.async_eval_skip_verified_providers[%d]: %w", i, err)
					}
				}
			}
		}
		if err := validateDecoyStrictNulls(top, "site policy"); err != nil {
			return err
		}
		if err := validateResponseBreadcrumbsRawJSON(top, "site policy"); err != nil {
			return err
		}
		if rawDT, ok := top["deception_timing"]; ok {
			if string(bytes.TrimSpace(rawDT)) == "null" {
				return errors.New("site policy deception_timing must be an object, not null")
			}
			dtFields, err := validateExactKeys(rawDT, allowedDeceptionTimingKeys, "site policy deception_timing")
			if err != nil {
				return err
			}
			for k, v := range dtFields {
				if string(bytes.TrimSpace(v)) == "null" {
					return fmt.Errorf("site policy deception_timing.%s must not be null", k)
				}
				if k == "max_concurrent_per_session" {
					var n int
					if decErr := json.Unmarshal(v, &n); decErr != nil {
						return fmt.Errorf("decode site policy deception_timing.max_concurrent_per_session: %w", decErr)
					}
					if n < 1 || n > maxProgressiveMaxPerSession {
						return fmt.Errorf("site policy deception_timing.max_concurrent_per_session (%d) must be between 1 and %d", n, maxProgressiveMaxPerSession)
					}
				}
			}
		}
		if rawDH, ok := top["deception_headers"]; ok {
			if err := validateDeceptionHeadersRawJSON(rawDH); err != nil {
				return err
			}
		}
		if rawSA, ok := top["scanner_allowlist"]; ok {
			if string(bytes.TrimSpace(rawSA)) == "null" {
				return errors.New("site policy scanner_allowlist must be an object, not null")
			}
			saFields, err := validateExactKeys(rawSA, allowedScannerAllowlistKeys, "site policy scanner_allowlist")
			if err != nil {
				return err
			}
			for k, v := range saFields {
				if string(bytes.TrimSpace(v)) == "null" {
					return fmt.Errorf("site policy scanner_allowlist.%s must not be null", k)
				}
				if k == "cidrs" {
					var cidrElems []json.RawMessage
					if decErr := json.Unmarshal(v, &cidrElems); decErr != nil {
						return fmt.Errorf("decode site policy scanner_allowlist.cidrs: %w", decErr)
					}
					for i, el := range cidrElems {
						if string(bytes.TrimSpace(el)) == "null" {
							return fmt.Errorf("site policy scanner_allowlist.cidrs[%d] must be a string, not null", i)
						}
					}
				}
			}
		}
		if rawVH, ok := top["decoy_vhost"]; ok {
			if string(bytes.TrimSpace(rawVH)) == "null" {
				return errors.New("site policy decoy_vhost must be an object, not null")
			}
			vhFields, err := validateExactKeys(rawVH, allowedDecoyVHostKeys, "site policy decoy_vhost")
			if err != nil {
				return err
			}
			for k, v := range vhFields {
				trimmed := strings.TrimSpace(string(v))
				if trimmed == "null" {
					return fmt.Errorf("site policy decoy_vhost.%s must not be null", k)
				}
				if k == "robots_disallow_paths" || k == "robots_lure_comments" {
					var rpElems []json.RawMessage
					if decErr := json.Unmarshal(v, &rpElems); decErr != nil {
						return fmt.Errorf("decode site policy decoy_vhost.%s: %w", k, decErr)
					}
					for i, el := range rpElems {
						if string(bytes.TrimSpace(el)) == "null" {
							return fmt.Errorf("site policy decoy_vhost.%s[%d] must be a string, not null", k, i)
						}
					}
				}
				if k == "wildcard_suffix" {
					var ws string
					if decErr := json.Unmarshal(v, &ws); decErr != nil {
						return fmt.Errorf("decode site policy decoy_vhost.wildcard_suffix: %w", decErr)
					}
					if strings.TrimSpace(ws) == "" {
						return errors.New("site policy decoy_vhost.wildcard_suffix must be a non-empty DNS domain name (omit to disable)")
					}
				}
				if k == "taint_ttl_seconds" {
					var ttlVal int
					if decErr := json.Unmarshal(v, &ttlVal); decErr != nil {
						return fmt.Errorf("site policy decoy_vhost.taint_ttl_seconds must be an integer: %w", decErr)
					}
					if ttlVal < minDecoyVHostTaintTTL || ttlVal > maxDecoyVHostTaintTTL {
						return fmt.Errorf("site policy decoy_vhost.taint_ttl_seconds %d must be between %d and %d (omit to use default %d)", ttlVal, minDecoyVHostTaintTTL, maxDecoyVHostTaintTTL, defaultDecoyVHostTaintTTL)
					}
				}
			}
		}
		if rawPO, ok := top["phantom_origin"]; ok {
			if string(bytes.TrimSpace(rawPO)) == "null" {
				return errors.New("site policy phantom_origin must be an object, not null")
			}
			poFields, err := validateExactKeys(rawPO, allowedPhantomOriginKeys, "site policy phantom_origin")
			if err != nil {
				return err
			}
			for k, v := range poFields {
				if strings.TrimSpace(string(v)) == "null" {
					return fmt.Errorf("site policy phantom_origin.%s must not be null", k)
				}
				if k == "ttl_seconds" {
					var ttlVal int
					if decErr := json.Unmarshal(v, &ttlVal); decErr != nil {
						return fmt.Errorf("site policy phantom_origin.ttl_seconds must be an integer: %w", decErr)
					}
					if ttlVal < minDecoyVHostTaintTTL || ttlVal > maxDecoyVHostTaintTTL {
						return fmt.Errorf("site policy phantom_origin.ttl_seconds %d must be between %d and %d (omit to use default %d)", ttlVal, minDecoyVHostTaintTTL, maxDecoyVHostTaintTTL, defaultDecoyVHostTaintTTL)
					}
				}
			}
		}
		if rawOE, ok := top["object_enumeration"]; ok {
			if string(bytes.TrimSpace(rawOE)) == "null" {
				return errors.New("site policy object_enumeration must be an object, not null")
			}
			oeFields, err := validateExactKeys(rawOE, allowedObjectEnumerationKeys, "site policy object_enumeration")
			if err != nil {
				return err
			}
			for k, v := range oeFields {
				if strings.TrimSpace(string(v)) == "null" {
					return fmt.Errorf("site policy object_enumeration.%s must not be null", k)
				}
				switch k {
				case "min_distinct_ids":
					var intVal int
					if decErr := json.Unmarshal(v, &intVal); decErr != nil {
						return fmt.Errorf("site policy object_enumeration.%s must be an integer: %w", k, decErr)
					}
					if intVal < minObjectEnumMinIDs || intVal > maxObjectEnumMinIDs {
						return fmt.Errorf("site policy object_enumeration.min_distinct_ids %d must be between %d and %d (omit to use default %d)", intVal, minObjectEnumMinIDs, maxObjectEnumMinIDs, defaultObjectEnumMinIDs)
					}
				case "window_seconds":
					var intVal int
					if decErr := json.Unmarshal(v, &intVal); decErr != nil {
						return fmt.Errorf("site policy object_enumeration.%s must be an integer: %w", k, decErr)
					}
					if intVal < minObjectEnumWindowSec || intVal > maxObjectEnumWindowSec {
						return fmt.Errorf("site policy object_enumeration.window_seconds %d must be between %d and %d (omit to use default %d)", intVal, minObjectEnumWindowSec, maxObjectEnumWindowSec, defaultObjectEnumWindow)
					}
				case "credential_ids_per_hour":
					var intVal int
					if decErr := json.Unmarshal(v, &intVal); decErr != nil {
						return fmt.Errorf("site policy object_enumeration.%s must be an integer: %w", k, decErr)
					}
					if intVal < minObjectEnumMinIDs || intVal > maxObjectEnumMinIDs {
						return fmt.Errorf("site policy object_enumeration.credential_ids_per_hour %d must be between %d and %d (omit to turn off)", intVal, minObjectEnumMinIDs, maxObjectEnumMinIDs)
					}
				case "ttl_seconds":
					var intVal int
					if decErr := json.Unmarshal(v, &intVal); decErr != nil {
						return fmt.Errorf("site policy object_enumeration.%s must be an integer: %w", k, decErr)
					}
					if intVal < minDecoyVHostTaintTTL || intVal > maxDecoyVHostTaintTTL {
						return fmt.Errorf("site policy object_enumeration.ttl_seconds %d must be between %d and %d (omit to use default %d)", intVal, minDecoyVHostTaintTTL, maxDecoyVHostTaintTTL, defaultObjectEnumTTLSec)
					}
				}
			}
		}
		if rawEG, ok := top["entity_graph"]; ok && string(bytes.TrimSpace(rawEG)) != "null" {
			egMap, err := validateExactKeys(rawEG, allowedEntityGraphKeys, "site policy entity_graph")
			if err != nil {
				return err
			}
			if rawPA, hasPA := egMap["public_accountless"]; hasPA && string(bytes.TrimSpace(rawPA)) == "null" {
				return errors.New("site policy entity_graph.public_accountless must not be null")
			}
			if rawHA, hasHA := egMap["hold_action"]; hasHA {
				trimmedHA := strings.TrimSpace(string(rawHA))
				if trimmedHA == "null" || trimmedHA == `""` {
					return errors.New("site policy entity_graph.hold_action must be a non-empty string when specified")
				}
			}
		}
		if err := validateRoutingExtractExactKeys(top); err != nil {
			return err
		}
	}
	// Site policies retain a few forensics-only nested keys (e.g. session.ttl_seconds,
	// routing.api_prefixes) outside PolicySubset;
	// security-relevant blocks (rules, entity_graph, routing.tracked_actions, routing.protected_writes,
	// and extract specs) are validated strictly above, and policies/schema.json enforces full strictness in CI.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if isPack {
		dec.DisallowUnknownFields()
	}
	return dec.Decode(dst)
}

func validateRoutingExtractExactKeys(top map[string]json.RawMessage) error {
	rawRouting, ok := top["routing"]
	if !ok || string(bytes.TrimSpace(rawRouting)) == "null" {
		return nil
	}
	routing, err := validateExactKeys(rawRouting, allowedSiteRoutingKeys, "site policy routing")
	if err != nil {
		return err
	}
	if err := validateRouteListExtractKeys(routing["tracked_actions"], allowedTrackedActionKeys, "site policy routing.tracked_actions"); err != nil {
		return err
	}
	if err := validateRouteListExtractKeys(routing["protected_writes"], allowedProtectedWriteKeys, "site policy routing.protected_writes"); err != nil {
		return err
	}
	return nil
}

func validateRouteListExtractKeys(rawList json.RawMessage, allowedEntryKeys map[string]struct{}, scope string) error {
	if len(rawList) == 0 || string(bytes.TrimSpace(rawList)) == "null" {
		return nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(rawList, &entries); err != nil {
		return fmt.Errorf("decode %s: %w", scope, err)
	}
	for i, rawEntry := range entries {
		entryScope := fmt.Sprintf("%s[%d]", scope, i)
		entry, err := validateExactKeys(rawEntry, allowedEntryKeys, entryScope)
		if err != nil {
			return err
		}
		for _, boolField := range []string{"require_form_render", "graphql_mutations_only"} {
			if rawBool, hasBool := entry[boolField]; hasBool && string(bytes.TrimSpace(rawBool)) == "null" {
				return fmt.Errorf("%s.%s must be a boolean, not null", entryScope, boolField)
			}
		}
		if rawWin, hasWin := entry["precursor_window_seconds"]; hasWin && string(bytes.TrimSpace(rawWin)) == "null" {
			return fmt.Errorf("%s.precursor_window_seconds must be an integer, not null", entryScope)
		}
		rawExtract, hasExtract := entry["extract"]
		if !hasExtract || string(bytes.TrimSpace(rawExtract)) == "null" {
			continue
		}
		extScope := entryScope + ".extract"
		extObj, err := validateExactKeys(rawExtract, allowedExtractSpecKeys, extScope)
		if err != nil {
			return err
		}
		for _, field := range []string{"account", "destination", "credential", "resource", "transaction_id"} {
			if rawField, ok := extObj[field]; ok && string(bytes.TrimSpace(rawField)) != "null" {
				fieldMap, err := validateExactKeys(rawField, allowedEntityExtractorKeys, extScope+"."+field)
				if err != nil {
					return err
				}
				if rawNorm, hasNorm := fieldMap["normalize"]; hasNorm {
					trimmedNorm := strings.TrimSpace(string(rawNorm))
					if trimmedNorm == "null" || trimmedNorm == `""` {
						return fmt.Errorf("%s.%s.normalize must be a non-empty string when specified", extScope, field)
					}
				}
			}
		}
		for _, field := range []string{"slsa_verified", "ci_trusted"} {
			if rawField, ok := extObj[field]; ok && string(bytes.TrimSpace(rawField)) != "null" {
				if _, err := validateExactKeys(rawField, allowedBoolExtractorKeys, extScope+"."+field); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// validateDecoyStrictNulls rejects explicit YAML null values for optional scalar decoy fields
// (status_code, labyrinth.omit_cursor_header) so runtime decoding matches the JSON schemas rather
// than silently falling back to defaults.
func validateDecoyStrictNulls(top map[string]json.RawMessage, scope string) error {
	rawDecoys, ok := top["decoys"]
	if !ok || string(bytes.TrimSpace(rawDecoys)) == "null" {
		return nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(rawDecoys, &entries); err != nil {
		return fmt.Errorf("decode %s decoys: %w", scope, err)
	}
	for i, rawEntry := range entries {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(rawEntry, &entry); err != nil {
			return fmt.Errorf("decode %s decoys[%d]: %w", scope, i, err)
		}
		for k, rawVal := range entry {
			if _, ok := allowedDecoyKeys[k]; !ok {
				if lower := strings.ToLower(k); lower != k {
					if _, caseHit := allowedDecoyKeys[lower]; caseHit {
						return fmt.Errorf("%s decoys[%d] unknown key %q (use exact lowercase %q)", scope, i, k, lower)
					}
				}
				return fmt.Errorf("%s decoys[%d] unknown key %q", scope, i, k)
			}
			if k == "bulk_export" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].bulk_export must be an object, not null", scope, i)
				}
				beFields, err := validateExactKeys(rawVal, allowedBulkExportKeys, fmt.Sprintf("%s decoys[%d].bulk_export", scope, i))
				if err != nil {
					return err
				}
				for fk, fv := range beFields {
					if string(bytes.TrimSpace(fv)) == "null" {
						return fmt.Errorf("%s decoys[%d].bulk_export.%s must not be null", scope, i, fk)
					}
				}
			}
			if k == "status_code" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].status_code must be an integer, not null", scope, i)
			}
			if k == "observe_only" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].observe_only must be a boolean, not null", scope, i)
			}
			if k == "read_only" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].read_only must be a boolean, not null", scope, i)
			}
			if k == "allow_get_readback" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].allow_get_readback must be a boolean, not null", scope, i)
			}
			if k == "child_id_readback" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].child_id_readback must be a boolean, not null", scope, i)
			}
			if k == "headers_only" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].headers_only must be a boolean, not null", scope, i)
			}
			if k == "write_methods" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].write_methods must be a list of HTTP write methods, not null", scope, i)
			}
			if k == "required_headers" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].required_headers must be a list of HTTP header names, not null", scope, i)
			}
			if k == "required_fields" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].required_fields must be a list of required body field names, not null", scope, i)
			}
			if k == "require_session_cookie" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].require_session_cookie must be a boolean, not null", scope, i)
			}
			if k == "allowed_content_types" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].allowed_content_types must be a list of MIME types, not null", scope, i)
			}
			if k == "allowed_graphql_fields" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].allowed_graphql_fields must be a list of GraphQL field names, not null", scope, i)
			}
			if k == "allowed_field_values" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].allowed_field_values must be a map of field names to allowed string lists, not null", scope, i)
				}
				var afv map[string]json.RawMessage
				if err := json.Unmarshal(rawVal, &afv); err != nil {
					return fmt.Errorf("decode %s decoys[%d].allowed_field_values: %w", scope, i, err)
				}
				for fk, fv := range afv {
					if string(bytes.TrimSpace(fv)) == "null" {
						return fmt.Errorf("%s decoys[%d].allowed_field_values.%s must be a list of strings, not null", scope, i, fk)
					}
				}
			}
			if k == "success_status" && string(bytes.TrimSpace(rawVal)) == "null" {
				return fmt.Errorf("%s decoys[%d].success_status must be 200, 201, or 202, not null", scope, i)
			}
			if k == "response_format" {
				trimmed := string(bytes.TrimSpace(rawVal))
				if trimmed == "null" || trimmed == `""` {
					return fmt.Errorf("%s decoys[%d].response_format must be \"json\" or \"graphql\", not null or empty", scope, i)
				}
			}
			if k == "timing_class" {
				trimmed := string(bytes.TrimSpace(rawVal))
				if trimmed == "null" || trimmed == `""` {
					return fmt.Errorf("%s decoys[%d].timing_class must be static_file, api_query, auth_hash, or llm_inference, not null or empty", scope, i)
				}
			}
			if k == "param_probe" {
				if err := validateParamProbeKeys(rawVal, fmt.Sprintf("%s decoys[%d].param_probe", scope, i)); err != nil {
					return err
				}
				continue
			}
			if k == "near_miss_gate" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].near_miss_gate must be an object, not null", scope, i)
				}
				gateFields, err := validateExactKeys(rawVal, allowedNearMissGateKeys, fmt.Sprintf("%s decoys[%d].near_miss_gate", scope, i))
				if err != nil {
					return err
				}
				for gk, gval := range gateFields {
					if string(bytes.TrimSpace(gval)) == "null" {
						return fmt.Errorf("%s decoys[%d].near_miss_gate.%s must not be null", scope, i, gk)
					}
				}
				continue
			}
			if k == "crypto_puzzle" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].crypto_puzzle must be an object, not null", scope, i)
				}
				pzlFields, err := validateExactKeys(rawVal, allowedCryptoPuzzleKeys, fmt.Sprintf("%s decoys[%d].crypto_puzzle", scope, i))
				if err != nil {
					return err
				}
				for pk, pval := range pzlFields {
					if string(bytes.TrimSpace(pval)) == "null" {
						return fmt.Errorf("%s decoys[%d].crypto_puzzle.%s must not be null", scope, i, pk)
					}
				}
				continue
			}
			if k == "synthetic_auth" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].synthetic_auth must be an object, not null", scope, i)
				}
				authFields, err := validateExactKeys(rawVal, allowedSyntheticAuthKeys, fmt.Sprintf("%s decoys[%d].synthetic_auth", scope, i))
				if err != nil {
					return err
				}
				for ak, aval := range authFields {
					trimmedAuthVal := string(bytes.TrimSpace(aval))
					if trimmedAuthVal == "null" {
						return fmt.Errorf("%s decoys[%d].synthetic_auth.%s must not be null", scope, i, ak)
					}
					if ak == "weak_signing_secret" && trimmedAuthVal == `""` {
						return fmt.Errorf("%s decoys[%d].synthetic_auth.weak_signing_secret must not be empty (omit to use strong signing)", scope, i)
					}
				}
				continue
			}
			if k == "synthetic_graphql" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].synthetic_graphql must be an object, not null", scope, i)
				}
				gqlFields, err := validateExactKeys(rawVal, allowedSyntheticGraphQLKeys, fmt.Sprintf("%s decoys[%d].synthetic_graphql", scope, i))
				if err != nil {
					return err
				}
				for gk, gval := range gqlFields {
					if string(bytes.TrimSpace(gval)) == "null" {
						return fmt.Errorf("%s decoys[%d].synthetic_graphql.%s must not be null", scope, i, gk)
					}
				}
				continue
			}
			if k == "synthetic_mcp" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].synthetic_mcp must be an object, not null", scope, i)
				}
				mcpFields, err := validateExactKeys(rawVal, allowedSyntheticMCPKeys, fmt.Sprintf("%s decoys[%d].synthetic_mcp", scope, i))
				if err != nil {
					return err
				}
				for mk, mval := range mcpFields {
					if string(bytes.TrimSpace(mval)) == "null" {
						return fmt.Errorf("%s decoys[%d].synthetic_mcp.%s must not be null", scope, i, mk)
					}
					if mk == "extra_tools" {
						var toolItems []json.RawMessage
						if uErr := json.Unmarshal(mval, &toolItems); uErr != nil {
							return fmt.Errorf("%s decoys[%d].synthetic_mcp.extra_tools must be a list", scope, i)
						}
						for ti, rawTool := range toolItems {
							if string(bytes.TrimSpace(rawTool)) == "null" {
								return fmt.Errorf("%s decoys[%d].synthetic_mcp.extra_tools[%d] must be an object, not null", scope, i, ti)
							}
							tFields, tErr := validateExactKeys(rawTool, allowedSyntheticMCPToolKeys, fmt.Sprintf("%s decoys[%d].synthetic_mcp.extra_tools[%d]", scope, i, ti))
							if tErr != nil {
								return tErr
							}
							for tk, tval := range tFields {
								if string(bytes.TrimSpace(tval)) == "null" {
									return fmt.Errorf("%s decoys[%d].synthetic_mcp.extra_tools[%d].%s must not be null", scope, i, ti, tk)
								}
							}
						}
					}
				}
				continue
			}
			if k == "synthetic_cloud" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].synthetic_cloud must be an object, not null", scope, i)
				}
				cloudFields, err := validateExactKeys(rawVal, allowedSyntheticCloudKeys, fmt.Sprintf("%s decoys[%d].synthetic_cloud", scope, i))
				if err != nil {
					return err
				}
				for ck, cval := range cloudFields {
					if string(bytes.TrimSpace(cval)) == "null" {
						return fmt.Errorf("%s decoys[%d].synthetic_cloud.%s must not be null", scope, i, ck)
					}
				}
				continue
			}
			if k == "synthetic_registry" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].synthetic_registry must be an object, not null", scope, i)
				}
				regFields, err := validateExactKeys(rawVal, allowedSyntheticRegistryKeys, fmt.Sprintf("%s decoys[%d].synthetic_registry", scope, i))
				if err != nil {
					return err
				}
				for rk, rval := range regFields {
					if string(bytes.TrimSpace(rval)) == "null" {
						return fmt.Errorf("%s decoys[%d].synthetic_registry.%s must not be null", scope, i, rk)
					}
				}
				continue
			}
			if k == "synthetic_llm" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].synthetic_llm must be an object, not null", scope, i)
				}
				llmFields, err := validateExactKeys(rawVal, allowedSyntheticLLMKeys, fmt.Sprintf("%s decoys[%d].synthetic_llm", scope, i))
				if err != nil {
					return err
				}
				for lk, lval := range llmFields {
					if string(bytes.TrimSpace(lval)) == "null" {
						return fmt.Errorf("%s decoys[%d].synthetic_llm.%s must not be null", scope, i, lk)
					}
					switch lk {
					case "models":
						var items []json.RawMessage
						if decErr := json.Unmarshal(lval, &items); decErr != nil {
							return fmt.Errorf("%s decoys[%d].synthetic_llm.models must be a non-empty list of model names", scope, i)
						}
						if len(items) == 0 {
							return fmt.Errorf("%s decoys[%d].synthetic_llm.models must not be empty when specified", scope, i)
						}
					case "provider", "token_prefix":
						var strVal string
						if decErr := json.Unmarshal(lval, &strVal); decErr != nil || strings.TrimSpace(strVal) == "" {
							return fmt.Errorf("%s decoys[%d].synthetic_llm.%s must be a non-empty string when specified", scope, i, lk)
						}
					}
				}
				continue
			}
			if k == "intent_probe" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].intent_probe must be an object, not null", scope, i)
				}
				ipFields, err := validateExactKeys(rawVal, allowedIntentProbeKeys, fmt.Sprintf("%s decoys[%d].intent_probe", scope, i))
				if err != nil {
					return err
				}
				for ik, ival := range ipFields {
					if string(bytes.TrimSpace(ival)) == "null" {
						return fmt.Errorf("%s decoys[%d].intent_probe.%s must not be null", scope, i, ik)
					}
					if ik == "scheme" {
						var schemeVal string
						if decErr := json.Unmarshal(ival, &schemeVal); decErr != nil {
							return fmt.Errorf("%s decoys[%d].intent_probe.scheme must be \"http\" or \"https\"", scope, i)
						}
						switch strings.ToLower(strings.TrimSpace(schemeVal)) {
						case "http", "https":
						default:
							return fmt.Errorf("%s decoys[%d].intent_probe.scheme %q must be \"http\" or \"https\"", scope, i, schemeVal)
						}
					}
				}
				continue
			}
			if k == "shibboleth_tripwire" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					return fmt.Errorf("%s decoys[%d].shibboleth_tripwire must be an object, not null", scope, i)
				}
				stFields, err := validateExactKeys(rawVal, allowedShibbolethTripwireKeys, fmt.Sprintf("%s decoys[%d].shibboleth_tripwire", scope, i))
				if err != nil {
					return err
				}
				for sk, sval := range stFields {
					if string(bytes.TrimSpace(sval)) == "null" {
						return fmt.Errorf("%s decoys[%d].shibboleth_tripwire.%s must not be null", scope, i, sk)
					}
				}
				continue
			}
			if k == "labyrinth" {
				if string(bytes.TrimSpace(rawVal)) == "null" {
					continue
				}
				labFields, err := validateExactKeys(rawVal, allowedLabyrinthKeys, fmt.Sprintf("%s decoys[%d].labyrinth", scope, i))
				if err != nil {
					return err
				}
				for lk, rawLabVal := range labFields {
					trimmedLabVal := string(bytes.TrimSpace(rawLabVal))
					switch lk {
					case "format":
						if trimmedLabVal == "null" {
							return fmt.Errorf("%s decoys[%d].labyrinth.format must be \"json\", \"html_autoindex\", or \"credential_chain\", not null", scope, i)
						}
						var fmtVal string
						if decErr := json.Unmarshal(rawLabVal, &fmtVal); decErr != nil || (fmtVal != labyrinthFormatJSON && fmtVal != labyrinthFormatHTMLAutoindex && fmtVal != labyrinthFormatCredentialChain) {
							return fmt.Errorf("%s decoys[%d].labyrinth.format must be \"json\", \"html_autoindex\", or \"credential_chain\" (omit to default to \"json\")", scope, i)
						}
					case "omit_cursor_header", "auth_aware", "vary_skeleton":
						if trimmedLabVal == "null" {
							return fmt.Errorf("%s decoys[%d].labyrinth.%s must be a boolean, not null", scope, i, lk)
						}
					case "tarpit_base_ms", "tarpit_max_ms", "tarpit_start_page", "tarpit_ja4_mutation_ms",
						"drip_bytes_per_sec", "drip_min_bytes_per_sec", "drip_ja4_step_bytes_per_sec", "drip_max_duration_ms",
						"dead_end_page", "dead_end_status", "dead_end_message", "dead_end_retry_after_seconds", "max_path_depth":
						if trimmedLabVal == "null" {
							return fmt.Errorf("%s decoys[%d].labyrinth.%s must not be null", scope, i, lk)
						}
						if lk == "dead_end_status" && trimmedLabVal == "0" {
							return fmt.Errorf("%s decoys[%d].labyrinth.dead_end_status must be one of 200, 410, 429, 503, 504 (omit to default to 200)", scope, i)
						}
					}
				}
				continue
			}
		}
	}
	return nil
}

func validateStructuredRubricsRawJSON(rawJR json.RawMessage) error {
	if string(bytes.TrimSpace(rawJR)) == "null" {
		return errors.New("site policy structured_rubrics must be an object, not null")
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(rawJR, &entries); err != nil {
		return fmt.Errorf("decode site policy structured_rubrics: %w", err)
	}
	for key, entryRaw := range entries {
		if string(bytes.TrimSpace(entryRaw)) == "null" {
			return fmt.Errorf("site policy structured_rubrics.%s must be an object, not null", key)
		}
		fields, err := validateExactKeys(entryRaw, allowedStructuredRubricEntryKeys, "site policy structured_rubrics."+key)
		if err != nil {
			return err
		}
		for fk, fv := range fields {
			if string(bytes.TrimSpace(fv)) == "null" {
				return fmt.Errorf("site policy structured_rubrics.%s.%s must not be null", key, fk)
			}
			if fk == "criteria" {
				var critMap map[string]json.RawMessage
				if err := json.Unmarshal(fv, &critMap); err != nil {
					return fmt.Errorf("decode site policy structured_rubrics.%s.criteria: %w", key, err)
				}
				for ck, cv := range critMap {
					if string(bytes.TrimSpace(cv)) == "null" {
						return fmt.Errorf("site policy structured_rubrics.%s.criteria.%s must be a string, not null", key, ck)
					}
				}
			}
		}
	}
	return nil
}
