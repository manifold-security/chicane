// Package webhook provides a zero-SDK, stdlib-only HTTP/HTTPS async session evaluator
// (`EVALUATOR_PROVIDER=webhook`) for bringing your own external scoring service.
package webhook

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/manifold-security/chicane/processor"
)

const (
	// ProviderName is the config identifier for the stdlib HTTP webhook evaluator.
	ProviderName = "webhook"
	// DefaultModel is the default model label sent in webhook payloads when EVALUATOR_MODEL is unset.
	DefaultModel = "webhook-v1"

	maxWebhookRespBytes   = 64 * 1024
	maxPromptUALen        = 160
	maxPromptPathLen      = 96
	maxPromptPaths        = 10
	maxRationaleLen       = 240
	maxArchetypeLen       = 48
	defaultRetryBaseDelay = 250 * time.Millisecond
	maxRetryDelay         = 4 * time.Second
	minAttemptBudget      = 50 * time.Millisecond
	maxRetryAfterCap      = 24 * time.Hour
)

// Config configures a stdlib HTTP/HTTPS webhook evaluator.
type Config struct {
	BaseURL        string
	Model          string
	FallbackModels []string
	APIKey         string
	Rubrics        []string
	Timeout        time.Duration
	MaxRetries     *int
	HTTPClient     *http.Client
}

// Evaluator sends sanitized session snapshots to an external HTTP/HTTPS scoring endpoint.
type Evaluator struct {
	endpoint            string
	model               string
	candidates          []string
	configuredFallbacks []string
	apiKey              string
	rubrics             []string
	timeout             time.Duration
	maxRetries          int
	client              *http.Client
}

type requestPayload struct {
	Version      string                    `json:"version"`
	EvaluationID string                    `json:"evaluation_id,omitempty"`
	Model        string                    `json:"model"`
	Rubrics      []string                  `json:"rubrics,omitempty"`
	Snapshot     processor.ClusterSnapshot `json:"snapshot"`
}

type verdictPayload struct {
	MeanRisk      *float64        `json:"mean_risk"`
	AIAttribution json.RawMessage `json:"ai_attribution"`
	Archetype     string          `json:"archetype"`
	Rationale     string          `json:"rationale"`
}

type permanentError struct {
	msg string
}

func (e *permanentError) Error() string { return e.msg }

type upstreamStatusError struct {
	err            error
	statusCode     int
	shouldRetryHdr string
	retryAfter     time.Duration
	hasRetryAfter  bool
}

func (e *upstreamStatusError) Error() string { return e.err.Error() }
func (e *upstreamStatusError) Unwrap() error { return e.err }

// New validates Config and constructs a stdlib HTTP webhook Evaluator.
// By default MaxRetries is 0 for webhooks so side-effecting endpoints are never retried unless opted in.
func New(cfg Config) (*Evaluator, error) {
	endpoint := strings.TrimSpace(cfg.BaseURL)
	if endpoint == "" {
		return nil, errors.New("EVALUATOR_BASE_URL is required when EVALUATOR_PROVIDER=webhook")
	}
	scheme, err := ValidateEndpointURL(endpoint, true, true)
	if err != nil {
		return nil, fmt.Errorf("invalid webhook EVALUATOR_BASE_URL: %w", err)
	}

	rawPrimary := cmp.Or(strings.TrimSpace(cfg.Model), DefaultModel)
	primary, err := processor.ValidateEvalModelName(rawPrimary)
	if err != nil {
		return nil, err
	}
	fallbacks, err := normalizeFallbacks(cfg.FallbackModels)
	if err != nil {
		return nil, err
	}
	candidates := buildCandidates(primary, fallbacks)

	maxRetries := 0
	if cfg.MaxRetries != nil {
		if *cfg.MaxRetries < 0 || *cfg.MaxRetries > processor.MaxEvalRetries {
			return nil, fmt.Errorf("webhook max_retries %d must be between 0 and %d", *cfg.MaxRetries, processor.MaxEvalRetries)
		}
		maxRetries = *cfg.MaxRetries
	}
	timeout := cmp.Or(cfg.Timeout, processor.DefaultEvalTimeout)
	if timeout <= 0 {
		return nil, fmt.Errorf("webhook timeout %s must be positive", timeout)
	}

	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		apiKey = strings.TrimSpace(os.Getenv("EVALUATOR_API_KEY"))
	}

	return &Evaluator{
		endpoint:            endpoint,
		model:               primary,
		candidates:          candidates,
		configuredFallbacks: fallbacks,
		apiKey:              apiKey,
		rubrics:             normalizeRubrics(cfg.Rubrics),
		timeout:             timeout,
		maxRetries:          maxRetries,
		client:              buildHTTPClient(cfg.HTTPClient, timeout, scheme),
	}, nil
}

// Model returns the active primary model identifier sent in webhook payloads.
func (e *Evaluator) Model() string { return e.model }

// WithRubrics returns a shallow copy carrying policy-specific evaluation rubrics.
func (e *Evaluator) WithRubrics(rubrics []string) processor.AsyncEvaluator {
	if e == nil {
		return nil
	}
	cloned := *e
	cloned.candidates = slices.Clone(e.candidates)
	cloned.configuredFallbacks = slices.Clone(e.configuredFallbacks)
	if len(rubrics) > 0 {
		cloned.rubrics = normalizeRubrics(rubrics)
	} else {
		cloned.rubrics = slices.Clone(e.rubrics)
	}
	return &cloned
}

// WithModel returns a shallow copy targeting modelOverride while preserving configured fallback models.
func (e *Evaluator) WithModel(modelOverride string) (processor.AsyncEvaluator, error) {
	if e == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(modelOverride)
	if trimmed == "" || trimmed == e.model {
		return e, nil
	}
	norm, err := processor.ValidateEvalModelName(trimmed)
	if err != nil {
		return nil, err
	}
	cloned := *e
	cloned.model = norm
	cloned.candidates = buildCandidates(norm, e.configuredFallbacks)
	cloned.configuredFallbacks = slices.Clone(e.configuredFallbacks)
	cloned.rubrics = slices.Clone(e.rubrics)
	return &cloned, nil
}

// Evaluate posts a sanitized ClusterSnapshot to the configured webhook endpoint off the request hot path.
func (e *Evaluator) Evaluate(ctx context.Context, snap processor.ClusterSnapshot) (processor.EvaluatorVerdict, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return processor.EvaluatorVerdict{}, fmt.Errorf("evaluator canceled (webhook/%s): %w", e.model, err)
	}
	effTimeout := cmp.Or(e.timeout, processor.DefaultEvalTimeout)
	evalCtx, evalCancel := context.WithTimeout(ctx, effTimeout)
	defer evalCancel()

	safeSnap := SanitizeSnapshot(snap)
	evalID := randomHex8()

	var (
		totalRetries       int
		fallbackAttempted  bool
		dispatchedAttempts int
		lastErr            error
	)

	for candIdx, candModel := range e.candidates {
		maxAttempts := 1
		if candIdx == 0 {
			maxAttempts = 1 + max(0, e.maxRetries)
		}
		hasFallbackAhead := candIdx+1 < len(e.candidates)

		for attemptIdx := range maxAttempts {
			if err := evalCtx.Err(); err != nil {
				lastErr = joinNonNil(lastErr, fmt.Errorf("evaluator canceled (webhook/%s): %w", candModel, err))
				return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
			}
			sameModelRem := maxAttempts - attemptIdx
			attemptBudget, ok := computeAttemptTimeout(evalCtx, effTimeout, hasFallbackAhead, sameModelRem)
			if !ok {
				if hasFallbackAhead {
					break
				}
				lastErr = joinNonNil(lastErr, fmt.Errorf("evaluator deadline exceeded (webhook/%s): %w", candModel, context.DeadlineExceeded))
				return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
			}
			if dispatchedAttempts > 0 {
				if admitErr := processor.AdmitAdditionalEvalAttempt(evalCtx); admitErr != nil {
					lastErr = joinNonNil(lastErr, admitErr)
					return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
				}
				attemptBudget, ok = computeAttemptTimeout(evalCtx, effTimeout, hasFallbackAhead, sameModelRem)
				if !ok {
					if hasFallbackAhead {
						break
					}
					lastErr = joinNonNil(lastErr, fmt.Errorf("evaluator deadline exceeded (webhook/%s): %w", candModel, context.DeadlineExceeded))
					return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
				}
			}
			dispatchedAttempts++
			if candIdx > 0 {
				fallbackAttempted = true
			}
			if attemptIdx > 0 {
				totalRetries++
			}

			verdict, statusCode, shouldRetryHdr, retryAfter, hasRA, attemptTimedOut, err := e.executeOnce(
				evalCtx,
				attemptBudget,
				evalID,
				candIdx,
				candModel,
				safeSnap,
			)
			if err == nil {
				verdict.Retries = totalRetries
				verdict.FallbackUsed = candIdx > 0
				return verdict, nil
			}
			lastErr = err

			switch classifyFailure(evalCtx.Err(), attemptTimedOut, statusCode, shouldRetryHdr, err) {
			case actionAbort:
				return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
			case actionNextModel:
				if hasRA && hasFallbackAhead {
					delay, canWait := nextBackoff(evalCtx, effTimeout, attemptIdx, retryAfter, true)
					if !canWait {
						return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
					}
					if sleepErr := sleepWithContext(evalCtx, delay); sleepErr != nil {
						lastErr = joinNonNil(lastErr, fmt.Errorf("evaluator canceled during retry backoff (webhook/%s): %w", candModel, sleepErr))
						return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
					}
				}
			case actionRetrySameModel:
				if attemptIdx+1 >= maxAttempts {
					if hasRA && hasFallbackAhead {
						delay, canWait := nextBackoff(evalCtx, effTimeout, attemptIdx, retryAfter, true)
						if !canWait {
							return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
						}
						if sleepErr := sleepWithContext(evalCtx, delay); sleepErr != nil {
							lastErr = joinNonNil(lastErr, fmt.Errorf("evaluator canceled during retry backoff (webhook/%s): %w", candModel, sleepErr))
							return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
						}
					}
					break
				}
				delay, canWait := nextBackoff(evalCtx, effTimeout, attemptIdx, retryAfter, hasRA)
				if !canWait {
					if hasRA {
						return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
					}
					break
				}
				if sleepErr := sleepWithContext(evalCtx, delay); sleepErr != nil {
					lastErr = joinNonNil(lastErr, fmt.Errorf("evaluator canceled during retry backoff (webhook/%s): %w", candModel, sleepErr))
					return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
				}
				continue
			}
			break
		}
	}
	if err := evalCtx.Err(); err != nil {
		lastErr = joinNonNil(lastErr, err)
	}
	return processor.EvaluatorVerdict{}, wrapStats(lastErr, totalRetries, fallbackAttempted)
}

func (e *Evaluator) executeOnce(
	evalCtx context.Context,
	attemptBudget time.Duration,
	evalID string,
	candIdx int,
	activeModel string,
	safeSnap processor.ClusterSnapshot,
) (processor.EvaluatorVerdict, int, string, time.Duration, bool, bool, error) {
	attemptCtx, cancel := context.WithTimeout(evalCtx, attemptBudget)
	defer cancel()

	reqBody := requestPayload{
		Version:      "v1",
		EvaluationID: evalID,
		Model:        activeModel,
		Rubrics:      e.rubrics,
		Snapshot:     safeSnap,
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return processor.EvaluatorVerdict{}, 0, "", 0, false, false, &permanentError{msg: "marshal webhook payload failed"}
	}

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, e.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return processor.EvaluatorVerdict{}, 0, "", 0, false, false, &permanentError{msg: "build webhook request failed"}
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if evalID != "" {
		req.Header.Set("Idempotency-Key", fmt.Sprintf("%s:%d", evalID, candIdx))
	}
	if e.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
	}

	resp, err := e.client.Do(req) // #nosec G704 -- endpoint is validated operator config (HTTPS required for non-loopback hosts, redirects disabled)
	if err != nil {
		if evalCtx.Err() != nil {
			return processor.EvaluatorVerdict{}, 0, "", 0, false, false, fmt.Errorf("webhook http call: %w", evalCtx.Err())
		}
		var urlErr *url.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(attemptCtx.Err(), context.DeadlineExceeded) || (errors.As(err, &urlErr) && urlErr.Timeout()) {
			return processor.EvaluatorVerdict{}, 0, "", 0, false, true, fmt.Errorf("webhook http call: %w", context.DeadlineExceeded)
		}
		if isPermanentTLSError(err) {
			return processor.EvaluatorVerdict{}, 0, "", 0, false, false, &permanentError{msg: "webhook http call: tls verification failed"}
		}
		return processor.EvaluatorVerdict{}, 0, "", 0, false, false, errors.New("webhook http call: transport error")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return processor.EvaluatorVerdict{
			AcknowledgedOnly: true,
			Archetype:        "webhook_accepted",
			Source:           "webhook:" + activeModel,
			Model:            activeModel,
			ConfirmedAt:      time.Now().UTC(),
		}, resp.StatusCode, "", 0, false, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		se := newStatusError(resp, fmt.Errorf("webhook status %d", resp.StatusCode))
		return processor.EvaluatorVerdict{}, se.statusCode, se.shouldRetryHdr, se.retryAfter, se.hasRetryAfter, false, se
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxWebhookRespBytes+1))
	if err != nil {
		timedOut := evalCtx.Err() == nil && errors.Is(attemptCtx.Err(), context.DeadlineExceeded)
		return processor.EvaluatorVerdict{}, 0, "", 0, false, timedOut, fmt.Errorf("read webhook response: %w", err)
	}
	if len(respBytes) > maxWebhookRespBytes {
		se := newStatusError(resp, fmt.Errorf("webhook response exceeded %d bytes", maxWebhookRespBytes))
		return processor.EvaluatorVerdict{}, se.statusCode, se.shouldRetryHdr, se.retryAfter, se.hasRetryAfter, false, se
	}

	var parsed verdictPayload
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		se := newStatusError(resp, fmt.Errorf("decode webhook response: %w", err))
		return processor.EvaluatorVerdict{}, se.statusCode, se.shouldRetryHdr, se.retryAfter, se.hasRetryAfter, false, se
	}
	if parsed.MeanRisk == nil {
		se := newStatusError(resp, errors.New("webhook response missing required field mean_risk"))
		return processor.EvaluatorVerdict{}, se.statusCode, se.shouldRetryHdr, se.retryAfter, se.hasRetryAfter, false, se
	}
	risk := *parsed.MeanRisk
	if !isValidUnitProb(risk) {
		se := newStatusError(resp, fmt.Errorf("webhook mean_risk %.4f out of range [0, 1]", risk))
		return processor.EvaluatorVerdict{}, se.statusCode, se.shouldRetryHdr, se.retryAfter, se.hasRetryAfter, false, se
	}

	var aiAttr float64
	if len(parsed.AIAttribution) > 0 {
		var f float64
		if err := json.Unmarshal(parsed.AIAttribution, &f); err == nil && isValidUnitProb(f) {
			aiAttr = f
		}
	}
	archetype := SanitizeLabel(parsed.Archetype)
	if archetype == "" {
		archetype = "unknown"
	}
	return processor.EvaluatorVerdict{
		MeanRisk:      clampUnit(risk),
		AIAttribution: clampUnit(aiAttr),
		Archetype:     archetype,
		Rationale:     SanitizePromptString(parsed.Rationale, maxRationaleLen),
		Source:        "webhook:" + activeModel,
		Model:         activeModel,
		ConfirmedAt:   time.Now().UTC(),
	}, http.StatusOK, "", 0, false, false, nil
}

// ValidateEndpointURL enforces http/https scheme, non-empty host, no credentials/fragments,
// optional query-string prohibition, and HTTPS for non-loopback hosts.
func ValidateEndpointURL(rawURL string, disallowQuery, requireHTTPSForRemote bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", errors.New("malformed url syntax")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("scheme %q must be http or https", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if u.Host == "" || host == "" {
		return "", errors.New("host is required")
	}
	if u.User != nil {
		return "", errors.New("userinfo credentials are not permitted in base_url")
	}
	if u.Fragment != "" {
		return "", errors.New("url fragments are not permitted in base_url")
	}
	if disallowQuery && (u.RawQuery != "" || u.ForceQuery) {
		return "", errors.New("query strings are not permitted in webhook base_url")
	}
	if requireHTTPSForRemote && scheme == "http" && !isLoopbackHost(host) {
		return "", fmt.Errorf("plaintext http base_url %q is only permitted for loopback hosts (use https for remote endpoints)", u.Host)
	}
	return scheme, nil
}

// SanitizeSnapshot strips control characters, angle brackets, and oversized fields from a ClusterSnapshot.
func SanitizeSnapshot(snap processor.ClusterSnapshot) processor.ClusterSnapshot {
	clean := processor.ClusterSnapshot{
		ClusterKey:                 SanitizePromptString(snap.ClusterKey, 64),
		SessionCount:               snap.SessionCount,
		UserAgent:                  SanitizePromptString(snap.UserAgent, maxPromptUALen),
		ActorClass:                 SanitizePromptString(snap.ActorClass, 32),
		StaticRatio:                snap.StaticRatio,
		SwarmSessions:              snap.SwarmSessions,
		SwarmScope:                 SanitizePromptString(snap.SwarmScope, 16),
		ClientASN:                  SanitizePromptString(snap.ClientASN, 16),
		IdentityBreadthCount:       snap.IdentityBreadthCount,
		ASNBreadthCount:            snap.ASNBreadthCount,
		SessionCookieBound:         snap.SessionCookieBound,
		SessionSawWrite:            snap.SessionSawWrite,
		ReconTainted:               snap.ReconTainted,
		CanaryIPTainted:            snap.CanaryIPTainted,
		IPIntelCategory:            SanitizePromptString(snap.IPIntelCategory, 32),
		IPIntelGroup:               SanitizePromptString(snap.IPIntelGroup, 128),
		IPIntelProvider:            SanitizePromptString(snap.IPIntelProvider, 128),
		IPIntelKnownSwarm:          snap.IPIntelKnownSwarm,
		IPIntelVerifiedAIProvider:  snap.IPIntelVerifiedAIProvider,
		IPIntelSpoofedAIUA:         snap.IPIntelSpoofedAIUA,
		HeaderIdentityConflict:     snap.HeaderIdentityConflict,
		FetchMetadataConflict:      snap.FetchMetadataConflict,
		HeadlessClientHints:        snap.HeadlessClientHints,
		ErrorExplorationFlagged:    snap.ErrorExplorationFlagged,
		ErrorExplorationRetries:    snap.ErrorExplorationRetries,
		ErrorExplorationRoutes:     snap.ErrorExplorationRoutes,
		MultiClassWebAttackFlagged: snap.MultiClassWebAttackFlagged,
		WebAttackClassCount:        snap.WebAttackClassCount,
		SyntheticFormEmailFlagged:  snap.SyntheticFormEmailFlagged,
		SyntheticFormEmailCount:    snap.SyntheticFormEmailCount,
		HeaderOrderFingerprint:     SanitizePromptString(snap.HeaderOrderFingerprint, 64),
		WireUAMismatch:             SanitizePromptString(snap.WireUAMismatch, 128),
		BypassRewriteHeader:        SanitizePromptString(snap.BypassRewriteHeader, 64),
		PoCVerifierType:            SanitizePromptString(snap.PoCVerifierType, 32),
		PayloadClusterID:           SanitizePromptString(snap.PayloadClusterID, 64),
		PayloadClusterRule:         SanitizePromptString(snap.PayloadClusterRule, 32),
	}
	clean.Trajectory.Score = snap.Trajectory.Score
	clean.Trajectory.FormOnly = snap.Trajectory.FormOnly
	clean.Trajectory.Proposed = SanitizePromptString(snap.Trajectory.Proposed, 64)
	for _, action := range snap.Trajectory.Completed[:min(len(snap.Trajectory.Completed), maxPromptPaths)] {
		clean.Trajectory.Completed = append(clean.Trajectory.Completed, SanitizePromptString(action, 64))
	}
	limit := min(len(snap.SamplePaths), maxPromptPaths)
	if limit > 0 {
		clean.SamplePaths = make([]string, 0, limit)
		for i := range limit {
			clean.SamplePaths = append(clean.SamplePaths, SanitizePromptString(snap.SamplePaths[i], maxPromptPathLen))
		}
	}
	return clean
}

// SanitizePromptString strips ASCII control characters and `<`/`>` and caps UTF-8 byte length.
func SanitizePromptString(raw string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	s := strings.TrimSpace(raw)
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeLabel normalizes an archetype label to lowercase `[a-z0-9_-]` capped at 48 bytes.
func SanitizeLabel(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > maxArchetypeLen {
		s = s[:maxArchetypeLen]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('_')
		}
	}
	return strings.ToLower(b.String())
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

func disallowRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func buildHTTPClient(base *http.Client, timeout time.Duration, scheme string) *http.Client {
	noProxyPlaintext := strings.EqualFold(scheme, "http")
	if base == nil {
		var rt http.RoundTripper
		if noProxyPlaintext {
			if defTr, ok := http.DefaultTransport.(*http.Transport); ok {
				tr := defTr.Clone()
				tr.Proxy = nil
				rt = tr
			}
		}
		return &http.Client{
			Timeout:       timeout,
			Transport:     rt,
			CheckRedirect: disallowRedirects,
		}
	}
	cloned := *base
	cloned.CheckRedirect = disallowRedirects
	if cloned.Timeout <= 0 {
		cloned.Timeout = timeout
	}
	if noProxyPlaintext {
		switch tr := cloned.Transport.(type) {
		case nil:
			if defTr, ok := http.DefaultTransport.(*http.Transport); ok {
				cp := defTr.Clone()
				cp.Proxy = nil
				cloned.Transport = cp
			}
		case *http.Transport:
			cp := tr.Clone()
			cp.Proxy = nil
			cloned.Transport = cp
		}
	}
	return &cloned
}

func normalizeFallbacks(fallbacks []string) ([]string, error) {
	seen := make(map[string]struct{}, len(fallbacks))
	out := make([]string, 0, len(fallbacks))
	for _, rawFB := range fallbacks {
		if strings.TrimSpace(rawFB) == "" {
			continue
		}
		fb, err := processor.ValidateEvalModelName(rawFB)
		if err != nil {
			return nil, fmt.Errorf("fallback model: %w", err)
		}
		if _, dup := seen[fb]; dup {
			continue
		}
		seen[fb] = struct{}{}
		out = append(out, fb)
	}
	if len(out) > processor.MaxEvalFallbackModels {
		return nil, fmt.Errorf("webhook fallback_models count %d exceeds maximum of %d", len(out), processor.MaxEvalFallbackModels)
	}
	return out, nil
}

func buildCandidates(primary string, fallbacks []string) []string {
	out := make([]string, 0, 1+len(fallbacks))
	seen := map[string]struct{}{primary: {}}
	out = append(out, primary)
	for _, fb := range fallbacks {
		if _, dup := seen[fb]; dup {
			continue
		}
		seen[fb] = struct{}{}
		out = append(out, fb)
	}
	return out
}

func normalizeRubrics(rubrics []string) []string {
	if len(rubrics) == 0 {
		return nil
	}
	out := make([]string, 0, len(rubrics))
	for _, r := range rubrics {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func newStatusError(resp *http.Response, err error) *upstreamStatusError {
	se := &upstreamStatusError{err: err}
	if resp != nil {
		se.statusCode = resp.StatusCode
		se.shouldRetryHdr = strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Should-Retry")))
		se.retryAfter, se.hasRetryAfter = parseRetryAfter(resp.Header, time.Now())
	}
	return se
}

func parseRetryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	if h == nil {
		return 0, false
	}
	if rawMs := strings.TrimSpace(h.Get("Retry-After-Ms")); rawMs != "" {
		if ms, err := strconv.ParseFloat(rawMs, 64); err == nil && !math.IsNaN(ms) && !math.IsInf(ms, 0) && ms >= 0 {
			maxMs := float64(maxRetryAfterCap / time.Millisecond)
			if ms >= maxMs {
				return maxRetryAfterCap, true
			}
			return time.Duration(ms * float64(time.Millisecond)), true
		}
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0, false
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(secs) && !math.IsInf(secs, 0) && secs >= 0 {
		maxSecs := maxRetryAfterCap.Seconds()
		if secs >= maxSecs {
			return maxRetryAfterCap, true
		}
		return time.Duration(secs * float64(time.Second)), true
	}
	if ts, err := http.ParseTime(raw); err == nil {
		d := max(time.Duration(0), ts.Sub(now))
		return min(d, maxRetryAfterCap), true
	}
	return 0, false
}

type failureAction uint8

const (
	actionAbort failureAction = iota
	actionRetrySameModel
	actionNextModel
)

func classifyFailure(evalCtxErr error, attemptTimedOut bool, statusCode int, shouldRetryHdr string, err error) failureAction {
	if evalCtxErr != nil {
		return actionAbort
	}
	if _, ok := errors.AsType[*permanentError](err); ok {
		return actionAbort
	}
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusPaymentRequired || statusCode == http.StatusForbidden {
		return actionAbort
	}
	if shouldRetryHdr == "false" {
		if statusCode >= http.StatusMultipleChoices && statusCode < http.StatusBadRequest {
			return actionAbort
		}
		return actionNextModel
	}
	if shouldRetryHdr == "true" {
		return actionRetrySameModel
	}
	switch {
	case statusCode == http.StatusRequestTimeout,
		statusCode == http.StatusConflict,
		statusCode == http.StatusTooEarly,
		statusCode == http.StatusTooManyRequests,
		statusCode == http.StatusInternalServerError,
		statusCode == http.StatusBadGateway,
		statusCode == http.StatusServiceUnavailable,
		statusCode == http.StatusGatewayTimeout,
		statusCode >= 520 && statusCode <= 529:
		return actionRetrySameModel
	case statusCode == http.StatusBadRequest,
		statusCode == http.StatusNotFound,
		statusCode == http.StatusUnprocessableEntity:
		return actionNextModel
	case statusCode >= http.StatusMultipleChoices && statusCode < http.StatusInternalServerError:
		return actionAbort
	}
	if attemptTimedOut {
		return actionRetrySameModel
	}
	if statusCode == http.StatusOK {
		return actionNextModel
	}
	return actionRetrySameModel
}

func isPermanentTLSError(err error) bool {
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	return false
}

func computeAttemptTimeout(evalCtx context.Context, fallbackTotal time.Duration, hasFallbackAhead bool, sameModelRem int) (time.Duration, bool) {
	rem := fallbackTotal
	if dl, ok := evalCtx.Deadline(); ok {
		rem = time.Until(dl)
	}
	if rem < minAttemptBudget {
		return 0, false
	}
	avail := rem
	if hasFallbackAhead {
		reserve := min(max(fallbackTotal/3, 250*time.Millisecond), rem/2)
		if rem-reserve >= minAttemptBudget {
			avail = rem - reserve
		} else {
			return 0, false
		}
	}
	if sameModelRem > 1 {
		reserve := min(max(avail/3, defaultRetryBaseDelay+minAttemptBudget), avail/2)
		if avail-reserve >= minAttemptBudget {
			return avail - reserve, true
		}
	}
	return avail, true
}

func nextBackoff(evalCtx context.Context, fallbackTotal time.Duration, attemptIdx int, retryAfter time.Duration, hasRA bool) (time.Duration, bool) {
	rem := fallbackTotal
	if dl, ok := evalCtx.Deadline(); ok {
		rem = time.Until(dl)
		if rem <= 0 {
			return 0, false
		}
	}
	if hasRA {
		if retryAfter > maxRetryDelay || retryAfter >= rem {
			return 0, false
		}
		if retryAfter == 0 {
			return min(defaultRetryBaseDelay/4, rem/4), true
		}
		jitter := time.Duration(float64(min(retryAfter/10, 150*time.Millisecond)) * cryptoUnitFloat())
		delay := retryAfter + jitter
		if delay >= rem {
			return retryAfter, true
		}
		return delay, true
	}
	shift := min(max(0, attemptIdx), 10)
	exp := min(defaultRetryBaseDelay*(time.Duration(1)<<shift), maxRetryDelay)
	half := exp / 2
	delay := half + time.Duration(float64(exp-half)*cryptoUnitFloat())
	if delay >= rem || rem-delay < minAttemptBudget {
		return 0, false
	}
	return delay, true
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type attemptStatsError struct {
	err          error
	retries      int
	fallbackUsed bool
}

func (e *attemptStatsError) Error() string                    { return e.err.Error() }
func (e *attemptStatsError) Unwrap() error                    { return e.err }
func (e *attemptStatsError) EvalAttemptMetadata() (int, bool) { return e.retries, e.fallbackUsed }

func wrapStats(err error, retries int, fallbackUsed bool) error {
	if err == nil || (retries == 0 && !fallbackUsed) {
		return err
	}
	return &attemptStatsError{
		err:          err,
		retries:      retries,
		fallbackUsed: fallbackUsed,
	}
}

func joinNonNil(a, b error) error {
	if a == nil {
		return b
	}
	if b == nil || errors.Is(a, b) {
		return a
	}
	return errors.Join(a, b)
}

func randomHex8() string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

func cryptoUnitFloat() float64 {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return float64(binary.LittleEndian.Uint64(buf[:])>>11) / (1 << 53)
}

func isValidUnitProb(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0.0 && v <= 1.0
}

func clampUnit(v float64) float64 {
	if v < 0.0 {
		return 0.0
	}
	if v > 1.0 {
		return 1.0
	}
	return math.Round(v*10000) / 10000
}
