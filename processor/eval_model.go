package processor

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultEvalTimeout bounds total wall-clock latency of a single async Evaluate call across retries and fallbacks.
	DefaultEvalTimeout = 20 * time.Second
	// DefaultEvalMaxRetries is the default transient retry count when a retry-capable evaluator provider is active.
	DefaultEvalMaxRetries = 2
	// MaxEvalRetries caps operator-configured retry counts to bound worst-case upstream amplification.
	MaxEvalRetries = 5
	// MaxEvalFallbackModels caps ordered fallback models per evaluator instance.
	MaxEvalFallbackModels = 4

	maxEvalModelNameBytes = 256
)

// ValidateEvalModelName trims and validates an evaluator model identifier or alias
// (1..256 valid UTF-8 bytes with no ASCII control characters).
func ValidateEvalModelName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxEvalModelNameBytes || !utf8.ValidString(s) {
		return "", fmt.Errorf("evaluator model %q must be a non-empty valid UTF-8 string up to %d bytes", raw, maxEvalModelNameBytes)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("evaluator model %q must not contain control characters", raw)
		}
	}
	return s, nil
}
