package processor

import (
	"cmp"
	"context"
	"math/rand/v2"
	"net/http"
	"time"
)

const (
	// maxDeceptionDelayMs bounds opt-in synthetic decoy response pacing in standalone HTTP proxy mode.
	// Envoy ext_proc gRPC handlers intentionally skip artificial pacing (0ms) because Envoy's
	// per-message messageTimeout is not carried on the bidi stream context and failure_mode_allow
	// would fail open if pacing pushed a decision past an operator-configured timeout.
	maxDeceptionDelayMs = 250
	// maxConcurrentDeceptionDelays caps simultaneous delayed deception streams per Server so an
	// attacker flood cannot tie up unbounded goroutines or file descriptors (sheds delay when saturated).
	maxConcurrentDeceptionDelays = 256
)

// DeceptionTimingConfig configures optional bounded response-latency jitter applied exclusively
// to synthetic deception responses (canary decoys, near_miss_gate, paginated labyrinth, CEL
// action:decoy, 404 labyrinth decoys, and shadow responses) to remove sub-millisecond timing tells.
// Benign traffic, KYA-verified callers, CORS preflights, and real upstream responses incur 0ms overhead.
type DeceptionTimingConfig struct {
	MinMs int `json:"min_ms"`
	MaxMs int `json:"max_ms"`
}

func (s *Server) sampleDeceptionDelay(rc *RequestContext, maxCapMs int) time.Duration {
	if s == nil || s.pol == nil || rc == nil {
		return 0
	}
	if !rc.DeceptionResponse || rc.KYAVerified || rc.IsScannerDeceptionExempt() || cmp.Or(rc.RawMethod, rc.Method) == http.MethodOptions {
		return 0
	}
	cfg := s.pol.DeceptionTiming
	if cfg.MaxMs <= 0 || maxCapMs <= 0 {
		return 0
	}
	lo := min(max(cfg.MinMs, 0), maxCapMs)
	hi := max(min(cfg.MaxMs, maxCapMs), lo)
	if hi <= 0 {
		return 0
	}
	ms := lo
	if span := hi - lo; span > 0 {
		ms = lo + rand.IntN(span+1) //nolint:gosec // G404: non-cryptographic response pacing jitter
	}
	return time.Duration(ms) * time.Millisecond
}

// WaitDeceptionDelay waits for up to d before writing a synthetic deception response, aborting
// immediately if ctx is canceled or if the per-Server concurrent delay semaphore is saturated.
func (s *Server) WaitDeceptionDelay(ctx context.Context, d time.Duration) {
	if s == nil || d <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if s.deceptionDelaySem != nil {
		select {
		case s.deceptionDelaySem <- struct{}{}:
			defer func() { <-s.deceptionDelaySem }()
		default:
			// Shed pacing under flood rather than pinning goroutines or sockets.
			s.incDeceptionDelayShed()
			return
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}
