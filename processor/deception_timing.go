package processor

import (
	"cmp"
	"context"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// maxDeceptionDelayMs bounds flat opt-in synthetic decoy response pacing in standalone HTTP proxy mode.
	// Envoy ext_proc gRPC handlers intentionally skip artificial pacing (0ms) because Envoy's
	// per-message messageTimeout is not carried on the bidi stream context and failure_mode_allow
	// would fail open if pacing pushed a decision past an operator-configured timeout.
	maxDeceptionDelayMs = 250
	// maxEndpointAwareDelayMs bounds endpoint-class realistic latency jitter (static_file / api_query /
	// auth_hash / llm_inference) in standalone HTTP proxy mode.
	maxEndpointAwareDelayMs = 1000
	// maxProgressiveDelayMs caps opt-in logarithmic progressive tarpit waits at 23s — intentionally
	// below the ~24s–30s client timeout at which autonomous agents abandon slow HTTP requests.
	maxProgressiveDelayMs            = 23000
	maxStealthPacingDelayMs          = 1650
	maxProgressiveFloorMs            = 10000
	defaultProgressiveBaseMs         = 250
	defaultProgressiveGrowthMs       = 900
	defaultProgressiveMaxDelayMs     = 15000
	defaultProgressiveJitterFraction = 0.25
	maxProgressiveJitterFraction     = 0.50
	defaultProgressiveMaxPerSession  = 2
	maxProgressiveMaxPerSession      = 8
	maxTrackedProgressiveSessions    = 16384
	progressiveSessionTTL            = time.Hour
	// maxConcurrentDeceptionDelays caps simultaneous delayed deception streams per Server so an
	// attacker flood cannot tie up unbounded goroutines or file descriptors (sheds delay when saturated).
	maxConcurrentDeceptionDelays = 256
	// maxConcurrentDripStreams caps simultaneous slow-drip synthetic decoy responses per Server in
	// standalone proxy mode so an attacker cannot induce socket/FD exhaustion; excess streams shed
	// immediately and flush at full speed.
	maxConcurrentDripStreams = 64
	dripWriteHeadroom        = 250 * time.Millisecond
)

const (
	timingClassStaticFile   = "static_file"
	timingClassAPIQuery     = "api_query"
	timingClassAuthHash     = "auth_hash"
	timingClassLLMInference = "llm_inference"
)

// DeceptionTimingConfig configures optional bounded response-latency jitter (and opt-in
// endpoint-aware latency profiles or logarithmic depth-scaled progressive tarpitting) applied
// exclusively to synthetic deception responses (canary decoys, near_miss_gate, paginated labyrinth,
// CEL action:decoy, 404 labyrinth decoys, decoy vhosts, and shadow responses). Benign traffic,
// KYA-verified callers, CORS preflights, Envoy ext_proc gRPC calls, and real upstream responses
// incur 0ms overhead.
type DeceptionTimingConfig struct {
	MinMs                   int     `json:"min_ms"`
	MaxMs                   int     `json:"max_ms"`
	EndpointAware           bool    `json:"endpoint_aware,omitempty"`
	Progressive             bool    `json:"progressive,omitempty"`
	BaseMs                  int     `json:"base_ms,omitempty"`
	GrowthMs                int     `json:"growth_ms,omitempty"`
	MaxDelayMs              int     `json:"max_delay_ms,omitempty"`
	FloorMs                 int     `json:"floor_ms,omitempty"`
	JitterFraction          float64 `json:"jitter_fraction,omitempty"`
	MaxConcurrentPerSession int     `json:"max_concurrent_per_session,omitempty"`
	DripDecorrelateSize     bool    `json:"drip_decorrelate_size,omitempty"`
	StealthPacing           bool    `json:"stealth_pacing,omitempty"`
}

func isValidTimingClass(class string) bool {
	switch class {
	case "", timingClassStaticFile, timingClassAPIQuery, timingClassAuthHash, timingClassLLMInference:
		return true
	default:
		return false
	}
}

func resolveDecoyTimingClass(d DecoySpec, path string) string {
	if d.TimingClass != "" {
		return d.TimingClass
	}
	return inferDecoyTimingClass(d.Type, path)
}

func inferDecoyTimingClass(decoyType, path string) string {
	low := strings.ToLower(strings.TrimSpace(path))
	switch decoyType {
	case "synthetic_auth_trap":
		return timingClassAuthHash
	case "synthetic_mcp_trap", "synthetic_llm_trap":
		return timingClassLLMInference
	}
	if strings.Contains(low, "/auth/") || strings.Contains(low, "/login") ||
		strings.Contains(low, "/token") || strings.Contains(low, "/elevate") ||
		strings.HasSuffix(low, "wp-login.php") {
		return timingClassAuthHash
	}
	if low == "/mcp" || low == "/v1/mcp" ||
		strings.Contains(low, "/chat/completions") || strings.Contains(low, "/api/generate") {
		return timingClassLLMInference
	}
	if strings.HasPrefix(low, "/.env") || strings.HasPrefix(low, "/.git/") ||
		strings.HasPrefix(low, "/.aws/") || strings.HasPrefix(low, "/.kube/") ||
		strings.HasPrefix(low, "/.ssh/") || strings.HasSuffix(low, ".map") ||
		strings.HasSuffix(low, ".config") || strings.Contains(low, "appsettings") {
		return timingClassStaticFile
	}
	return timingClassAPIQuery
}

func endpointAwareDelayBounds(class string) (loMs, hiMs int) {
	switch class {
	case timingClassStaticFile:
		return 18, 65
	case timingClassAuthHash:
		return 220, 460
	case timingClassLLMInference:
		return 450, 950
	default:
		return 95, 240
	}
}

func (c DeceptionTimingConfig) effectiveProgressiveCapMs() int {
	if !c.Progressive {
		return maxDeceptionDelayMs
	}
	capMs := defaultProgressiveMaxDelayMs
	if c.MaxDelayMs > 0 {
		capMs = min(c.MaxDelayMs, maxProgressiveDelayMs)
	}
	if c.StealthPacing && capMs > maxStealthPacingDelayMs {
		capMs = maxStealthPacingDelayMs
	}
	return capMs
}

func (c DeceptionTimingConfig) effectiveMaxConcurrentPerSession() int {
	if c.MaxConcurrentPerSession > 0 {
		return min(c.MaxConcurrentPerSession, maxProgressiveMaxPerSession)
	}
	return defaultProgressiveMaxPerSession
}

func (s *Server) nextProgressiveDepth(sessionHash string) int {
	if s == nil || s.progressiveDepths == nil || sessionHash == "" {
		return 1
	}
	var depth int
	s.progressiveDepths.Update(sessionHash, func(cur int, found bool, _ int64) (int, bool) {
		if !found {
			depth = 1
			return 1, true
		}
		depth = min(cur+1, 100000)
		return depth, true
	})
	return depth
}

func (s *Server) timingClassForRequest(rc *RequestContext) string {
	if rc.DeceptionTimingClass != "" {
		return rc.DeceptionTimingClass
	}
	if s != nil && s.decoyTimingClassByPath != nil {
		if cls, ok := s.decoyTimingClassByPath[rc.Path]; ok && cls != "" {
			return cls
		}
	}
	return inferDecoyTimingClass("", rc.Path)
}

func (s *Server) sampleDeceptionDelay(rc *RequestContext, maxCapMs int) time.Duration {
	if s == nil || s.pol == nil || rc == nil {
		return 0
	}
	if !rc.DeceptionResponse || rc.KYAVerified || rc.IsScannerDeceptionExempt() || cmp.Or(rc.RawMethod, rc.Method) == http.MethodOptions {
		return 0
	}
	cfg := s.pol.DeceptionTiming
	if cfg.Progressive {
		capMs := min(cfg.effectiveProgressiveCapMs(), maxCapMs)
		if capMs <= 0 {
			return 0
		}
		baseMs := float64(cfg.BaseMs)
		if baseMs <= 0 {
			baseMs = defaultProgressiveBaseMs
		}
		growthMs := float64(cfg.GrowthMs)
		if growthMs <= 0 {
			growthMs = defaultProgressiveGrowthMs
		}
		jitter := cfg.JitterFraction
		if jitter <= 0 {
			jitter = defaultProgressiveJitterFraction
		}
		jitter = min(jitter, maxProgressiveJitterFraction)
		depth := s.nextProgressiveDepth(rc.SessionHash)
		load := 1.0 + float64(s.activeDelayCount.Load())/float64(maxConcurrentDeceptionDelays)
		rawMs := min(float64(capMs), load*(baseMs+growthMs*math.Log1p(float64(depth))))
		u := rand.Float64() //nolint:gosec // G404: non-cryptographic response pacing jitter
		jitteredMs := rawMs * (1.0 - jitter*u)
		if cfg.FloorMs > 0 && jitteredMs < float64(cfg.FloorMs) {
			// Apply upward jitter above the floor so floored replies also vary rather than emitting a flat tell.
			jitteredMs = min(float64(capMs), float64(cfg.FloorMs)*(1.0+jitter*u))
		}
		if cfg.EndpointAware {
			classLo, _ := endpointAwareDelayBounds(s.timingClassForRequest(rc))
			classFloor := min(float64(capMs), float64(classLo)*(1.0+jitter*u))
			if jitteredMs < classFloor {
				jitteredMs = classFloor
			}
		}
		if jitteredMs <= 0 {
			return 0
		}
		return time.Duration(jitteredMs) * time.Millisecond
	}
	if cfg.EndpointAware && maxCapMs > 0 {
		loMs, hiMs := endpointAwareDelayBounds(s.timingClassForRequest(rc))
		lo := min(max(loMs, 0), maxCapMs)
		hi := max(min(hiMs, maxCapMs), lo)
		if hi <= 0 {
			return 0
		}
		ms := lo
		if span := hi - lo; span > 0 {
			ms = lo + rand.IntN(span+1) //nolint:gosec // G404: non-cryptographic response pacing jitter
		}
		return time.Duration(ms) * time.Millisecond
	}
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
	s.WaitDeceptionDelayWithSession(ctx, "", d)
}

// WaitDeceptionDelayWithSession enforces per-session concurrency bounds (when progressive timing is
// enabled) alongside the global delay semaphore and aborts immediately when ctx is canceled
// (including client TCP disconnects surfaced by net/http's background reader).
func (s *Server) WaitDeceptionDelayWithSession(ctx context.Context, sessionHash string, d time.Duration) {
	if s == nil || d <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if sessionHash != "" && s.pol != nil && s.pol.DeceptionTiming.Progressive {
		limit := s.pol.DeceptionTiming.effectiveMaxConcurrentPerSession()
		s.delaySessMu.Lock()
		if s.delaySessActive == nil {
			s.delaySessActive = make(map[string]int, 32)
		}
		if s.delaySessActive[sessionHash] >= limit {
			s.delaySessMu.Unlock()
			s.incDeceptionDelayShed()
			return
		}
		s.delaySessActive[sessionHash]++
		s.delaySessMu.Unlock()
		defer func() {
			s.delaySessMu.Lock()
			if cur := s.delaySessActive[sessionHash] - 1; cur <= 0 {
				delete(s.delaySessActive, sessionHash)
			} else {
				s.delaySessActive[sessionHash] = cur
			}
			s.delaySessMu.Unlock()
		}()
	}
	if s.deceptionDelaySem != nil {
		select {
		case s.deceptionDelaySem <- struct{}{}:
			s.activeDelayCount.Add(1)
			defer func() {
				s.activeDelayCount.Add(-1)
				<-s.deceptionDelaySem
			}()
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

// WaitTimeoutProbeDelay holds a standalone proxy shibboleth timeout-probe response open up to d
// under a dedicated 16-slot semaphore so probe requests can never exhaust the normal deception
// semaphore or block production traffic. Sheds immediately when saturated or canceled.
func (s *Server) WaitTimeoutProbeDelay(ctx context.Context, d time.Duration) {
	if s == nil || d <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if s.shibbolethTimeoutSem != nil {
		select {
		case s.shibbolethTimeoutSem <- struct{}{}:
			defer func() { <-s.shibbolethTimeoutSem }()
		default:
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

func dripChunkSchedule(bytesPerSec int) (chunkSize int, interval time.Duration) {
	if bytesPerSec <= 0 {
		return 0, 0
	}
	if bytesPerSec <= 20 {
		return 1, time.Second / time.Duration(bytesPerSec)
	}
	// Derive the exact tick interval from chunkSize and bytesPerSec so neighboring rates
	// (e.g. 39 B/s vs 38 B/s) pace distinctly rather than collapsing onto one floored rate.
	chunkSize = max(1, (bytesPerSec+19)/20)
	interval = max(time.Millisecond, time.Duration(int64(time.Second)*int64(chunkSize)/int64(bytesPerSec)))
	return chunkSize, interval
}

func effectiveDripDuration(ctx context.Context, maxDuration time.Duration) time.Duration {
	if maxDuration <= 0 {
		return 0
	}
	eff := maxDuration
	if ctx != nil {
		if dl, hasDL := ctx.Deadline(); hasDL {
			rem := time.Until(dl) - dripWriteHeadroom
			if rem <= 0 {
				return 0
			}
			if rem < eff {
				eff = rem
			}
		}
	}
	return eff
}

// WriteDrippedBody writes body to w at a bounded slow-drip rate (standalone HTTP proxy mode only).
// It enforces three strict safety bounds:
//   - Acquires s.dripSem non-blockingly; when all slow-drip slots are busy, sheds immediately and
//     writes body at full speed so floods cannot exhaust goroutines or sockets.
//   - Honors ctx cancellation immediately (client disconnect / request timeout).
//   - Honors maxDuration (and any tighter ctx deadline) by flushing remaining bytes cleanly once
//     the drip window expires, never leaving a connection pinned indefinitely.
func (s *Server) WriteDrippedBody(
	ctx context.Context,
	w http.ResponseWriter,
	body []byte,
	bytesPerSec int,
	maxDuration time.Duration,
) error {
	if len(body) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	effDur := effectiveDripDuration(ctx, maxDuration)
	if s == nil || bytesPerSec <= 0 || effDur <= 0 {
		_, err := w.Write(body)
		return err
	}
	released := false
	releaseSem := func() {
		if !released && s.dripSem != nil {
			released = true
			<-s.dripSem
		}
	}
	if s.dripSem != nil {
		select {
		case s.dripSem <- struct{}{}:
			defer releaseSem()
		default:
			s.incDripStreamShed()
			_, err := w.Write(body)
			return err
		}
	}

	rc := http.NewResponseController(w)
	flush := func() error {
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	}

	chunkSize, interval := dripChunkSchedule(bytesPerSec)
	singleChunkWait := time.Duration(0)
	if s.pol != nil && s.pol.DeceptionTiming.DripDecorrelateSize {
		chunkSize, interval, effDur = decorrelatedDripSchedule(len(body), bytesPerSec, effDur)
		if len(body) <= chunkSize {
			singleChunkWait = effDur
		}
	}
	deadline := time.Now().Add(effDur)
	if singleChunkWait > 0 {
		t1 := time.NewTimer(singleChunkWait)
		select {
		case <-t1.C:
		case <-ctx.Done():
			t1.Stop()
			return ctx.Err()
		}
		t1.Stop()
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()

	pos := 0
	for pos < len(body) {
		if pos > 0 && time.Until(deadline) <= 0 {
			// Release the bounded drip slot before writing the unpaced remainder so the outer
			// server write timeout stays intact and the slot is freed immediately at cutoff.
			releaseSem()
			if _, err := w.Write(body[pos:]); err != nil {
				return err
			}
			return flush()
		}
		end := min(pos+chunkSize, len(body))
		if _, err := w.Write(body[pos:end]); err != nil {
			return err
		}
		if err := flush(); err != nil {
			return err
		}
		pos = end
		if pos >= len(body) {
			return nil
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			releaseSem()
			if _, err := w.Write(body[pos:]); err != nil {
				return err
			}
			return flush()
		}
		wait := min(interval, rem)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type drippedReadCloser struct {
	ctx             context.Context
	body            []byte
	pos             int
	chunkSize       int
	chunkRem        int
	singleChunkWait time.Duration
	interval        time.Duration
	deadline        time.Time
	firstRead       bool
	sem             chan struct{}
	closeOnce       sync.Once
}

// NewDrippedReader returns an io.ReadCloser that paces reads of body at bytesPerSec up to
// maxDuration (for ModifyResponse synthetic decoys in standalone HTTP proxy mode), along with
// a boolean indicating whether slow-drip pacing is active (false when shed or bypassed).
func (s *Server) NewDrippedReader(
	ctx context.Context,
	body []byte,
	bytesPerSec int,
	maxDuration time.Duration,
) (io.ReadCloser, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	effDur := effectiveDripDuration(ctx, maxDuration)
	if len(body) == 0 || s == nil || bytesPerSec <= 0 || effDur <= 0 || ctx.Err() != nil {
		return io.NopCloser(bytesReaderCopy(body)), false
	}
	var sem chan struct{}
	if s.dripSem != nil {
		select {
		case s.dripSem <- struct{}{}:
			sem = s.dripSem
		default:
			s.incDripStreamShed()
			return io.NopCloser(bytesReaderCopy(body)), false
		}
	}
	chunkSize, interval := dripChunkSchedule(bytesPerSec)
	singleChunkWait := time.Duration(0)
	if s.pol != nil && s.pol.DeceptionTiming.DripDecorrelateSize {
		chunkSize, interval, effDur = decorrelatedDripSchedule(len(body), bytesPerSec, effDur)
		if len(body) <= chunkSize {
			singleChunkWait = effDur
		}
	}
	deadline := time.Now().Add(effDur)
	return &drippedReadCloser{
		ctx:             ctx,
		body:            body,
		chunkSize:       chunkSize,
		chunkRem:        chunkSize,
		singleChunkWait: singleChunkWait,
		interval:        interval,
		deadline:        deadline,
		firstRead:       true,
		sem:             sem,
	}, true
}

// decorrelatedDripSchedule picks a body-size-independent target total duration inside
// [max(180ms, effDur/4), effDur] biased solely by bytesPerSec (so slower/JA4-stepped rates pace
// longer while small and large payloads share the exact same latency distribution rather than
// leaking a linear bytes-to-milliseconds slope).
func decorrelatedDripSchedule(bodyLen, bytesPerSec int, effDur time.Duration) (chunkSize int, interval time.Duration, targetDur time.Duration) {
	minDur := min(max(180*time.Millisecond, effDur/4), effDur)
	span := effDur - minDur
	targetDur = minDur
	if span > 0 {
		// Slowness factor in (0, 1]: lower bytesPerSec -> closer to effDur; higher -> closer to minDur.
		slowness := 1.0 / (1.0 + float64(max(bytesPerSec, 1))/256.0)
		center := float64(minDur) + slowness*float64(span)
		halfBand := 0.25 * float64(span)
		lo := max(float64(minDur), center-halfBand)
		hi := min(float64(effDur), center+halfBand)
		if bandSpan := int64(hi - lo); bandSpan > 0 {
			targetDur = time.Duration(lo) + time.Duration(rand.Int64N(bandSpan+1)) //nolint:gosec // G404: non-cryptographic response pacing jitter
		} else {
			targetDur = time.Duration(lo)
		}
	}
	chunks := min(max(bodyLen/256, 3), 24)
	if bodyLen < chunks {
		chunks = max(bodyLen, 1)
	}
	chunkSize = max(1, (bodyLen+chunks-1)/chunks)
	steps := max((bodyLen+chunkSize-1)/chunkSize-1, 1)
	interval = max(time.Millisecond, targetDur/time.Duration(steps))
	return chunkSize, interval, targetDur
}

func bytesReaderCopy(b []byte) io.Reader {
	return &sliceReader{buf: b}
}

type sliceReader struct {
	buf []byte
	pos int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.buf) {
		return 0, io.EOF
	}
	n := copy(p, r.buf[r.pos:])
	r.pos += n
	return n, nil
}

func (d *drippedReadCloser) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if d.pos >= len(d.body) {
		d.release()
		return 0, io.EOF
	}
	if err := d.ctx.Err(); err != nil {
		d.release()
		return 0, err
	}
	if d.firstRead {
		d.firstRead = false
		if d.singleChunkWait > 0 {
			if rem := time.Until(d.deadline); rem > 0 {
				timer := time.NewTimer(min(d.singleChunkWait, rem))
				select {
				case <-timer.C:
					timer.Stop()
				case <-d.ctx.Done():
					timer.Stop()
					d.release()
					return 0, d.ctx.Err()
				}
			}
		}
	} else if d.chunkRem <= 0 {
		rem := time.Until(d.deadline)
		if rem <= 0 {
			// Release the bounded drip slot before delivering the unpaced remainder.
			d.release()
			n := copy(p, d.body[d.pos:])
			d.pos += n
			return n, nil
		}
		timer := time.NewTimer(min(d.interval, rem))
		select {
		case <-timer.C:
			timer.Stop()
		case <-d.ctx.Done():
			timer.Stop()
			d.release()
			return 0, d.ctx.Err()
		}
		d.chunkRem = d.chunkSize
	}
	limit := d.chunkRem
	if time.Now().After(d.deadline) {
		d.release()
		limit = len(d.body) - d.pos
	}
	end := min(d.pos+limit, len(d.body))
	n := copy(p, d.body[d.pos:end])
	d.pos += n
	d.chunkRem -= n
	// Keep the drip slot held through the final paced chunk's downstream write+flush;
	// the subsequent EOF Read or Close() releases it.
	return n, nil
}

func (d *drippedReadCloser) release() {
	d.closeOnce.Do(func() {
		if d.sem != nil {
			<-d.sem
		}
	})
}

func (d *drippedReadCloser) Close() error {
	d.release()
	return nil
}
