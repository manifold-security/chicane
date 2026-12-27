package processor

import (
	"cmp"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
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
	// maxConcurrentDripStreams caps simultaneous slow-drip synthetic decoy responses per Server in
	// standalone proxy mode so an attacker cannot induce socket/FD exhaustion; excess streams shed
	// immediately and flush at full speed.
	maxConcurrentDripStreams = 64
	dripWriteHeadroom        = 250 * time.Millisecond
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
	deadline := time.Now().Add(effDur)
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
	ctx       context.Context
	body      []byte
	pos       int
	chunkSize int
	interval  time.Duration
	deadline  time.Time
	firstRead bool
	sem       chan struct{}
	closeOnce sync.Once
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
	deadline := time.Now().Add(effDur)
	return &drippedReadCloser{
		ctx:       ctx,
		body:      body,
		chunkSize: chunkSize,
		interval:  interval,
		deadline:  deadline,
		firstRead: true,
		sem:       sem,
	}, true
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
	if !d.firstRead {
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
	}
	d.firstRead = false
	limit := d.chunkSize
	if time.Now().After(d.deadline) {
		d.release()
		limit = len(d.body) - d.pos
	}
	end := min(d.pos+limit, len(d.body))
	n := copy(p, d.body[d.pos:end])
	d.pos += n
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
