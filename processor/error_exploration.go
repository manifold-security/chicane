package processor

import (
	"hash/fnv"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const (
	errorExploreWindowSec        = 60.0
	errorExploreMaxSlots         = 8
	errorExploreMutationThresh   = 3
	errorExploreRouteThresh      = 4
	errorExploreAlertCooldownSec = 60.0
	errorExploreMaxBodyDigestLen = 4096
)

type errorExploreSlot struct {
	routeKey   uint64
	inputHash  uint64
	ts         float64
	causalNext bool // true only when this request began after an earlier qualifying error on the same routeKey
}

func isExplorationErrorStatus(statusCode int) bool {
	switch statusCode {
	case http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusMethodNotAllowed,
		http.StatusUnprocessableEntity,
		http.StatusInternalServerError:
		return true
	default:
		return false
	}
}

func canonicalExplorationRoute(rc *RequestContext) string {
	switch {
	case rc.ProtectedRoute != "":
		return rc.ProtectedRoute
	case rc.EntityRoute != nil && rc.EntityRoute.routeTemplate != "":
		return rc.EntityRoute.routeTemplate
	default:
		return rc.Path
	}
}

func hashExplorationRoute(method, routeKey string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(method))
	_, _ = h.Write([]byte{' '})
	_, _ = h.Write([]byte(routeKey))
	return h.Sum64()
}

// hashExplorationInput hashes query parameters (available on all routes) and inspected request
// bodies (available on body-buffered protected/tracked routes). Unbuffered headers-only routes
// omit body content rather than approximating it via Content-Length.
func hashExplorationInput(rawPath string, rawBody []byte) uint64 {
	h := fnv.New64a()
	if _, query, hasQ := strings.Cut(rawPath, "?"); hasQ && query != "" {
		if len(query) > errorExploreMaxBodyDigestLen {
			query = query[:errorExploreMaxBodyDigestLen]
		}
		_, _ = h.Write([]byte(query))
	}
	_, _ = h.Write([]byte{'|'})
	if len(rawBody) > 0 {
		body := rawBody
		if len(body) > errorExploreMaxBodyDigestLen {
			body = body[:errorExploreMaxBodyDigestLen]
		}
		_, _ = h.Write(body)
	}
	return h.Sum64()
}

// pruneErrorExploration evicts error slots older than errorExploreWindowSec and recomputes live
// counts and ErrorExplorationFlagged so expired error bursts never persist across clean traffic.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) pruneErrorExploration(nowSec float64) (mutatedRetries, distinctRoutes int) {
	cutoff := nowSec - errorExploreWindowSec
	writeIdx := 0
	for i := range st.errorExploreCount {
		if st.errorExploreSlots[i].ts >= cutoff {
			st.errorExploreSlots[writeIdx] = st.errorExploreSlots[i]
			writeIdx++
		}
	}
	st.errorExploreCount = writeIdx

	var seenRoutes [errorExploreMaxSlots]uint64
	distinctRoutes = 0
	mutatedRetries = 0
	for i := range st.errorExploreCount {
		slot := st.errorExploreSlots[i]
		if slot.causalNext {
			mutatedRetries++
		}
		dup := false
		for j := range distinctRoutes {
			if seenRoutes[j] == slot.routeKey {
				dup = true
				break
			}
		}
		if !dup {
			seenRoutes[distinctRoutes] = slot.routeKey
			distinctRoutes++
		}
	}
	st.ErrorExplorationRetries = mutatedRetries
	st.ErrorExplorationRoutes = distinctRoutes
	st.ErrorExplorationFlagged = mutatedRetries >= errorExploreMutationThresh || distinctRoutes >= errorExploreRouteThresh
	return mutatedRetries, distinctRoutes
}

// recordErrorExploration tracks non-404 application error probes (400/401/403/405/422/500)
// inside a fixed-size per-session ring buffer (zero map allocations) to detect autonomous agents
// reasoning over error responses and mutating inputs across causal retries.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordErrorExploration(reqStartSec, respSec float64, routeKey, inputHash uint64) (triggered, alertDue bool, mutatedRetries, distinctRoutes int) {
	_, _ = st.pruneErrorExploration(respSec)

	// Check whether an identical (route, input) probe already exists in window, and whether an
	// earlier error on the same route completed strictly before this request started (causal retry).
	found := false
	causalNext := false
	for i := range st.errorExploreCount {
		slot := &st.errorExploreSlots[i]
		if slot.routeKey == routeKey {
			if slot.inputHash == inputHash {
				if respSec > slot.ts {
					slot.ts = respSec
				}
				found = true
				break
			}
			if reqStartSec > slot.ts {
				causalNext = true
			}
		}
	}
	if !found {
		entry := errorExploreSlot{
			routeKey:   routeKey,
			inputHash:  inputHash,
			ts:         respSec,
			causalNext: causalNext,
		}
		if st.errorExploreCount < errorExploreMaxSlots {
			st.errorExploreSlots[st.errorExploreCount] = entry
			st.errorExploreCount++
		} else {
			oldestIdx := 0
			for i := 1; i < st.errorExploreCount; i++ {
				if st.errorExploreSlots[i].ts < st.errorExploreSlots[oldestIdx].ts {
					oldestIdx = i
				}
			}
			st.errorExploreSlots[oldestIdx] = entry
		}
	}

	mutatedRetries, distinctRoutes = st.pruneErrorExploration(respSec)
	if st.ErrorExplorationFlagged {
		triggered = true
		if respSec >= st.errorExploreNextAlertSec {
			st.errorExploreNextAlertSec = respSec + errorExploreAlertCooldownSec
			alertDue = true
		}
	}
	return triggered, alertDue, mutatedRetries, distinctRoutes
}

func (s *Server) recordErrorExplorationOnResponse(rc *RequestContext, statusCode int, now time.Time) {
	if s == nil || rc == nil || rc.Telemetry == nil || rc.SessionHash == "" || !rc.SessionCookieBound {
		return
	}
	if !isExplorationErrorStatus(statusCode) {
		return
	}
	if rc.StaticFastPath || rc.IsStatic || rc.DeceptionResponse || rc.KYAVerified || rc.MonitorBypassed || rc.IsScannerDeceptionExempt() {
		return
	}
	if rc.Method == http.MethodOptions || rc.Method == http.MethodHead {
		return
	}
	sh := rc.Shard
	if sh == nil {
		sh = s.shardFor(rc.SessionHash)
	}
	routeKey := hashExplorationRoute(rc.Method, canonicalExplorationRoute(rc))
	inputHash := hashExplorationInput(rc.RawPath, rc.RawBody)
	respSec := float64(now.UnixNano()) / 1e9
	reqStartSec := respSec
	if !rc.HeaderReceivedAt.IsZero() {
		reqStartSec = float64(rc.HeaderReceivedAt.UnixNano()) / 1e9
	}

	sh.mu.Lock()
	if rc.Telemetry.StaticCount > 0 || rc.Telemetry.FormRendered || rc.Telemetry.SecFetchCount > 0 {
		sh.mu.Unlock()
		return
	}
	triggered, alertDue, retries, routes := rc.Telemetry.recordErrorExploration(reqStartSec, respSec, routeKey, inputHash)
	rc.ErrorExplorationFlagged = rc.Telemetry.ErrorExplorationFlagged
	rc.ErrorExplorationRetries = retries
	rc.ErrorExplorationRoutes = routes
	if triggered {
		rc.Actor = rc.Telemetry.classifyForRequestWithAnomalies(false, false, headerAnomalies{
			identityConflict: rc.HeaderIdentityConflict,
			fetchConflict:    rc.FetchMetadataConflict,
			headlessCH:       rc.HeadlessClientHints,
		})
	}
	sh.mu.Unlock()

	if alertDue {
		s.incErrorExplorationAlert()
		if s.asyncStage != nil {
			s.asyncStage.enqueueErrorExplorationFollowUp(rc)
		}
		if s.logger != nil {
			attrs := []any{
				slog.String("event", "error_driven_exploration"),
				slog.String("policy", s.pol.Name),
				slog.String("defense.mode", string(rc.Mode)),
				slog.String("http.method", sanitizeLogValue(rc.Method, 16)),
				slog.Int("http.status", statusCode),
				slog.String("session_hash", rc.SessionHash),
				slog.String("actor.class", string(rc.Actor.Class)),
				slog.Int("defense.error_retries", retries),
				slog.Int("defense.error_distinct_routes", routes),
			}
			if rc.EntityRoute != nil && rc.EntityRoute.routeTemplate != "" {
				attrs = append(attrs, slog.String("http.route", sanitizeLogValue(rc.EntityRoute.routeTemplate, 128)))
			}
			s.logger.Info("defense telemetry", attrs...)
		}
	}
}
