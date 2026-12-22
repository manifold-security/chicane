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
	routeKey  uint64
	inputHash uint64
	ts        float64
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

func hashExplorationRoute(method, normPath string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(method))
	_, _ = h.Write([]byte{' '})
	_, _ = h.Write([]byte(normPath))
	return h.Sum64()
}

func hashExplorationInput(rawPath string, rawBody []byte, contentLength string) uint64 {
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
	} else if cl := strings.TrimSpace(contentLength); cl != "" {
		_, _ = h.Write([]byte(cl))
	}
	return h.Sum64()
}

// recordErrorExploration tracks non-404 application error probes (400/401/403/405/422/500)
// inside a fixed-size per-session ring buffer (zero map allocations) to detect autonomous agents
// reasoning over error responses and mutating query/body inputs across retries.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordErrorExploration(nowSec float64, routeKey, inputHash uint64) (triggered, alertDue bool, mutatedRetries, distinctRoutes int) {
	cutoff := nowSec - errorExploreWindowSec

	// Compact expired entries in place.
	writeIdx := 0
	for i := range st.errorExploreCount {
		if st.errorExploreSlots[i].ts >= cutoff {
			st.errorExploreSlots[writeIdx] = st.errorExploreSlots[i]
			writeIdx++
		}
	}
	st.errorExploreCount = writeIdx

	// Update existing identical (route, input) probe in place so blind identical retries
	// do not inflate mutated-retry counts.
	found := false
	for i := range st.errorExploreCount {
		if st.errorExploreSlots[i].routeKey == routeKey && st.errorExploreSlots[i].inputHash == inputHash {
			if nowSec > st.errorExploreSlots[i].ts {
				st.errorExploreSlots[i].ts = nowSec
			}
			found = true
			break
		}
	}
	if !found {
		if st.errorExploreCount < errorExploreMaxSlots {
			st.errorExploreSlots[st.errorExploreCount] = errorExploreSlot{
				routeKey:  routeKey,
				inputHash: inputHash,
				ts:        nowSec,
			}
			st.errorExploreCount++
		} else {
			oldestIdx := 0
			for i := 1; i < st.errorExploreCount; i++ {
				if st.errorExploreSlots[i].ts < st.errorExploreSlots[oldestIdx].ts {
					oldestIdx = i
				}
			}
			st.errorExploreSlots[oldestIdx] = errorExploreSlot{
				routeKey:  routeKey,
				inputHash: inputHash,
				ts:        nowSec,
			}
		}
	}

	// Count distinct routes and distinct mutated retries (O(errorExploreMaxSlots^2) <= 64 ops, zero allocs).
	var seenRoutes [errorExploreMaxSlots]uint64
	distinctRoutes = 0
	for i := range st.errorExploreCount {
		rk := st.errorExploreSlots[i].routeKey
		dup := false
		for j := range distinctRoutes {
			if seenRoutes[j] == rk {
				dup = true
				break
			}
		}
		if !dup {
			seenRoutes[distinctRoutes] = rk
			distinctRoutes++
		}
	}
	mutatedRetries = max(st.errorExploreCount-distinctRoutes, 0)
	st.ErrorExplorationRetries = mutatedRetries
	st.ErrorExplorationRoutes = distinctRoutes

	if mutatedRetries >= errorExploreMutationThresh || distinctRoutes >= errorExploreRouteThresh {
		st.ErrorExplorationFlagged = true
		triggered = true
		if nowSec >= st.errorExploreNextAlertSec {
			st.errorExploreNextAlertSec = nowSec + errorExploreAlertCooldownSec
			alertDue = true
		}
	}
	return triggered, alertDue, mutatedRetries, distinctRoutes
}

func (s *Server) recordErrorExplorationOnResponse(rc *RequestContext, statusCode int, now time.Time) {
	if s == nil || rc == nil || rc.Telemetry == nil || rc.SessionHash == "" {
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
	// Require cookie-bound session or explicit client IP telemetry with zero browser signals so
	// human users or shared corporate NATs never trip error-driven exploration alerts.
	sh := rc.Shard
	if sh == nil {
		sh = s.shardFor(rc.SessionHash)
	}
	routeKey := hashExplorationRoute(rc.Method, rc.Path)
	inputHash := hashExplorationInput(rc.RawPath, rc.RawBody, rc.Headers["content-length"])
	nowSec := float64(now.UnixNano()) / 1e9

	sh.mu.Lock()
	if rc.Telemetry.StaticCount > 0 || rc.Telemetry.FormRendered || rc.Telemetry.SecFetchCount > 0 {
		sh.mu.Unlock()
		return
	}
	triggered, alertDue, retries, routes := rc.Telemetry.recordErrorExploration(nowSec, routeKey, inputHash)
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
