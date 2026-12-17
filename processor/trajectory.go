package processor

import (
	"cmp"
	"log/slog"
	"maps"
	"slices"
	"time"
)

// Trajectory counts ordered completed precursors and a proposed protected write.
// The score is a review priority, never an authorization or enforcement verdict.
type Trajectory struct {
	Score     int      `json:"score"`
	Completed []string `json:"completed,omitempty"`
	Proposed  string   `json:"proposed,omitempty"`
	FormOnly  bool     `json:"form_only,omitempty"`
}

func (s *Server) isPrecursor(action string) bool {
	for _, pw := range s.pol.Routing.ProtectedWrites {
		if slices.Contains(pw.PrecursorActions, action) {
			return true
		}
	}
	return false
}

func orderedActions(pw *ProtectedWriteSpec, history map[string]int64, now int64) []string {
	var completed []string
	cutoff := now - int64(cmp.Or(pw.PrecursorWindowSeconds, 300))*1000
	for _, action := range pw.PrecursorActions {
		ts, ok := history[action]
		if !ok || ts < cutoff || ts > now {
			continue
		}
		completed = append(completed, action)
		cutoff = ts + 1
	}
	return completed
}

func (g *entityGraphStore) accountHistory(account string, before int64) map[string]int64 {
	key := "acc:" + account
	sh := &g.shards[entityShardIdx(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := g.nowMs()
	records, _ := g.prunedNodeInShardLocked(sh, key, now-g.windowMs, now)
	return latestActions(records, before)
}

func (s *Server) onCompleted(rc *RequestContext) {
	if rc.SessionHash == "" || rc.IsStatic || rc.IsProtected || rc.BypassFurther || rc.EntityHoldBlocked {
		return
	}
	// A browser can follow the same short path as automation. Sample one form
	// per network per cooldown, without transferring suspicion across sessions.
	if rc.IsFormRoute && rc.SessionCookieBound && rc.FormRendered && rc.StaticCount == 0 && rc.DynamicCount <= 2 {
		for _, pw := range s.pol.Routing.ProtectedWrites {
			if len(pw.PrecursorActions) == 0 || (pw.RequireFormRender != nil && !*pw.RequireFormRender) {
				continue
			}
			if ip := s.HashIPForDecision(s.clientIPForContext(rc)); ip != "" {
				rc.Trajectory = Trajectory{Score: 1, FormOnly: true}
				s.reviewTrajectory(rc, "form:"+ip)
			}
			break
		}
	}
	if rc.EntityRoute == nil || !s.isPrecursor(rc.EntityRoute.action) {
		return
	}
	action := rc.EntityRoute.action
	now := time.Now().UnixMilli()
	var history map[string]int64
	if ev := rc.EntityEvent; ev != nil && ev.Account != "" && s.pol.EntityGraph.TrustedIngress {
		if ev.ExtractionError != "" || !ev.GraphIndexed {
			return
		}
		// Read only confirmed local history here. The write reuses Cedar's merged replica view.
		now = s.entityGraph.nowMs()
		history = s.entityGraph.accountHistory(ev.Account, now+1)
	} else if rc.SessionCookieBound && rc.Telemetry != nil && rc.Shard != nil {
		rc.Shard.mu.Lock()
		if rc.Telemetry.completed == nil {
			rc.Telemetry.completed = make(map[string]int64)
		}
		rc.Telemetry.completed[action] = now
		history = maps.Clone(rc.Telemetry.completed)
		rc.Shard.mu.Unlock()
	} else {
		return
	}
	for i := range s.pol.Routing.ProtectedWrites {
		pw := &s.pol.Routing.ProtectedWrites[i]
		completed := orderedActions(pw, history, now)
		if len(completed) > rc.Trajectory.Score && completed[len(completed)-1] == action {
			rc.Trajectory = Trajectory{Score: len(completed), Completed: completed}
		}
	}
	if rc.Trajectory.Score >= 2 {
		s.reviewTrajectory(rc, "precursors:"+rc.SessionHash)
	}
}

func (s *Server) scoreWrite(rc *RequestContext) {
	pw := rc.writeSpec
	if pw == nil || len(pw.PrecursorActions) == 0 || rc.SessionHash == "" || rc.IsStatic {
		return
	}
	var completed []string
	if ev := rc.EntityEvent; ev != nil && ev.Account != "" && s.pol.EntityGraph.TrustedIngress {
		history := ev.priorAccount
		if len(s.entityGraph.cedarSets) == 0 {
			history = s.entityGraph.accountHistory(ev.Account, ev.TimestampMs)
		}
		completed = orderedActions(pw, history, ev.TimestampMs)
	} else if rc.SessionCookieBound && rc.Telemetry != nil && rc.Shard != nil {
		rc.Shard.mu.Lock()
		completed = orderedActions(pw, rc.Telemetry.completed, time.Now().UnixMilli())
		rc.Shard.mu.Unlock()
	}
	if len(completed) == 0 {
		return
	}
	rc.Trajectory = Trajectory{Score: len(completed) + 1, Completed: completed, Proposed: pw.Action}
	s.reviewTrajectory(rc, "write:"+rc.SessionHash)
}

func (s *Server) reviewTrajectory(rc *RequestContext, bucket string) {
	s.logTelemetryAtLevel(slog.LevelDebug, rc, "trajectory_review", slog.Any("trajectory", rc.Trajectory))
	if s.asyncStage != nil {
		s.asyncStage.enqueue(rc, bucket, true)
	}
}
