package processor

import (
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConsolidatedPrometheusMetricsSchema(t *testing.T) {
	t.Parallel()

	t.Run("bounded metric families, always-on policy label, and zero-initialized series", func(t *testing.T) {
		t.Parallel()
		pol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
		require.NoError(t, err)

		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		mfs, err := srv.metrics.registry.Gather()
		require.NoError(t, err)

		extprocFamilies := make(map[string]int)
		for _, mf := range mfs {
			name := mf.GetName()
			if !strings.HasPrefix(name, "extproc_") {
				continue
			}
			extprocFamilies[name]++
			for _, metric := range mf.GetMetric() {
				hasPolicy := false
				for _, lp := range metric.GetLabel() {
					if lp.GetName() == "policy" && lp.GetValue() == pol.Name {
						hasPolicy = true
						break
					}
				}
				assert.True(t, hasPolicy, "policy-scoped metric %s must always carry policy=%q", name, pol.Name)
			}
		}

		// Guard against unbounded per-feature top-level metric sprawl.
		assert.LessOrEqual(t, len(extprocFamilies), 18, "unexpected top-level extproc_* metric family sprawl: %v", extprocFamilies)

		scrape := srv.PrometheusMetrics()
		for _, expected := range []string{
			`extproc_requests_total{mode="shadow",policy="saas-scanner-example"} 0`,
			`extproc_request_dispositions_total{disposition="origin_pass",policy="saas-scanner-example"} 0`,
			`extproc_request_dispositions_total{disposition="contained_shadow",policy="saas-scanner-example"} 0`,
			`extproc_request_dispositions_total{disposition="contained_phantom",policy="saas-scanner-example"} 0`,
			`extproc_request_dispositions_total{disposition="contained_decoy",policy="saas-scanner-example"} 0`,
			`extproc_request_dispositions_total{disposition="contained_block",policy="saas-scanner-example"} 0`,
			`extproc_request_dispositions_total{disposition="contained_reject",policy="saas-scanner-example"} 0`,
			`extproc_origin_mutations_prevented_total{policy="saas-scanner-example",route="/api/submissions"} 0`,
			`extproc_actor_class_total{class="ai_agent",policy="saas-scanner-example"} 0`,
			`extproc_bypasses_total{kind="kya",policy="saas-scanner-example"} 0`,
			`extproc_signals_total{policy="saas-scanner-example",signal="handmade_mozilla_ua"} 0`,
			`extproc_signals_total{policy="saas-scanner-example",signal="several_signs"} 0`,
			`extproc_signals_total{policy="saas-scanner-example",signal="swarm_breadth"} 0`,
			`extproc_signals_total{policy="saas-scanner-example",signal="url_too_long"} 0`,
			`extproc_deceptions_total{kind="canary_intercept",policy="saas-scanner-example"} 0`,
			`extproc_deceptions_total{kind="synthetic_mcp",policy="saas-scanner-example"} 0`,
			`extproc_actions_total{outcome="escalated",policy="saas-scanner-example",source="ja4_campaign"} 0`,
			`extproc_actions_total{outcome="hold",policy="saas-scanner-example",source="entity_graph"} 0`,
			`extproc_async_eval_events_total{event="circuit_open",policy="saas-scanner-example"} 0`,
			`extproc_storage_events_total{kind="decision",policy="saas-scanner-example",subsystem="mirror_drop"} 0`,
			`extproc_storage_events_total{kind="error",policy="saas-scanner-example",subsystem="redis"} 0`,
			`extproc_state_entries{policy="saas-scanner-example",store="tracked_sessions"} 0`,
			`extproc_origin_verify_configured{policy="saas-scanner-example"} 0`,
		} {
			assert.Contains(t, scrape, expected)
		}
	})

	t.Run("multi-policy router merges labeled families cleanly without duplicate headers", func(t *testing.T) {
		t.Parallel()
		polA, err := LoadPolicy("../policies/saas_scanner_site.yaml")
		require.NoError(t, err)
		polB, err := LoadPolicy("../policies/marketing_site.yaml")
		require.NoError(t, err)

		router, err := NewRouter([]*PolicySubset{polA, polB}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		require.NoError(t, err)
		t.Cleanup(func() { _ = router.Close() })

		scrape := router.PrometheusMetrics()
		seenHelp := make(map[string]int)
		for line := range strings.SplitSeq(scrape, "\n") {
			if rest, ok := strings.CutPrefix(line, "# HELP extproc_"); ok {
				name, _, _ := strings.Cut(rest, " ")
				seenHelp["extproc_"+name]++
			}
		}
		assert.NotEmpty(t, seenHelp)
		assert.LessOrEqual(t, len(seenHelp), 19, "multi-policy router must not proliferate metric families: %v", seenHelp)
		for name, count := range seenHelp {
			assert.Equal(t, 1, count, "metric family %s must appear once in merged router scrape", name)
		}
		assert.Contains(t, scrape, `extproc_state_entries{policy="saas-scanner-example",store="tracked_sessions"}`)
		assert.Contains(t, scrape, `extproc_state_entries{policy="marketing-site-example",store="tracked_sessions"}`)
		assert.Contains(t, scrape, `extproc_storage_events_total{kind="decision",policy="saas-scanner-example",subsystem="mirror_drop"}`)
		assert.Contains(t, scrape, `extproc_storage_events_total{kind="decision",policy="marketing-site-example",subsystem="mirror_drop"}`)
	})

	t.Run("dynamic label extension and concurrent increments are race-free", func(t *testing.T) {
		t.Parallel()
		m := newPromMetrics(promMetricsConfig{
			policyName: "dyn-metrics-test",
			mode:       ModeObserve,
		})

		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 25 {
					m.incSignal("future_signal")
					m.incDeception("future_trap")
					m.incBypass("future_bypass")
					m.incAction("future_source", "future_outcome")
					m.incAsyncEvalEvent("future_event")
					m.incIntelWebhook("sent")
				}
			})
		}
		wg.Wait()

		mfs, err := m.registry.Gather()
		require.NoError(t, err)
		values := make(map[string]int64)
		for _, mf := range mfs {
			for _, metric := range mf.GetMetric() {
				var parts []string
				for _, lp := range metric.GetLabel() {
					parts = append(parts, lp.GetName()+"="+lp.GetValue())
				}
				key := mf.GetName() + "{" + strings.Join(parts, ",") + "}"
				if metric.GetCounter() != nil {
					values[key] = int64(metric.GetCounter().GetValue())
				}
			}
		}
		assert.Equal(t, int64(200), values[`extproc_signals_total{policy=dyn-metrics-test,signal=future_signal}`])
		assert.Equal(t, int64(200), values[`extproc_deceptions_total{kind=future_trap,policy=dyn-metrics-test}`])
		assert.Equal(t, int64(200), values[`extproc_bypasses_total{kind=future_bypass,policy=dyn-metrics-test}`])
		assert.Equal(t, int64(200), values[`extproc_actions_total{outcome=future_outcome,policy=dyn-metrics-test,source=future_source}`])
		assert.Equal(t, int64(200), values[`extproc_async_eval_events_total{event=future_event,policy=dyn-metrics-test}`])
		assert.Equal(t, int64(200), values[`extproc_storage_events_total{kind=sent,policy=dyn-metrics-test,subsystem=intel_webhook}`])
	})
}
