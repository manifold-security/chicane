package processor

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func compileRegexRule(t *testing.T, pattern string) compiledCELRule {
	t.Helper()
	rules, err := compileCELRules([]CELRuleSpec{{ID: "regex", Action: CELActionObserve, When: `path.matches("` + pattern + `")`}})
	require.NoError(t, err)
	require.Len(t, rules, 1)
	return rules[0]
}

// Compiling a pattern allocates more the longer it is, and matching doesn't. Equal counts mean
// requests only pay for matching.
func TestCELRegexCompiledOnce(t *testing.T) {
	vars := map[string]any{"path": "/pricing"}
	allocs := func(pattern string) float64 {
		rule := compileRegexRule(t, pattern)
		return testing.AllocsPerRun(100, func() {
			if _, _, err := rule.prg.Eval(vars); err != nil {
				t.Error(err)
			}
		})
	}

	short := allocs("^/x")
	long := allocs("^/x(" + strings.Repeat("alpha[0-9]+|", 40) + "omega)$")
	assert.InDelta(t, short, long, 2, "a longer pattern must not cost more per request")
}

func TestCELRegexRejectedAtLoad(t *testing.T) {
	_, err := compileCELRules([]CELRuleSpec{{ID: "broken", Action: CELActionObserve, When: `path.matches("(")`}})
	require.ErrorContains(t, err, `"broken"`)
}
