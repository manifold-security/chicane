package processor

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request that allocates less than one compile of the pattern can't have compiled it.
func TestCELRegexCompiledOnce(t *testing.T) {
	const runs = 100
	pattern := "^/x(" + strings.Repeat("alpha[0-9]+|", 40) + "omega)$"
	rules, err := compileCELRules([]CELRuleSpec{{ID: "regex", Action: CELActionObserve, When: `path.matches("` + pattern + `")`}})
	require.NoError(t, err)
	require.Len(t, rules, 1)

	vars := map[string]any{"path": "/pricing"}
	perRequest := testing.AllocsPerRun(runs, func() {
		if _, _, err := rules[0].prg.Eval(vars); err != nil {
			t.Error(err)
		}
	})
	perCompile := testing.AllocsPerRun(runs, func() { regexp.MustCompile(pattern) })
	assert.Less(t, perRequest, perCompile)
}

func TestCELRegexRejectedAtLoad(t *testing.T) {
	_, err := compileCELRules([]CELRuleSpec{{ID: "broken", Action: CELActionObserve, When: `path.matches("(")`}})
	require.ErrorContains(t, err, `"broken"`)
}
