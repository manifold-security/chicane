package guardapp

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSimSendsWritesOnlyWhenAllowed(t *testing.T) {
	var reads, writes atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			reads.Add(1)
		} else {
			writes.Add(1)
		}
		_, _ = w.Write([]byte("API_KEY=demo_tok_0123456789AB\n"))
	}))
	defer target.Close()

	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := Run(append([]string{"sim", "--target", target.URL, "--pause", "0s"}, args...), &out, Options{})
		return out.String(), err
	}

	out, err := run()
	require.NoError(t, err)
	assert.Positive(t, reads.Load())
	assert.Zero(t, writes.Load())
	assert.Contains(t, out, "canary_replayed=true")
	assert.Contains(t, out, "Skipped 2 test write(s)")

	for _, scenario := range []string{"strix", "benign", "recon", "replay", "labyrinth", "honeypot"} {
		_, err = run("--scenario", scenario)
		require.NoError(t, err, scenario)
	}
	assert.Zero(t, writes.Load())

	before := reads.Load()
	_, err = run("--scenario", "shadow")
	require.ErrorContains(t, err, "--allow-writes")
	assert.Equal(t, before, reads.Load(), "a rejected scenario sends nothing")
	assert.Zero(t, writes.Load())

	out, err = run("--allow-writes")
	require.NoError(t, err)
	assert.Equal(t, int64(2), writes.Load())
	assert.Contains(t, out, "write_2xx=1")
	assert.NotContains(t, out, "Skipped")
}
