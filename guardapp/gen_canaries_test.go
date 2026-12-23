package guardapp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenCanariesCLI(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "cli-test-secret-must-be-16-chars")

	outDir := filepath.Join(t.TempDir(), "canaries")
	var stdout bytes.Buffer
	err := Run(
		[]string{
			"gen-canaries",
			"--real-path", "/rest/products",
			"--real-path", "/rest/user/profile",
			"--real-path", "/admin/internal",
			"--leave-out", "/admin",
			"--out-dir", outDir,
		},
		&stdout,
		Options{},
	)
	require.NoError(t, err)
	assert.Contains(t, stdout.String(), "Wrote 4 log-derived canary artifacts")
	assert.FileExists(t, filepath.Join(outDir, "canary-pack.yaml"))
	assert.FileExists(t, filepath.Join(outDir, "robots-disallow.txt"))
	assert.FileExists(t, filepath.Join(outDir, "canary-manifest.json"))

	// Stdout --format robots outputs only the single Disallow script line.
	stdout.Reset()
	err = Run(
		[]string{
			"gen-canaries",
			"--real-path", "/rest/products",
			"--format", "robots",
		},
		&stdout,
		Options{},
	)
	require.NoError(t, err)
	assert.Contains(t, stdout.String(), "Disallow: /_chunks/routes.")
	_, statErr := os.Stat(filepath.Join(outDir, "canary-pack.yaml"))
	require.NoError(t, statErr)
}
