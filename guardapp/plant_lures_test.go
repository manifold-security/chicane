package guardapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeSite(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		file := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o750))
		require.NoError(t, os.WriteFile(file, []byte(body), 0o600))
	}
	return dir
}

func readSite(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(file string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, readErr := os.ReadFile(file)
		rel, _ := filepath.Rel(dir, file)
		out[filepath.ToSlash(rel)] = string(raw)
		return readErr
	}))
	return out
}

func TestPlantLuresRoundTrip(t *testing.T) {
	canaries := filepath.Join(t.TempDir(), "canaries")
	require.NoError(t, Run([]string{
		"gen-canaries", "--secret", "cli-test-secret-must-be-16-chars", "--real-path", "/rest/products", "--out-dir", canaries,
	}, &bytes.Buffer{}, Options{}))
	manifest := filepath.Join(canaries, "canary-manifest.json")
	raw, err := os.ReadFile(manifest)
	require.NoError(t, err)
	var meta struct {
		ScriptPath string `json:"script_path"`
	}
	require.NoError(t, json.Unmarshal(raw, &meta))

	original := map[string]string{
		"index.html":       "<html><body><pre></body></pre><main>hi</main></BODY></html>\n",
		"docs/a.htm":       "<body><script>'</body>'</script>a</body><!-- </body> -->",
		"fragment.html":    "<p>no body tag</p>",
		"assets/app.js":    "console.log('</body>')\n//# sourceMappingURL=app.js.map\n",
		"assets/style.css": "body{}",
	}
	site := writeSite(t, original)
	plant := func(extra ...string) string {
		var stdout bytes.Buffer
		require.NoError(t, Run(append([]string{"plant-lures", "--manifest", manifest, site}, extra...), &stdout, Options{}))
		return stdout.String()
	}

	first := plant()
	assert.Contains(t, first, "in 2 pages")
	assert.Contains(t, first, "Skipped 1 pages")
	tag := `<script defer src="` + meta.ScriptPath + `"></script>`
	planted := readSite(t, site)
	assert.Equal(t, "<html><body><pre></body></pre><main>hi</main>"+tag+"</BODY></html>\n", planted["index.html"], "tag goes before the last closing body tag")
	assert.Equal(t, "<body><script>'</body>'</script>a"+tag+"</body><!-- </body> -->", planted["docs/a.htm"])
	assert.Contains(t, planted[meta.ScriptPath[1:]], "window.__routes")
	for _, untouched := range []string{"fragment.html", "assets/app.js", "assets/style.css"} {
		assert.Equal(t, original[untouched], planted[untouched])
	}

	assert.Contains(t, plant(), "in 0 pages")
	assert.Equal(t, planted, readSite(t, site), "planting twice must change nothing")

	assert.Contains(t, plant("--remove"), "from 2 pages")
	assert.Equal(t, original, readSite(t, site), "remove must restore the original bytes")
}

func TestPlantLuresRejectsUnsafeInput(t *testing.T) {
	site := writeSite(t, map[string]string{"index.html": "<body></body>"})

	for name, scriptPath := range map[string]string{
		"traversal":      "/_chunks/../../evil.js",
		"html injection": `/a"><img src=x>.js`,
		"protocol":       "//evil.example/x.js",
		"relative":       "x.js",
		"empty":          "",
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"script_path": scriptPath})
			require.NoError(t, err)
			manifest := filepath.Join(t.TempDir(), "canary-manifest.json")
			require.NoError(t, os.WriteFile(manifest, raw, 0o600))
			require.ErrorContains(t, Run([]string{"plant-lures", "--manifest", manifest, site}, &bytes.Buffer{}, Options{}), "unusable script_path")
		})
	}

	// An unrelated asset at the script path is neither overwritten nor deleted.
	taken := writeSite(t, map[string]string{"index.html": "<body></body>", "_chunks/r.js": "theirs"})
	before := readSite(t, taken)
	lures := writeSite(t, map[string]string{"canary-manifest.json": `{"script_path":"/_chunks/r.js"}`, "r.js": "ours"})
	manifest := filepath.Join(lures, "canary-manifest.json")
	require.ErrorContains(t, Run([]string{"plant-lures", "--manifest", manifest, taken}, &bytes.Buffer{}, Options{}), "refusing to overwrite")
	require.ErrorContains(t, Run([]string{"plant-lures", "--manifest", manifest, taken, "--remove"}, &bytes.Buffer{}, Options{}), "nothing planted")
	assert.Equal(t, before, readSite(t, taken))

	// A site with nothing to plant into fails before the script is written.
	empty := writeSite(t, map[string]string{"a.txt": "x"})
	dir := writeSite(t, map[string]string{"canary-manifest.json": `{"script_path":"/_chunks/r.js"}`, "r.js": "1"})
	require.ErrorContains(t, Run([]string{"plant-lures", "--manifest", filepath.Join(dir, "canary-manifest.json"), empty}, &bytes.Buffer{}, Options{}), "no .html page")
	assert.Equal(t, map[string]string{"a.txt": "x"}, readSite(t, empty))
}
