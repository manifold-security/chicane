package guardapp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const (
	plantedDirPerm  = 0o755
	plantedFilePerm = 0o644

	plantedTempSuffix = ".chicane-tmp"
)

var rePlantScriptPath = regexp.MustCompile(`^(?:/[A-Za-z0-9._~@+-]+)+\.js$`)

// plantLuresCmd edits a static build after bundling, so lures cost nothing in the request path:
//
//	gen-canaries --out-dir out/  ->  plant-lures --manifest out/canary-manifest.json dist/
//
// Only .html files change. Bundles keep their hashes, integrity values, and source maps.
type plantLuresCmd struct {
	Manifest string `name:"manifest" required:"" help:"canary-manifest.json written by gen-canaries --out-dir (the route script must sit next to it)."`
	Remove   bool   `name:"remove" help:"Undo an earlier plant made with the same manifest. Also removes an identical tag or script added by hand."`
	Dir      string `arg:"" help:"Built static site directory (for example dist or out)."`
}

func (c *plantLuresCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()

	scriptPath, err := readPlantScriptPath(c.Manifest)
	if err != nil {
		return err
	}
	// os.Root keeps symlinks inside the build from redirecting writes elsewhere.
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return fmt.Errorf("open site dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	source := filepath.Join(filepath.Dir(c.Manifest), path.Base(scriptPath))
	script, err := os.ReadFile(source) // #nosec G304 -- explicit operator CLI input next to the manifest
	if err != nil {
		return fmt.Errorf("read route script: %w", err)
	}

	// The tag is the only state: it is identical on every run, so planting twice is a no-op and
	// removing it restores the original bytes.
	tag := `<script defer src="` + scriptPath + `"></script>`
	if c.Remove {
		return c.unplant(eff, root, scriptPath, tag, script)
	}
	return c.plant(eff, root, scriptPath, tag, script)
}

func (c *plantLuresCmd) plant(eff Options, root *os.Root, scriptPath, tag string, script []byte) error {
	rel := strings.TrimPrefix(scriptPath, "/")
	existing, err := root.ReadFile(rel)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("check route script: %w", err)
	}
	if err == nil && !bytes.Equal(existing, script) {
		return fmt.Errorf("%q already has a different %s; refusing to overwrite it", c.Dir, scriptPath)
	}

	pages, err := editPages(root, func(page string) string {
		at := bodyCloseOffset(page)
		if at < 0 || strings.Contains(page, tag) {
			return page
		}
		return page[:at] + tag + page[at:]
	})
	if err != nil {
		return err
	}
	if pages.tagged(tag) == 0 {
		return fmt.Errorf("no .html page with a closing body tag found in %q", c.Dir)
	}

	// Script first: a page must never reference a file that is not there yet.
	if existing == nil {
		if err := root.MkdirAll(path.Dir(rel), plantedDirPerm); err != nil {
			return fmt.Errorf("create script dir: %w", err)
		}
		if err := replaceFile(root, rel, script, plantedFilePerm); err != nil {
			return err
		}
	}
	if err := pages.write(root); err != nil {
		return fmt.Errorf("site is partly planted, run again with --remove to undo: %w", err)
	}

	_, _ = fmt.Fprintf(eff.Stdout, "Planted %s in %d pages. Deploy canary-pack.yaml first, or the lures return 404.\n", scriptPath, pages.changed())
	if skipped := len(pages) - pages.tagged(tag); skipped > 0 {
		_, _ = fmt.Fprintf(eff.Stdout, "Skipped %d pages without a closing body tag.\n", skipped)
	}
	return nil
}

func (c *plantLuresCmd) unplant(eff Options, root *os.Root, scriptPath, tag string, script []byte) error {
	rel := strings.TrimPrefix(scriptPath, "/")
	existing, err := root.ReadFile(rel)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("check route script: %w", err)
	}
	// Delete only the file this command wrote, never an asset that happens to share its path.
	ours := err == nil && bytes.Equal(existing, script)

	pages, err := editPages(root, func(page string) string { return strings.ReplaceAll(page, tag, "") })
	if err != nil {
		return err
	}
	if !ours && pages.changed() == 0 {
		return fmt.Errorf("nothing planted by %q found in %q", c.Manifest, c.Dir)
	}

	if err := pages.write(root); err != nil {
		return err
	}
	if ours {
		if err := root.Remove(rel); err != nil {
			return fmt.Errorf("remove route script: %w", err)
		}
	}
	_, _ = fmt.Fprintf(eff.Stdout, "Removed %s from %d pages.\n", scriptPath, pages.changed())
	return nil
}

func readPlantScriptPath(manifestPath string) (string, error) {
	raw, err := os.ReadFile(manifestPath) // #nosec G304 -- explicit operator CLI input
	if err != nil {
		return "", fmt.Errorf("read manifest: %w", err)
	}
	var manifest struct {
		ScriptPath string `json:"script_path"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return "", fmt.Errorf("decode manifest %q: %w", manifestPath, err)
	}
	// The path goes into HTML unescaped, so accept only plain URL characters.
	if !rePlantScriptPath.MatchString(manifest.ScriptPath) || path.Clean(manifest.ScriptPath) != manifest.ScriptPath {
		return "", fmt.Errorf("manifest %q has an unusable script_path %q", manifestPath, manifest.ScriptPath)
	}
	return manifest.ScriptPath, nil
}

type sitePage struct {
	name   string
	perm   fs.FileMode
	before string
	after  string
}

type sitePages []sitePage

// editPages computes every edit in memory, so a read error leaves the build untouched.
func editPages(root *os.Root, edit func(string) string) (sitePages, error) {
	var pages sitePages
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		ext := strings.ToLower(path.Ext(name))
		if !entry.Type().IsRegular() || (ext != ".html" && ext != ".htm") {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		raw, err := root.ReadFile(name)
		if err != nil {
			return err
		}
		pages = append(pages, sitePage{name: name, perm: info.Mode().Perm(), before: string(raw), after: edit(string(raw))})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan site dir: %w", err)
	}
	return pages, nil
}

func (p sitePages) tagged(tag string) int {
	n := 0
	for _, page := range p {
		if strings.Contains(page.after, tag) {
			n++
		}
	}
	return n
}

func (p sitePages) changed() int {
	n := 0
	for _, page := range p {
		if page.before != page.after {
			n++
		}
	}
	return n
}

func (p sitePages) write(root *os.Root) error {
	for _, page := range p {
		if page.before == page.after {
			continue
		}
		if err := replaceFile(root, page.name, []byte(page.after), page.perm); err != nil {
			return err
		}
	}
	return nil
}

// replaceFile writes beside the target and renames, so a full disk cannot leave a truncated page.
func replaceFile(root *os.Root, name string, data []byte, perm fs.FileMode) error {
	tmp := name + plantedTempSuffix
	file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) // EXCL: never reuse someone's file
	if err != nil {
		return fmt.Errorf("write %q: %w", name, err)
	}

	_, writeErr := file.Write(data)
	err = errors.Join(writeErr, file.Chmod(perm), file.Close()) // Chmod because OpenFile applies the umask
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		_ = root.Remove(tmp)
		return fmt.Errorf("write %q: %w", name, err)
	}
	return nil
}

// bodyCloseOffset finds the last real closing body tag, or -1. It tokenizes because the same text
// also occurs in comments and inline scripts.
func bodyCloseOffset(page string) int {
	at, offset := -1, 0
	tokens := html.NewTokenizer(strings.NewReader(page))
	for {
		kind := tokens.Next()
		if kind == html.ErrorToken {
			return at
		}
		size := len(tokens.Raw())
		if name, _ := tokens.TagName(); kind == html.EndTagToken && atom.Lookup(name) == atom.Body {
			at = offset
		}
		offset += size
	}
}
