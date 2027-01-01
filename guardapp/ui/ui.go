// Package ui embeds the zero-dependency Live Web UI served on the Chicane admin listener (/ui).
package ui

import (
	"bytes"
	_ "embed"
	"net/http"
)

//go:embed index.html
var indexHTML []byte

//go:embed setup.html
var setupHTML []byte

const uiCSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"

const setupLink = `<a href="/ui/setup" id="setup-link" style="padding:6px 10px;border-radius:8px;background:var(--raised);color:var(--ink);text-decoration:none">Guided setup</a>
      `

// Handler returns an http.Handler serving the embedded read-only Live Web UI.
func Handler() http.Handler {
	return pageHandler(indexHTML)
}

// HandlerWithSetupLink serves the Live Web UI with a link to the guided setup page.
func HandlerWithSetupLink() http.Handler {
	anchor := []byte(`<button type="button" id="btn-pause"`)
	return pageHandler(bytes.Replace(indexHTML, anchor, append([]byte(setupLink), anchor...), 1))
}

// SetupHandler serves the guided setup page.
func SetupHandler() http.Handler {
	return pageHandler(setupHTML)
}

func pageHandler(page []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", uiCSP)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(page)
	})
}
