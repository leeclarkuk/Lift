// Package ui embeds the dashboard's built web assets (web/, built into
// dist/ by `make ui`).
package ui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var dist embed.FS

// notBuilt is served when the binary was built without the UI.
const notBuilt = `<!doctype html><meta charset="utf-8"><title>Lift</title>
<body style="font-family:system-ui;max-width:40rem;margin:4rem auto;line-height:1.5">
<h1>Lift</h1><p>This build of Lift has no dashboard UI. Build it with <code>make ui build</code>,
or use the JSON API under <code>/api/v1/</code>.</p></body>`

// Built reports whether the UI's assets are embedded.
func Built() bool {
	_, err := fs.Stat(dist, "dist/index.html")
	return err == nil
}

// Handler serves the UI. Hashed assets are cached for a long time; the
// page itself is revalidated, so a new version shows at once.
func Handler() http.Handler {
	sub, _ := fs.Sub(dist, "dist")
	files := http.FileServer(http.FS(sub))
	built := Built()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !built {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(notBuilt))
			return
		}
		p := path.Clean("/" + r.URL.Path)
		_, statErr := fs.Stat(sub, strings.TrimPrefix(p, "/"))
		if strings.HasPrefix(p, "/assets/") {
			if statErr != nil {
				// An asset of another version: not the page, which a year's
				// caching under this name would break.
				w.Header().Set("Cache-Control", "no-store")
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		// The UI routes with the URL fragment, so every other path is the
		// page itself, or a file.
		if statErr != nil || p == "/" {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		files.ServeHTTP(w, r)
	})
}
