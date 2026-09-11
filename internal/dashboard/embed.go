package dashboard

import (
	"embed"
	"io/fs"
	"strings"
)

// Embedded frontend files.
//
// `//go:embed all:dist` is resolved at compile time and fails the build with
// "pattern all:dist: no matching files found" when the directory is missing, so
// the repository tracks a placeholder (dist/.gitkeep) to keep `go build`
// working on a clean checkout. Building the frontend overwrites the placeholder
// with real output — see the Makefile `build` target and the Dockerfile.
//
//go:embed all:dist
var embeddedFS embed.FS

// FrontendSubFS returns the embedded frontend, or nil when dist/ still holds
// only the placeholder. Callers treat nil as "no embedded build" and serve
// web/dist from disk, which is the normal path during development.
func FrontendSubFS() fs.FS {
	sub, err := fs.Sub(embeddedFS, "dist")
	if err != nil {
		return nil
	}
	// Check for real content (not just a placeholder)
	if _, err := sub.Open("favicon.png"); err != nil {
		return nil
	}
	index, err := fs.ReadFile(sub, "index.html")
	if err != nil || strings.Contains(string(index), "placeholder") {
		return nil
	}
	return sub
}
