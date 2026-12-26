package webui

import (
	"embed"
	"io/fs"
)

//go:embed dist
var files embed.FS

// Dist returns the embedded SPA build root.
func Dist() fs.FS {
	sub, err := fs.Sub(files, "dist")
	if err != nil {
		panic(err)
	}
	return sub
}

// ReadIndex returns the SPA entry document.
func ReadIndex() ([]byte, error) {
	return fs.ReadFile(Dist(), "index.html")
}
