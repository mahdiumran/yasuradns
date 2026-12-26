package webui

import (
	"io/fs"
	"strings"
	"testing"
)

func TestDistContainsBuiltSPA(t *testing.T) {
	b, err := fs.ReadFile(Dist(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	if !strings.Contains(html, "YasuraDNS Control Plane") || !strings.Contains(html, `id="root"`) || !strings.Contains(html, `type="module"`) {
		t.Fatalf("unexpected index: %s", html)
	}
}
