package webui

import (
	"io/fs"
	"strings"
	"testing"
)

func TestDistContainsPlaceholderIndex(t *testing.T) {
	b, err := fs.ReadFile(Dist(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "dnsku-placeholder") {
		t.Fatalf("unexpected index: %s", b)
	}
}
