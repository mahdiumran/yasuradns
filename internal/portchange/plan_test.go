package portchange

import (
	"reflect"
	"strings"
	"testing"
)

func TestValidatePortChange(t *testing.T) {
	l := []int{22, 53, 40443}
	for _, c := range []struct {
		kind string
		port int
		ok   bool
	}{
		{"web", 40500, true}, {"web", 1024, true}, {"web", 65535, true}, {"web", 65536, false}, {"web", 1023, false},
		{"web", 22, false}, {"web", 443, false}, {"web", 53, false}, {"web", 40443, false}, {"web", 0, false},
		{"ssh", 2222, true}, {"ssh", 22, false /* listening */}, {"ssh", 80, false}, {"ssh", 53, false}, {"ssh", 40443, false},
		{"ftp", 3000, false},
	} {
		if err := ValidatePortChange(c.kind, c.port, l); (err == nil) != c.ok {
			t.Errorf("%s %d: %v", c.kind, c.port, err)
		}
	}
	if err := ValidatePortChange("ssh", 22, []int{2222}); err != nil {
		t.Fatal("ssh may move back to 22:", err)
	}
}

func TestParseListeners(t *testing.T) {
	out := "LISTEN 0 4096 0.0.0.0:53 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\nLISTEN 0 511 *:40443 *:*\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n\nbad line\n"
	if got := ParseListeners(out); !reflect.DeepEqual(got, []int{22, 53, 40443}) {
		t.Fatal(got)
	}
}

func TestVhostAndDropin(t *testing.T) {
	v := "server {\n    listen 40443 ssl;\n    listen [::]:40443 ssl;\n    server_name _;\n}\n"
	if p, ok := VhostPort(v); !ok || p != 40443 {
		t.Fatal(p, ok)
	}
	n, err := RewriteVhost(v, 40500)
	if err != nil || strings.Count(n, "40500") != 2 || strings.Contains(n, "40443") || !strings.Contains(n, "server_name _;") {
		t.Fatal(n, err)
	}
	if _, err := RewriteVhost("server {}", 1); err == nil {
		t.Fatal("want error")
	}
	if p, ok := DropinPort(SSHDropin(2222)); !ok || p != 2222 {
		t.Fatal(p, ok)
	}
}
