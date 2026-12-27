package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"yasuradns/internal/configstate"
)

// Validates the full rendered config set with the real patched engine when present.
func TestRenderedUnboundPassesCheckconf(t *testing.T) {
	const checkconf = "/usr/local/sbin/unbound-checkconf"
	for _, need := range []string{checkconf, "/var/lib/unbound/root.key"} {
		if _, err := os.Stat(need); err != nil {
			t.Skipf("%s not available", need)
		}
	}
	root := t.TempDir()
	files, err := Render(configstate.State{
		Clients: []configstate.Client{{CIDR: "10.0.0.0/8"}},
		// forward-zone and rpz clauses must not swallow the later server: includes.
		ForwarderZones:  []configstate.ForwarderZone{{Name: "example.net", Upstreams: []string{"192.0.2.1"}}},
		ParentResolvers: []configstate.ParentResolver{{Addr: "192.0.2.53"}},
		Hosts:           []configstate.HostEntry{{IP: "192.0.2.10", Names: []string{"gw.lan"}}},
		Settings: map[string]string{"safesearch": "yes", "refuse_any": "yes",
			"panel_custom_conf": "    outgoing-port-avoid: 7587\n"},
	}, Paths{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		// bloomfilter-* needs patches/bloomfilter.patch; engine.Checker probes that separately.
		data = regexp.MustCompile(`(?m)^\s*bloomfilter-.*\n`).ReplaceAll(data, nil)
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command(checkconf, Paths{Root: root}.UnboundConf()).CombinedOutput(); err != nil {
		t.Fatalf("unbound-checkconf: %v\n%s", err, out)
	}
}
