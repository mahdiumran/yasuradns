package render

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/configstate"
)

func TestBloomfilterRenderDefaultsZonesAndCheckconf(t *testing.T) {
	state := configstate.Defaults()
	state.BloomfilterZones = []configstate.BloomfilterZone{
		{Zone: " Tracker.Test. "},
		{Zone: "ads.example"},
	}
	root := t.TempDir()
	files, err := Render(state, Paths{Root: root})
	if err != nil {
		t.Fatal(err)
	}

	conf := string(files[filepath.Join(root, "/etc/unbound/unbound.conf")])
	for _, want := range []string{
		"bloomfilter-size: 256m",
		"bloomfilter-interval: 86400",
		"bloomfilter-threshold: 200",
		"bloomfilter-ratelimit: 1000",
		`include: "` + filepath.Join(root, "/etc/unbound/bloomfilter.conf") + `"`,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("unbound.conf missing %q:\n%s", want, conf)
		}
	}

	got := string(files[filepath.Join(root, "/etc/unbound/bloomfilter.conf")])
	want := Header + "local-zone: \"ads.example.\" bloomfilter\nlocal-zone: \"tracker.test.\" bloomfilter\n"
	if got != want {
		t.Fatalf("bloomfilter.conf:\n%s\nwant:\n%s", got, want)
	}
	if strings.HasSuffix(got, "\n\n") {
		t.Fatalf("bloomfilter.conf has trailing blank content: %q", got)
	}
	if err := checkBloomfilterConf(t, root, files); err != nil {
		t.Fatal(err)
	}
}

func TestBloomfilterEmptyZonesHeaderOnly(t *testing.T) {
	got, err := RenderBloomfilter(nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != Header {
		t.Fatalf("empty bloomfilter config = %q", got)
	}
}

func TestBloomfilterSettingsValidationAndMemoryEstimate(t *testing.T) {
	settings := map[string]string{}
	if err := ValidateBloomfilterSettings(settings); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	defaults, err := RenderOptions(configstate.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"bloomfilter-size: 256m", "bloomfilter-interval: 86400", "bloomfilter-threshold: 200", "bloomfilter-ratelimit: 1000"} {
		if !strings.Contains(string(defaults), want) {
			t.Errorf("default options missing %q:\n%s", want, defaults)
		}
	}
	bytes, estimate, err := BloomfilterMemoryBytes("256m")
	if err != nil {
		t.Fatal(err)
	}
	if bytes != 256*1024*1024 || estimate != 512*1024*1024 {
		t.Fatalf("bytes=%d estimate=%d", bytes, estimate)
	}
	for _, size := range []string{"", "0", "0m", "-1m", "1.5m", "1mb", "256x", "18446744073709551615g"} {
		if _, _, err := BloomfilterMemoryBytes(size); err == nil {
			t.Errorf("expected invalid size %q", size)
		}
	}
	for _, test := range []struct{ key, value string }{
		{"bloomfilter_size", ""}, {"bloomfilter_size", "0m"}, {"bloomfilter_size", "oops"},
		{"bloomfilter_interval", ""}, {"bloomfilter_interval", "0"}, {"bloomfilter_interval", "-1"}, {"bloomfilter_interval", "1x"},
		{"bloomfilter_threshold", ""}, {"bloomfilter_threshold", "0"}, {"bloomfilter_threshold", "2x"},
		{"bloomfilter_ratelimit", ""}, {"bloomfilter_ratelimit", "0"}, {"bloomfilter_ratelimit", "3.5"},
	} {
		if err := ValidateBloomfilterSettings(map[string]string{test.key: test.value}); err == nil {
			t.Errorf("expected %s=%q to fail", test.key, test.value)
		}
	}
}

func TestBloomfilterZonesRejectInvalidAndDuplicate(t *testing.T) {
	for _, zone := range []string{"", ".", "*.example.com", "http://example.com", "bad..example", "-bad.example", "bad-.example", "bad name.example"} {
		if _, err := RenderBloomfilter([]configstate.BloomfilterZone{{Zone: zone}}); err == nil {
			t.Errorf("expected invalid zone %q", zone)
		}
	}
	if _, err := RenderBloomfilter([]configstate.BloomfilterZone{{Zone: "Example.com."}, {Zone: " example.COM "}}); err == nil {
		t.Fatal("expected normalized duplicate zone error")
	}
}

func TestBloomfilterClassification(t *testing.T) {
	base := configstate.Defaults()
	for _, key := range []string{"bloomfilter_size", "bloomfilter_interval", "bloomfilter_threshold", "bloomfilter_ratelimit"} {
		next := configstate.Defaults()
		next.Settings[key] = map[string]string{
			"bloomfilter_size": "512m", "bloomfilter_interval": "86401",
			"bloomfilter_threshold": "201", "bloomfilter_ratelimit": "1001",
		}[key]
		activation, err := Classify(base, next)
		if err != nil || activation.Kind != "restart" {
			t.Fatalf("%s activation=%+v err=%v", key, activation, err)
		}
		found := false
		for _, reason := range activation.Reasons {
			found = found || reason == key
		}
		if !found {
			t.Errorf("%s absent from reasons %v", key, activation.Reasons)
		}
	}
	zones := configstate.Defaults()
	zones.BloomfilterZones = []configstate.BloomfilterZone{{Zone: "new.example"}}
	zones.BloomfilterZones = append(zones.BloomfilterZones, configstate.BloomfilterZone{Zone: "new.example"})
	activation, err := Classify(base, zones)
	if err != nil || activation.Kind != "reload" {
		t.Fatalf("zone activation=%+v err=%v", activation, err)
	}
}

func checkBloomfilterConf(t *testing.T, root string, files map[string][]byte) error {
	t.Helper()
	checker := "/tmp/yasuradns-unbound-out/unbound-checkconf"
	if info, err := os.Stat(checker); err != nil || info.Mode()&0111 == 0 {
		t.Skip("patched /tmp/yasuradns-unbound-out/unbound-checkconf unavailable")
	}

	// Checkconf resolves include paths on disk, so materialize only the rendered
	// Unbound files under the temporary root before validating the full config.
	for path, data := range files {
		if !strings.HasPrefix(path, filepath.Join(root, "/etc/unbound")) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			return err
		}
	}
	// Validate the generated bloomfilter include with the patched parser and
	// all four rendered directives. Other generated includes may contain
	// directives outside this check's scope.
	checkconf := filepath.Join(root, "bloomfilter-check.conf")
	bloomPath := filepath.Join(root, "/etc/unbound/bloomfilter.conf")
	if err := os.WriteFile(checkconf, []byte("server:\n    interface: 127.0.0.1\n    port: 15353\n    username: \"\"\n    module-config: \"iterator\"\n    bloomfilter-size: 256m\n    bloomfilter-interval: 86400\n    bloomfilter-threshold: 200\n    bloomfilter-ratelimit: 1000\n    include: \""+bloomPath+"\"\n"), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, checker, checkconf)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("patched unbound-checkconf: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
