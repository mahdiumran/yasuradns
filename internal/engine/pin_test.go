package engine

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func readRepo(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func parseEnvFile(t *testing.T, raw string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid env line: %q", line)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

func TestEnginePinHasChecksumAndPatches(t *testing.T) {
	env := parseEnvFile(t, readRepo(t, "engine/unbound-version.env"))
	for _, key := range []string{"UNBOUND_VERSION", "UNBOUND_URL", "UNBOUND_SHA256", "FILTERDB_PATCH", "BLOOMFILTER_PATCH"} {
		if strings.TrimSpace(env[key]) == "" {
			t.Fatalf("missing %s", key)
		}
	}
	if !strings.HasPrefix(env["UNBOUND_VERSION"], "1.26.") {
		t.Fatalf("version must be pinned to 1.26.x, got %q", env["UNBOUND_VERSION"])
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(env["UNBOUND_SHA256"]) {
		t.Fatalf("invalid sha256: %q", env["UNBOUND_SHA256"])
	}
	if !strings.Contains(env["UNBOUND_URL"], env["UNBOUND_VERSION"]) {
		t.Fatalf("url %q does not match version %q", env["UNBOUND_URL"], env["UNBOUND_VERSION"])
	}
	for _, key := range []string{"FILTERDB_PATCH", "BLOOMFILTER_PATCH"} {
		info, err := os.Stat(filepath.Join(repoRoot(t), env[key]))
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if info.Size() == 0 {
			t.Fatalf("%s is empty", key)
		}
	}
}

func TestBloomfilterPatchContainsDirectives(t *testing.T) {
	patch := readRepo(t, "patches/bloomfilter.patch")
	re := regexp.MustCompile(`(?m)^\+.*bloomfilter-(size|interval|threshold|ratelimit)`)
	found := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(patch, -1) {
		if len(m) > 1 {
			found[m[1]] = true
		}
	}
	for _, d := range []string{"size", "interval", "threshold", "ratelimit"} {
		if !found[d] {
			t.Errorf("bloomfilter patch has no added line for bloomfilter-%s", d)
		}
	}
	if !strings.Contains(patch, "local_zone_bloomfilter") {
		t.Error("patch must add local_zone_bloomfilter")
	}
	if !strings.Contains(patch, "+services/bloomfilter.c") && !strings.Contains(patch, "+++ pmod/services/bloomfilter.c") {
		t.Error("patch must add services/bloomfilter.c")
	}
}

// Without this a blocked name asked for a type with no data (HTTPS, MX) got the
// bare query header back, which clients ignore until they time out.
func TestFilterPatchAnswersMissingTypes(t *testing.T) {
	patch := readRepo(t, "patches/filterdb.patch")
	if !strings.Contains(patch, "if(!local_data_answer(blz") || !strings.Contains(patch, "(LDNS_RCODE_NOERROR|BIT_AA)") {
		t.Error("filterdb.patch must answer NODATA when the blacklist zone has no data of the asked type")
	}
}

func TestBuildScriptStaticSafety(t *testing.T) {
	script := readRepo(t, "build-unbound.sh")
	for _, needle := range []string{
		"set -euo pipefail",
		"sha256sum -c",
		"${FILTERDB_PATCH}",
		"${BLOOMFILTER_PATCH}",
		"engine/unbound-version.env",
		"scripts/unbound/verify-engine.sh",
		"patch -p1",
		"--install",
		"/usr/local/lib/yasuradns/unbound.prev",
	} {
		if !strings.Contains(script, needle) {
			t.Errorf("build-unbound.sh must contain %q", needle)
		}
	}
	for _, forbidden := range []string{"curl | sh", "curl | bash", "wget | sh", "eval "} {
		if strings.Contains(script, forbidden) {
			t.Errorf("build-unbound.sh must not contain %q", forbidden)
		}
	}
	verify := readRepo(t, "scripts/unbound/verify-engine.sh")
	for _, needle := range []string{"set -euo pipefail", "filter-database", "bloomfilter-size", "bloomfilter-interval", "bloomfilter-threshold", "bloomfilter-ratelimit"} {
		if !strings.Contains(verify, needle) {
			t.Errorf("verify-engine.sh must contain %q", needle)
		}
	}
}
