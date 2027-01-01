package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// stagedInstall copies the installer beside a fake binary and returns a runner
// for `install.sh --dir root`. Host commands are shadowed by stubs that fail and
// leave a marker, so a missing --dir guard is caught instead of hitting the host.
func stagedInstall(t *testing.T, checkconfExit string) (root string, run func() (string, error)) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	src, root, stubs := t.TempDir(), t.TempDir(), t.TempDir()
	for _, f := range []string{
		"install.sh", "nginx/yasuradns.conf", "scripts/unbound/verify-engine.sh",
		"systemd/yasuradns.service", "systemd/yasuradns-helper.service", "systemd/yasuradns-metrics.service",
		"systemd/yasuradns-update@.service", "docs/runbook.md",
		"systemd/yasuradns-metrics.timer", "systemd/yasuradns-tproxy-routing.service", "systemd/yasuradns-smartdns.service", "systemd/unbound-yasuradns.conf",
	} {
		writeFile(t, filepath.Join(src, f), repoFile(t, f), 0o644)
	}
	writeFile(t, filepath.Join(src, "bin/yasuradns"), "#!/bin/sh\n", 0o755)

	marker := filepath.Join(stubs, "called")
	for _, c := range []string{"useradd", "groupadd", "systemctl", "nginx", "chown", "apt-get", "nft", "curl", "runuser", "make"} {
		writeFile(t, filepath.Join(stubs, c), "#!/bin/sh\necho "+c+" \"$@\" >> '"+marker+"'\nexit 97\n", 0o755)
	}
	writeFile(t, filepath.Join(stubs, "ip"), "#!/bin/sh\necho '2: eth0 inet 192.0.2.10/24'\necho '2: eth0 inet6 2001:db8:1:2:3:4:5:6/64'\n", 0o755)
	// Longer than the 64 characters a certificate CN allows, as on cloud machines.
	writeFile(t, filepath.Join(stubs, "hostname"), "#!/bin/sh\n[ \"$1\" = -s ] && echo vps || echo vps."+strings.Repeat("a", 50)+".internal.example.net\n", 0o755)
	sbin := filepath.Join(root, "usr/local/sbin")
	writeFile(t, filepath.Join(sbin, "unbound"), "#!/bin/sh\necho 'Version 1.26.1'\n", 0o755)
	writeFile(t, filepath.Join(sbin, "unbound-checkconf"), "#!/bin/sh\nexit "+checkconfExit+"\n", 0o755)
	writeFile(t, filepath.Join(sbin, "unbound-control"), "#!/bin/sh\n", 0o755)

	run = func() (string, error) {
		cmd := exec.Command("bash", filepath.Join(src, "install.sh"), "--dir", root)
		cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if b, e := os.ReadFile(marker); e == nil {
			t.Errorf("--dir ran privileged commands:\n%s", b)
		}
		return string(out), err
	}
	return root, run
}

func TestInstallTempRootTwice(t *testing.T) {
	root, run := stagedInstall(t, "0")
	legacy := map[string]string{
		"var/www/manage/index.php":      "legacy panel",
		"var/lib/trustng-auth/auth.db":  "legacy auth",
		"etc/unbound/unbound.conf":      "legacy unbound",
		"etc/nginx/sites-available/old": "legacy vhost",
	}
	for f, c := range legacy {
		writeFile(t, filepath.Join(root, f), c, 0o644)
	}

	first, err := run()
	if err != nil {
		t.Fatalf("first run: %v\n%s", err, first)
	}
	mustContain(t, "output", first,
		"skip (--dir): systemctl enable nftables.service",
		"skip (--dir): systemctl enable yasuradns-helper.service yasuradns.service",
		"skip (--dir): nginx -t",
		"TLS SHA-256 fingerprint:",
		"yasuradns migrate",
	)
	at := func(rel string) string { return readFile(t, filepath.Join(root, rel)) }
	token, cert := at("etc/yasuradns/helper.token"), at("etc/nginx/ssl/yasuradns.crt")
	if link, err := os.Readlink(filepath.Join(root, "usr/local/etc/unbound/unbound.conf")); err != nil || link != "/etc/unbound/unbound.conf" {
		t.Errorf("unbound-control config link: %q %v", link, err)
	}
	if _, err := os.Stat(filepath.Join(root, "var/lib/yasuradns/yasuradns.db")); err != nil {
		t.Error("database must be pre-created for the yasuradns user:", err)
	}
	if at("etc/systemd/system/unbound.service.d/10-yasuradns.conf") != repoFile(t, "systemd/unbound-yasuradns.conf") {
		t.Error("supervision drop-in not installed")
	}
	mustContain(t, "default vhost", at("etc/nginx/sites-available/yasuradns"), "listen 40443 ssl;", "listen [::]:40443 ssl;")
	mustContain(t, "staging vhost", at("etc/nginx/sites-available/yasuradns-staging"),
		"listen 40444 ssl;", "listen [::]:40444 ssl;",
		"ssl_certificate /etc/nginx/ssl/yasuradns.crt;", "ssl_certificate_key /etc/nginx/ssl/yasuradns.key;")
	if _, err := os.Lstat(filepath.Join(root, "etc/nginx/sites-enabled/yasuradns")); err == nil {
		t.Error("installer must not enable the cutover vhost")
	}

	// A port changed from the panel plus a hand edit survive a re-install.
	vhost := filepath.Join(root, "etc/nginx/sites-available/yasuradns")
	edited := "# hand edit\n" + strings.ReplaceAll(at("etc/nginx/sites-available/yasuradns"), "40443 ssl;", "41000 ssl;")
	writeFile(t, vhost, edited, 0o644)
	second, err := run()
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, second)
	}
	mustContain(t, "re-installed vhost", at("etc/nginx/sites-available/yasuradns"), "listen 41000 ssl;", "listen [::]:41000 ssl;")
	backups, _ := filepath.Glob(vhost + ".bak.*")
	if len(backups) != 1 || readFile(t, backups[0]) != edited {
		t.Errorf("edited vhost must be backed up, got %v", backups)
	}
	if at("etc/yasuradns/helper.token") != token || at("etc/nginx/ssl/yasuradns.crt") != cert {
		t.Error("re-install must keep the helper token and SAN certificate")
	}
	for f, c := range legacy {
		if at(f) != c {
			t.Errorf("legacy file %s changed", f)
		}
	}
}

// Without a legacy panel the web vhost is ready right after the install.
func TestInstallEnablesVhostOnFreshHost(t *testing.T) {
	root, run := stagedInstall(t, "0")
	link := filepath.Join(root, "etc/nginx/sites-enabled/yasuradns")
	for i := 0; i < 2; i++ {
		out, err := run()
		if err != nil {
			t.Fatalf("run %d: %v\n%s", i+1, err, out)
		}
		mustContain(t, "output", out, "DONE. Open https://")
		if dest, err := os.Readlink(link); err != nil || dest != "/etc/nginx/sites-available/yasuradns" {
			t.Errorf("vhost link: %q %v", dest, err)
		}
	}
}

// Root through a plain "su" has no sbin directories in PATH.
func TestInstallerFindsSbinCommands(t *testing.T) {
	line := ""
	for _, l := range strings.Split(repoFile(t, "install.sh"), "\n") {
		if strings.HasPrefix(l, "export PATH=") {
			line = l
		}
	}
	cmd := exec.Command("/bin/bash", "-c", line+"\ncommand -v usermod useradd")
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	mustContain(t, "PATH lookup", string(out), "/usermod", "/useradd")
}

// A clone has no bin/yasuradns: the installer must build it with a checksummed Go
// that is the version go.mod asks for.
func TestInstallerBuildsFromClone(t *testing.T) {
	script := repoFile(t, "install.sh")
	mustContain(t, "install.sh", script, "GO_VERSION=", "sha256sum -c", "https://go.dev/dl/", "build_panel")
	if strings.Contains(script, "run 'make build' first") {
		t.Error("the installer must build the panel itself")
	}
	goMod := repoFile(t, "go.mod")
	_, rest, _ := strings.Cut(goMod, "\ngo ")
	major := strings.Join(strings.Split(strings.Fields(rest)[0], ".")[:2], ".")
	mustContain(t, "install.sh", script, "GO_VERSION="+major+".")
}

func TestInstallFailsWhenEngineLacksDirectives(t *testing.T) {
	root, run := stagedInstall(t, "1")
	out, err := run()
	if err == nil {
		t.Fatalf("expected failure:\n%s", out)
	}
	mustContain(t, "output", out, "ERROR", "filter-database/bloomfilter")
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/system/yasuradns.service")); err == nil {
		t.Error("units must not be installed with an unusable engine")
	}
}

func TestInstallerIsUnattendedAndBringsPackages(t *testing.T) {
	script := repoFile(t, "install.sh")
	mustContain(t, "install.sh", script,
		"DEBIAN_FRONTEND=noninteractive", "DPkg::Lock::Timeout", "--force-confold", "</dev/null",
		"nginx", "openssl", "iproute2", "nftables", "curl", "ca-certificates", "dns-root-data",
		"fail2ban", "python3-systemd", "snmpd", "sudo", "sqlite3", "bind9-dnsutils",
	)
	for _, line := range strings.Split(script, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == "read" {
			t.Errorf("install.sh must not ask questions: %q", line)
		}
	}
}

func TestUnboundUnitRaisesFileLimit(t *testing.T) {
	mustContain(t, "systemd/unbound-yasuradns.conf", repoFile(t, "systemd/unbound-yasuradns.conf"), "LimitNOFILE=1048576")
}

func TestInstallerNeverDeletesOrPipesToShell(t *testing.T) {
	script := repoFile(t, "install.sh")
	for _, line := range strings.Split(script, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "rm" || f[0] == "rmdir") {
			t.Errorf("install.sh must not delete anything: %q", line)
		}
		if strings.Contains(line, "curl") && strings.Contains(line, "| sh") || strings.Contains(line, "| bash") {
			t.Errorf("no curl|sh: %q", line)
		}
	}
}

func TestEverySSERouteIsUnbuffered(t *testing.T) {
	// One catch-all location serves every SSE route; a new location block
	// must set proxy_buffering off itself (and update this test).
	conf := repoFile(t, "nginx/yasuradns.conf")
	var locations []string
	for _, line := range strings.Split(conf, "\n") {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "location ") {
			locations = append(locations, l)
		}
	}
	if len(locations) != 1 || locations[0] != "location / {" || !strings.Contains(conf, "proxy_buffering off;") {
		t.Fatalf("expected the single unbuffered location /, got %v", locations)
	}
}

func TestHelperUnitCanWriteManagedPaths(t *testing.T) {
	unit := repoFile(t, "systemd/yasuradns-helper.service")
	mustContain(t, "helper unit", unit, "ProtectSystem=true", "ReadWritePaths=/usr/local/sbin /usr/local/lib/yasuradns")
}

func TestRunbookCutoverRollback(t *testing.T) {
	mustContain(t, "docs/runbook.md", repoFile(t, "docs/runbook.md"),
		"install.sh --dir", "yasuradns migrate",
		"sites-enabled/trustng", "update-blocklist.timer", "trustng-metrics.timer", "php8.2-fpm",
		"/var/lib/trustng-auth",
	)
}

func TestShellScriptsLint(t *testing.T) {
	scripts := []string{"../../install.sh", "../../build-unbound.sh"}
	more, _ := filepath.Glob("../../scripts/*/*.sh")
	scripts = append(scripts, more...)
	for _, s := range scripts {
		if out, err := exec.Command("bash", "-n", s).CombinedOutput(); err != nil {
			t.Errorf("bash -n %s: %s", s, out)
		}
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck not installed")
	}
	if out, err := exec.Command("shellcheck", append([]string{"-x"}, scripts...)...).CombinedOutput(); err != nil {
		t.Errorf("shellcheck: %s", out)
	}
}
