package deploy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func mustContain(t *testing.T, name, content string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(content, n) {
			t.Errorf("%s must contain %q", name, n)
		}
	}
}

func TestNginxTemplate(t *testing.T) {
	conf := repoFile(t, "nginx/yasuradns.conf")
	mustContain(t, "nginx/yasuradns.conf", conf,
		"listen 40443 ssl;",
		"ssl_certificate /etc/nginx/ssl/yasuradns.crt;",
		"ssl_certificate_key /etc/nginx/ssl/yasuradns.key;",
		"proxy_pass http://unix:/run/yasuradns-web/web.sock:;",
		"proxy_http_version 1.1;",
		`proxy_set_header Connection "";`,
		"proxy_buffering off;",
		"proxy_read_timeout 3600s;",
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Forwarded-For $remote_addr;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
		`add_header X-Frame-Options "DENY" always;`,
		`add_header X-Content-Type-Options "nosniff" always;`,
		`add_header Referrer-Policy "same-origin" always;`,
		`add_header Content-Security-Policy`,
		"gzip on;",
	)
	if strings.Contains(conf, "listen 40443") && !strings.Contains(conf, "server {") {
		t.Error("nginx template must define a server block")
	}
}

func TestSystemdUnits(t *testing.T) {
	web := repoFile(t, "systemd/yasuradns.service")
	mustContain(t, "systemd/yasuradns.service", web,
		"User=yasuradns",
		"Group=unbound",
		"ExecStart=/usr/local/sbin/yasuradns serve",
		"Restart=always",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=/var/lib/yasuradns",
		"Environment=YASURADNS_LISTEN=unix:/run/yasuradns-web/web.sock",
		"RuntimeDirectory=yasuradns-web",
		"SupplementaryGroups=yasuradns-helper",
	)
	helper := repoFile(t, "systemd/yasuradns-helper.service")
	mustContain(t, "systemd/yasuradns-helper.service", helper,
		"User=root",
		"ExecStart=/usr/local/sbin/yasuradns helper --socket /run/yasuradns/helper.sock --token-file /run/yasuradns/helper.token --client-user yasuradns --socket-group yasuradns-helper",
		"-g yasuradns-helper /etc/yasuradns/helper.token /run/yasuradns/helper.token",
		"Restart=always",
	)
	if strings.Contains(helper, "\nRuntimeDirectory=") {
		t.Error("RuntimeDirectory= resets /run/yasuradns to root:root, so yasuradns cannot read the token")
	}
}

func TestInstallScriptSafetyAndIdempotence(t *testing.T) {
	script := repoFile(t, "install.sh")
	mustContain(t, "install.sh", script,
		"set -euo pipefail",
		"openssl rand -hex 32",
		"subjectAltName",
		"fingerprint -sha256",
		"sites-available",
		`"${SITES}/yasuradns"`,
		"40444",
		"nginx -t",
		"yasuradns-helper.service",
		"yasuradns.service",
		"/var/www/manage",
	)
	for _, forbidden := range []string{"rm -rf /var/www", "rm -rf /var/www/manage", "rm -rf ${", "rm -rf /etc/unbound"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("install.sh must never contain destructive command %q", forbidden)
		}
	}
}

func TestUnboundSupervisionDropIn(t *testing.T) {
	dropin := repoFile(t, "systemd/unbound-yasuradns.conf")
	mustContain(t, "systemd/unbound-yasuradns.conf", dropin,
		"[Unit]",
		"[Service]",
		"Restart=always",
		"RestartSec=2",
		"StartLimitIntervalSec=60",
		"StartLimitBurst=5",
	)
}

func TestInstallScriptEngineAndDropIn(t *testing.T) {
	script := repoFile(t, "install.sh")
	mustContain(t, "install.sh", script,
		"/etc/systemd/system/unbound.service.d/10-yasuradns.conf",
		"systemd/unbound-yasuradns.conf",
		"scripts/unbound/verify-engine.sh",
		"build-unbound.sh",
		"--install",
		"filter-database",
		"bloomfilter",
	)
}

func TestRunbookAndReadmeExist(t *testing.T) {
	runbook := repoFile(t, "docs/runbook.md")
	mustContain(t, "docs/runbook.md", runbook,
		"YasuraDNS",
		"40443",
		"40444",
		"rollback",
		"systemctl",
		"build-unbound.sh",
		"verify-engine.sh",
		"engine/unbound-version.env",
		"/usr/local/lib/yasuradns/unbound.prev",
		"Restart=always",
		"StartLimitBurst",
		"engine.support_check",
		"engine.record_crash",
		"engine.update",
	)
	readme := repoFile(t, "README.md")
	mustContain(t, "README.md", readme,
		"YasuraDNS",
		"go test ./...",
		"npm run build",
		"build-unbound.sh",
		"engine/unbound-version.env",
		"unbound-yasuradns.conf",
	)
}

func TestMetricsTimerUnits(t *testing.T) {
	timer := repoFile(t, "systemd/yasuradns-metrics.timer")
	mustContain(t, "systemd/yasuradns-metrics.timer", timer, "OnCalendar=*:0/1", "Persistent=true", "Unit=yasuradns-metrics.service")
	svc := repoFile(t, "systemd/yasuradns-metrics.service")
	mustContain(t, "systemd/yasuradns-metrics.service", svc, "Type=oneshot", "User=yasuradns", "Group=unbound",
		"ExecStart=/usr/local/sbin/yasuradns sampler", "ProtectSystem=strict", "ReadWritePaths=/var/lib/yasuradns")
	mustContain(t, "install.sh", repoFile(t, "install.sh"), "yasuradns-metrics.timer", "yasuradns-metrics.service")
}
