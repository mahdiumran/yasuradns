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
	conf := repoFile(t, "nginx/dnsku.conf")
	mustContain(t, "nginx/dnsku.conf", conf,
		"listen 40443 ssl;",
		"ssl_certificate /etc/nginx/ssl/trustng.crt;",
		"ssl_certificate_key /etc/nginx/ssl/trustng.key;",
		"proxy_pass http://127.0.0.1:8090;",
		"proxy_http_version 1.1;",
		`proxy_set_header Connection "";`,
		"proxy_buffering off;",
		"proxy_read_timeout 3600s;",
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
		`add_header X-Frame-Options "DENY" always;`,
		`add_header X-Content-Type-Options "nosniff" always;`,
		`add_header Referrer-Policy "same-origin" always;`,
		`add_header Content-Security-Policy`,
		"gzip on;",
		"/munin/",
	)
	if strings.Contains(conf, "listen 40443") && !strings.Contains(conf, "server {") {
		t.Error("nginx template must define a server block")
	}
}

func TestSystemdUnits(t *testing.T) {
	web := repoFile(t, "systemd/dnsku.service")
	mustContain(t, "systemd/dnsku.service", web,
		"User=dnsku",
		"Group=unbound",
		"ExecStart=/usr/local/sbin/dnsku serve",
		"Restart=always",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=/var/lib/dnsku",
		"Environment=DNSKU_LISTEN=127.0.0.1:8090",
	)
	helper := repoFile(t, "systemd/dnsku-helper.service")
	mustContain(t, "systemd/dnsku-helper.service", helper,
		"User=root",
		"ExecStart=/usr/local/sbin/dnsku helper --socket /run/dnsku/helper.sock --token-file /run/dnsku/helper.token",
		"Restart=always",
		"RuntimeDirectory=dnsku",
	)
}

func TestInstallScriptSafetyAndIdempotence(t *testing.T) {
	script := repoFile(t, "install.sh")
	mustContain(t, "install.sh", script,
		"set -euo pipefail",
		"openssl rand -hex 32",
		"subjectAltName",
		"fingerprint -sha256",
		"sites-available/dnsku",
		"40444",
		"nginx -t",
		"dnsku-helper.service",
		"dnsku.service",
		"/var/www/manage",
	)
	for _, forbidden := range []string{"rm -rf /var/www", "rm -rf /var/www/manage", "rm -rf ${", "rm -rf /etc/unbound"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("install.sh must never contain destructive command %q", forbidden)
		}
	}
}

func TestRunbookAndReadmeExist(t *testing.T) {
	runbook := repoFile(t, "docs/runbook.md")
	mustContain(t, "docs/runbook.md", runbook,
		"TRUST-NG",
		"40443",
		"40444",
		"rollback",
		"systemctl",
	)
	readme := repoFile(t, "README.md")
	mustContain(t, "README.md", readme,
		"TRUST-NG",
		"go test ./...",
		"npm run build",
	)
}
