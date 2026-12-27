package deploy

import (
	"strings"
	"testing"
)

func TestTProxyRoutingUnit(t *testing.T) {
	unit := repoFile(t, "systemd/yasuradns-tproxy-routing.service")
	mustContain(t, "routing unit", unit,
		"After=network-pre.target network-online.target",
		"Wants=network-online.target",
		"Before=unbound.service",
		"Type=oneshot",
		"RemainAfterExit=yes",
		"ExecStart=/usr/local/sbin/yasuradns helper tproxy-routes apply",
		"WantedBy=multi-user.target",
	)
	if strings.Contains(unit, "Restart=") || strings.Contains(unit, "sh -c") {
		t.Fatal("routing unit must be a non-restarting typed oneshot without a shell")
	}
}
