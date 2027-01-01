package render

import (
	"path/filepath"
)

type Paths struct {
	Root string
}

// Join maps an absolute production path under Root.
func (p Paths) Join(abs string) string { return p.join(abs) }

func (p Paths) join(abs string) string {
	if p.Root == "" {
		return abs
	}
	return filepath.Join(p.Root, abs)
}

func (p Paths) UnboundConf() string        { return p.join("/etc/unbound/unbound.conf") }
func (p Paths) LamanlabuhConf() string     { return p.join("/etc/unbound/yasuradns-lamanlabuh.conf") }
func (p Paths) ModuleConfigConf() string   { return p.join("/etc/unbound/module-config.conf") }
func (p Paths) CustomSnippetConf() string  { return p.join("/etc/unbound/panel-custom.conf") }
func (p Paths) WhitelistConf() string      { return p.join("/etc/unbound/yasuradns-whitelist.conf") }
func (p Paths) LocalBlacklistConf() string { return p.join("/etc/unbound/yasuradns-blacklist.conf") }
func (p Paths) ForwarderConf() string      { return p.join("/etc/unbound/forwarder.conf") }
func (p Paths) ResolverConf() string       { return p.join("/etc/unbound/parent.conf") }
func (p Paths) ParentConf() string         { return p.ResolverConf() }
func (p Paths) HostsConf() string          { return p.join("/etc/unbound/hosts.conf") }
func (p Paths) RPZConf() string            { return p.join("/etc/unbound/rpz.conf") }
func (p Paths) SafeSearchZone() string     { return p.join("/etc/unbound/rpz.safesearch") }
func (p Paths) BloomfilterConf() string    { return p.join("/etc/unbound/bloomfilter.conf") }

// SmartDNSConf is outside /etc/yasuradns, which only the helper group may enter.
func (p Paths) SmartDNSConf() string  { return p.join("/etc/yasuradns-smartdns.conf") }
func (p Paths) SNMPConf() string      { return p.join("/etc/snmp/snmpd.conf") }
func (p Paths) ClientSet4() string    { return p.join("/etc/client_set") }
func (p Paths) ClientSet6() string    { return p.join("/etc/client6_set") }
func (p Paths) TProxyConf() string    { return p.join("/etc/tproxy.conf") }
func (p Paths) Fail2banLocal() string { return p.join("/etc/fail2ban/jail.d/yasuradns.local") }
func (p Paths) NginxVhost() string    { return p.join("/etc/nginx/sites-available/yasuradns") }
func (p Paths) SSHPortDropin() string { return p.join("/etc/ssh/sshd_config.d/yasuradns-port.conf") }

// QueryLog is the Unbound query log written when query_streaming_enabled=yes.
func (p Paths) QueryLog() string { return p.join("/var/log/yasuradns-queries.log") }

// StagingDir is writable by root only: root validates and loads files from it.
func (p Paths) StagingDir() string { return p.join("/run/yasuradns/staging") }
