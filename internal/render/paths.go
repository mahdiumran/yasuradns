package render

import (
	"path/filepath"
)

type Paths struct {
	Root string
}

func (p Paths) join(abs string) string {
	if p.Root == "" {
		return abs
	}
	return filepath.Join(p.Root, abs)
}

func (p Paths) UnboundConf() string        { return p.join("/etc/unbound/unbound.conf") }
func (p Paths) LamanlabuhConf() string     { return p.join("/etc/unbound/dnsku-lamanlabuh.conf") }
func (p Paths) ModuleConfigConf() string   { return p.join("/etc/unbound/dnsku-module.conf") }
func (p Paths) CustomSnippetConf() string  { return p.join("/etc/unbound/panel-custom.conf") }
func (p Paths) WhitelistConf() string      { return p.join("/etc/unbound/dnsku-whitelist.conf") }
func (p Paths) LocalBlacklistConf() string { return p.join("/etc/unbound/dnsku-blacklist.conf") }
func (p Paths) ForwarderConf() string      { return p.join("/etc/unbound/dnsku-forwarder.conf") }
func (p Paths) ResolverConf() string       { return p.join("/etc/unbound/dnsku-resolver.conf") }
func (p Paths) HostsConf() string          { return p.join("/etc/unbound/dnsku-hosts.conf") }
func (p Paths) RPZConf() string            { return p.join("/etc/unbound/dnsku-rpz.conf") }
func (p Paths) BloomfilterConf() string    { return p.join("/etc/unbound/bloomfilter.conf") }
func (p Paths) ClientSet4() string         { return p.join("/etc/client_set") }
func (p Paths) ClientSet6() string         { return p.join("/etc/client6_set") }
func (p Paths) TProxyConf() string         { return p.join("/etc/tproxy.conf") }
func (p Paths) Fail2banLocal() string      { return p.join("/etc/fail2ban/jail.d/dnsku.local") }
func (p Paths) StagingDir() string         { return p.join("/var/lib/dnsku/staging") }
