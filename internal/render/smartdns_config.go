package render

import (
	"fmt"
	"slices"
	"strings"

	"yasuradns/internal/configstate"
)

const (
	maxSmartDNSConfig = 256 << 10
	// SmartDNSListDir is where the files named in the configuration must be.
	SmartDNSListDir = "/etc/smartdns/"
)

// SmartDNSDirective is one option offered by the configuration editor.
type SmartDNSDirective struct {
	Name   string `json:"name"`
	Syntax string `json:"syntax"`
}

// SmartDNSDirectives are the options of SmartDNS Release48.5 (its config table)
// that make sense behind Unbound; update it together with SMARTDNS_RELEASE in install.sh.
var SmartDNSDirectives = []SmartDNSDirective{
	{"server", "server 1.1.1.1:53 [-group nama] [-exclude-default-group] [-fallback]"},
	{"server-tcp", "server-tcp 1.1.1.1:53"},
	{"server-tls", "server-tls 9.9.9.9:853 -host-name dns.quad9.net"},
	{"server-https", "server-https https://dns.google/dns-query"},
	{"server-quic", "server-quic 94.140.14.14:853 -host-name dns.adguard-dns.com"},
	{"server-h3", "server-h3 h3://1.1.1.1/dns-query"},
	{"server-http3", "server-http3 h3://1.1.1.1/dns-query"},
	{"proxy-server", "proxy-server socks5://198.51.100.1:1080 -name proxy"},
	{"speed-check-mode", "speed-check-mode ping,tcp:80,tcp:443"},
	{"response-mode", "response-mode first-ping|fastest-ip|fastest-response"},
	{"max-reply-ip-num", "max-reply-ip-num 5"},
	{"dualstack-ip-selection", "dualstack-ip-selection yes|no"},
	{"dualstack-ip-selection-threshold", "dualstack-ip-selection-threshold 10"},
	{"dualstack-ip-allow-force-AAAA", "dualstack-ip-allow-force-AAAA yes|no"},
	{"edns-client-subnet", "edns-client-subnet 203.0.113.0/24"},
	{"cache-size", "cache-size 32768"},
	{"cache-mem-size", "cache-mem-size 128m"},
	{"cache-persist", "cache-persist yes|no"},
	{"cache-checkpoint-time", "cache-checkpoint-time 86400"},
	{"prefetch-domain", "prefetch-domain yes|no"},
	{"serve-expired", "serve-expired yes|no"},
	{"serve-expired-ttl", "serve-expired-ttl 259200"},
	{"serve-expired-reply-ttl", "serve-expired-reply-ttl 30"},
	{"serve-expired-prefetch-time", "serve-expired-prefetch-time 21600"},
	{"rr-ttl", "rr-ttl 300"},
	{"rr-ttl-min", "rr-ttl-min 60"},
	{"rr-ttl-max", "rr-ttl-max 600"},
	{"rr-ttl-reply-max", "rr-ttl-reply-max 60"},
	{"local-ttl", "local-ttl 60"},
	{"force-AAAA-SOA", "force-AAAA-SOA yes|no"},
	{"force-qtype-SOA", "force-qtype-SOA 65"},
	{"force-no-CNAME", "force-no-CNAME yes|no"},
	{"ip-alias", "ip-alias 198.51.100.0/24 203.0.113.5,203.0.113.6"},
	{"ip-set", "ip-set -name nama -file /etc/smartdns/daftar-ip.txt"},
	{"ip-rules", "ip-rules ip-set:nama -ip-alias 203.0.113.5,203.0.113.6"},
	{"domain-set", "domain-set -name nama -file /etc/smartdns/daftar-domain.txt"},
	{"domain-rules", "domain-rules /domain-set:nama/ -no-ip-alias"},
	{"nameserver", "nameserver /example.com/nama-group"},
	{"address", "address /example.com/203.0.113.5"},
	{"cname", "cname /example.com/example.net"},
	{"srv-record", "srv-record /_sip._tcp.example.com/sip.example.com,5060"},
	{"https-record", "https-record /example.com/alpn=h2"},
	{"txt-record", "txt-record /example.com/teks"},
	{"ddns-domain", "ddns-domain example.com"},
	{"local-domain", "local-domain lan"},
	{"dns64", "dns64 64:ff9b::/96"},
	{"bogus-nxdomain", "bogus-nxdomain 203.0.113.9"},
	{"blacklist-ip", "blacklist-ip 203.0.113.0/24"},
	{"whitelist-ip", "whitelist-ip 203.0.113.0/24"},
	{"ignore-ip", "ignore-ip 203.0.113.0/24"},
	{"group-begin", "group-begin nama"},
	{"group-match", "group-match -domain example.com"},
	{"group-end", "group-end"},
	{"client-rules", "client-rules 127.0.0.1 -group nama"},
	{"conf-file", "conf-file /etc/smartdns/cdn.conf"},
	{"hosts-file", "hosts-file /etc/smartdns/hosts"},
	{"dnsmasq-lease-file", "dnsmasq-lease-file /etc/smartdns/dnsmasq.leases"},
	{"odhcpd-lease-file", "odhcpd-lease-file /etc/smartdns/odhcpd.leases"},
	{"ca-file", "ca-file /etc/ssl/certs/ca-certificates.crt"},
	{"ca-path", "ca-path /etc/ssl/certs"},
	{"mdns-lookup", "mdns-lookup yes|no"},
	{"local-ptr-enable", "local-ptr-enable yes|no"},
	{"expand-ptr-from-address", "expand-ptr-from-address yes|no"},
	{"resolv-hostname", "resolv-hostname yes|no"},
	{"max-query-limit", "max-query-limit 65535"},
	{"tcp-idle-time", "tcp-idle-time 120"},
	{"socket-buff-size", "socket-buff-size 1m"},
	{"server-name", "server-name smartdns"},
}

// SmartDNSIgnored are valid options the panel sets itself (listener, logs, cache
// file), or that need rights the service does not have. They are left out of the
// written file, so an existing smartdns.conf can be pasted whole. A trailing "*"
// matches any ending.
var SmartDNSIgnored = []string{
	"bind*", "log-*", "audit-*", "ipset*", "nftset*", "debug-*", "smartdns-ui.*",
	"cache-file", "plugin", "user", "data-dir", "acl-enable", "no-daemon", "no-pidfile",
	"resolv-file", "restart-on-crash",
}

func smartDNSIgnored(name string) bool {
	return slices.ContainsFunc(SmartDNSIgnored, func(p string) bool {
		prefix, wild := strings.CutSuffix(p, "*")
		return name == p || wild && strings.HasPrefix(name, prefix)
	})
}

// eachSmartDNSLine calls fn for every line that is kept, split into fields.
// Comments are dropped: the written file is readable by every local user.
func eachSmartDNSLine(text string, fn func(f []string) error) error {
	if len(text) > maxSmartDNSConfig {
		return fmt.Errorf("maksimal %d KB", maxSmartDNSConfig>>10)
	}
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") || smartDNSIgnored(f[0]) {
			continue
		}
		if err := fn(f); err != nil {
			return fmt.Errorf("baris %d: %w", i+1, err)
		}
	}
	return nil
}

func smartDNSRawConfig(text string) (string, error) {
	var b strings.Builder
	servers := 0
	err := eachSmartDNSLine(text, func(f []string) error {
		if !slices.ContainsFunc(SmartDNSDirectives, func(d SmartDNSDirective) bool { return d.Name == f[0] }) {
			return fmt.Errorf("opsi %q tidak dikenal SmartDNS", f[0])
		}
		for _, x := range f {
			if strings.ContainsFunc(x, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				return fmt.Errorf("karakter tidak valid")
			}
		}
		if len(strings.Join(f, " ")) > 4000 {
			return fmt.Errorf("terlalu panjang; SmartDNS membaca maksimal 4000 karakter per baris")
		}
		if strings.HasSuffix(f[len(f)-1], "\\") {
			return fmt.Errorf("tulis satu aturan dalam satu baris, tanpa \\ di akhir")
		}
		if err := checkSmartDNSPaths(f); err != nil {
			return err
		}
		if isSmartDNSServer(f[0]) {
			servers++
			if _, err := smartDNSConfigServer(f); err != nil {
				return err
			}
		}
		b.WriteString(strings.Join(f, " ") + "\n")
		return nil
	})
	if err != nil {
		return "", err
	}
	if servers > maxSmartDNSServers {
		return "", fmt.Errorf("maksimal %d baris server", maxSmartDNSServers)
	}
	if servers == 0 {
		// Without one, SmartDNS would use /etc/resolv.conf, often this very server.
		return "", fmt.Errorf("isi minimal satu baris server")
	}
	return b.String(), nil
}

// checkSmartDNSPaths keeps file options inside the directories meant for them.
func checkSmartDNSPaths(f []string) error {
	var paths []string
	dirs := []string{SmartDNSListDir}
	switch f[0] {
	case "domain-set", "ip-set":
		for i, x := range f {
			if strings.HasPrefix(strings.TrimLeft(x, "-"), "f") && strings.HasPrefix(x, "-") {
				if i+1 == len(f) || strings.Contains(x, "=") {
					return fmt.Errorf("tulis -file diikuti lokasi berkas")
				}
				paths = append(paths, f[i+1])
			}
		}
	case "conf-file", "hosts-file", "dnsmasq-lease-file", "odhcpd-lease-file", "ca-file", "ca-path":
		if len(f) < 2 {
			return fmt.Errorf("lokasi berkas belum diisi")
		}
		paths = f[1:2]
		dirs = append(dirs, "/etc/ssl/")
	}
	for _, p := range paths {
		if strings.Contains(p, "..") || !slices.ContainsFunc(dirs, func(d string) bool { return strings.HasPrefix(p, d) }) {
			return fmt.Errorf("berkas %s harus berada di %s", p, strings.Join(dirs, " atau "))
		}
	}
	return nil
}

func isSmartDNSServer(name string) bool {
	return name == "server" || strings.HasPrefix(name, "server-") && name != "server-name"
}

// smartDNSConfigServer validates a server line and returns its address in the
// form of SmartDNSServers; h3:// stands for HTTP/3.
func smartDNSConfigServer(f []string) (string, error) {
	if len(f) > 1 && (f[0] == "server-h3" || f[0] == "server-http3" || strings.HasPrefix(f[1], "h3://") || strings.HasPrefix(f[1], "http3://")) {
		_, addr, ok := strings.Cut(f[1], "://")
		if !ok {
			addr = f[1]
		}
		return "h3://" + addr, nil
	}
	raw, err := smartDNSServerLine(f, false)
	if err != nil {
		return "", err
	}
	server, _, err := smartDNSServer(raw)
	return server, err
}

// SmartDNSConfigServers lists the upstreams of a full configuration.
func SmartDNSConfigServers(text string) ([]string, error) {
	var out []string
	err := eachSmartDNSLine(text, func(f []string) error {
		if !isSmartDNSServer(f[0]) {
			return nil
		}
		server, err := smartDNSConfigServer(f)
		out = append(out, server)
		return err
	})
	if err == nil && (len(out) == 0 || len(out) > maxSmartDNSServers) {
		err = fmt.Errorf("isi 1 sampai %d baris server", maxSmartDNSServers)
	}
	return out, err
}

// SmartDNSUpstreams lists the upstreams in use, each once (a configuration can name
// one in several groups); empty while SmartDNS is off.
// shortcut: servers inside a conf-file are not seen, read those files if needed.
func SmartDNSUpstreams(s configstate.State) ([]string, error) {
	if !smartDNSEnabled(s) {
		return nil, nil
	}
	get := smartDNSSetting(s.Settings)
	parse, list := SmartDNSServers, get("smartdns_servers")
	if get("smartdns_editor") == "raw" {
		parse, list = SmartDNSConfigServers, get("smartdns_config")
	}
	servers, err := parse(list)
	var out []string
	for _, server := range servers {
		if !slices.Contains(out, server) {
			out = append(out, server)
		}
	}
	return out, err
}
