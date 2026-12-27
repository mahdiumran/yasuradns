package legacyimport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"yasuradns/internal/configstate"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

const (
	liveConfDir     = "/etc/unbound"
	maxIncludeDepth = 4
	maxIncludes     = 64
	memWarnPercent  = 60
	memFailPercent  = 90
)

// MemoryInfo is the host memory (0 skips the check). Force lets a fresh install
// proceed although the configured caches would not fit.
type MemoryInfo struct {
	TotalBytes uint64
	Force      bool
}

// SeedResult is what the live (or baseline) unbound.conf contributes.
// Precedence when building the draft: defaults < SeedResult.Settings <
// MappedState.Settings; CustomSnippet is the "panel_custom_conf" setting.
type SeedResult struct {
	Settings             NewSettings
	CustomSnippet        string   // panel-custom.conf body; may contain cookie-secret
	StrippedModeled      []string // directives left out because the panel renders them
	Warnings             []string
	BloomfilterSupported bool
	BloomfilterZones     []configstate.BloomfilterZone
	Fresh                bool // no live config, production baseline used

	clauses []*clause
}

type option struct {
	key, val, raw string
	managed       bool // came from a file generated from legacy panel data
}

type clause struct {
	name string
	opts []option
}

var clauseNames = map[string]bool{
	"server": true, "remote-control": true, "auth-zone": true, "forward-zone": true, "stub-zone": true,
	"view": true, "rpz": true, "python": true, "dynlib": true, "cachedb": true, "dnstap": true,
	"ipset": true, "dnscrypt": true,
}

// Includes the legacy panel regenerates from its data files (or module flags).
var managedIncludes = map[string]bool{
	"module-config.conf": true, "whitelist.conf": true, "lamanlabuh.conf": true,
	"forwarder.conf": true, "parent.conf": true, "hosts.conf": true,
}

// Directives where several values coexist; only the same entry is a duplicate.
var multiValued = map[string]bool{
	"access-control": true, "private-address": true, "do-not-query-address": true,
	"local-zone": true, "local-data": true, "outgoing-port-permit": true, "outgoing-port-avoid": true,
}

var aliases = map[string]string{"low-rtt-pct": "low-rtt-permil", "fast-server-pct": "fast-server-permil"}

// tokens splits a config line on blanks, keeping quoted strings whole and
// dropping a trailing comment.
func tokens(line string) []string {
	var out []string
	start, quote := -1, byte(0)
	flush := func(end int) {
		if start >= 0 {
			out = append(out, line[start:end])
			start = -1
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == ' ' || c == '\t' || c == '\r':
			flush(i)
		case c == '#' && start < 0:
			return out
		default:
			if start < 0 {
				start = i
				if c == '"' || c == '\'' {
					quote = c
				}
			}
		}
	}
	flush(len(line))
	return out
}

func isKey(t string) bool {
	if len(t) < 2 || t[len(t)-1] != ':' || t[0] < 'a' || t[0] > 'z' {
		return false
	}
	return strings.Trim(t[:len(t)-1], "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

type parser struct {
	read     func(path string) ([]byte, error)
	dir      string // config directory; includes outside it are not followed
	clauses  []*clause
	warnings []string
	files    int
}

func (p *parser) current() *clause {
	if len(p.clauses) == 0 {
		p.clauses = append(p.clauses, &clause{name: "server"})
	}
	return p.clauses[len(p.clauses)-1]
}

func (p *parser) parse(body []byte, depth int, managed bool) {
	for n, line := range strings.Split(string(body), "\n") {
		toks := tokens(line)
		var found []option
		for i := 0; i < len(toks); {
			if !isKey(toks[i]) {
				// No content in the message: the line may hold a secret.
				p.warnings = append(p.warnings, fmt.Sprintf("Baris %d konfigurasi Unbound tidak dikenali dan dilewati", n+1))
				break
			}
			j := i + 1
			for j < len(toks) && !isKey(toks[j]) {
				j++
			}
			found = append(found, option{key: strings.TrimSuffix(toks[i], ":"), val: strings.Join(toks[i+1:j], " "), managed: managed})
			i = j
		}
		for _, o := range found {
			// Keep the operator's line verbatim when it holds a single option.
			if o.raw = strings.TrimSpace(line); len(found) > 1 {
				o.raw = strings.TrimSpace(o.key + ": " + o.val)
			}
			switch {
			case o.val == "" && clauseNames[o.key]:
				p.clauses = append(p.clauses, &clause{name: o.key})
			case o.val == "":
				p.warnings = append(p.warnings, "Direktif tanpa nilai dilewati: "+o.key)
			case o.key == "include" || o.key == "include-toplevel":
				p.include(o, depth, managed)
			default:
				c := p.current()
				c.opts = append(c.opts, o)
			}
		}
	}
}

func within(path, dir string) bool { return strings.HasPrefix(path, dir+string(filepath.Separator)) }

func (p *parser) include(o option, depth int, managed bool) {
	path := unquote(o.val)
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.dir, path)
	}
	path = filepath.Clean(path)
	rel, inside := strings.CutPrefix(path, liveConfDir+"/")
	if !inside {
		rel, inside = strings.CutPrefix(path, p.dir+"/")
	}
	if !inside {
		p.warnings = append(p.warnings, "Include di luar direktori konfigurasi tidak dibaca, barisnya dipertahankan: "+path)
		c := p.current()
		c.opts = append(c.opts, o)
		return
	}
	if depth >= maxIncludeDepth {
		p.warnings = append(p.warnings, "Include terlalu dalam, tidak dibaca: "+path)
		return
	}
	matches := []string{filepath.Join(p.dir, rel)}
	if strings.ContainsAny(rel, "*?[") {
		matches, _ = filepath.Glob(matches[0])
	}
	for _, m := range matches {
		// A symlinked parent directory must not lead outside the config directory.
		real, err := filepath.EvalSymlinks(filepath.Dir(m))
		root, rootErr := filepath.EvalSymlinks(p.dir)
		if err == nil && rootErr == nil && real != root && !within(real, root) {
			p.warnings = append(p.warnings, "Include keluar dari direktori konfigurasi, tidak dibaca: "+m)
			continue
		}
		if p.files++; p.files > maxIncludes {
			p.warnings = append(p.warnings, "Terlalu banyak include, sisanya tidak dibaca")
			return
		}
		body, err := p.read(m)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				p.warnings = append(p.warnings, fmt.Sprintf("Include %s tidak dapat dibaca: %v", m, err))
			}
			continue
		}
		isManaged := managed || managedIncludes[filepath.Base(m)]
		if isManaged && !managed && len(tokens(strings.ReplaceAll(string(body), "\n", " "))) > 0 {
			p.warnings = append(p.warnings, "Isi "+filepath.Base(m)+" tidak disalin; diambil dari data panel lama")
		}
		p.parse(body, depth+1, isManaged)
	}
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// norm compares values regardless of quoting, spacing and trailing dots.
func norm(v string) string {
	f := strings.Fields(unquote(v))
	for i := range f {
		f[i] = unquote(f[i])
		if len(f[i]) > 1 {
			f[i] = strings.TrimSuffix(f[i], ".")
		}
	}
	return strings.ToLower(strings.Join(f, " "))
}

// identity is the part of a multi-valued option that must be unique.
func identity(key, val string) string {
	v := norm(val)
	if key == "access-control" || key == "local-zone" {
		v, _, _ = strings.Cut(v, " ")
	}
	return v
}

func clauseName(c *clause) string {
	for _, o := range c.opts {
		if o.key == "name" {
			return norm(o.val)
		}
	}
	return ""
}

// renderedModel parses what the renderer writes for the given settings. This is
// the definition of "modeled directives", so it cannot drift from the renderer.
func renderedModel(settings map[string]string) (map[string][]string, []*clause, error) {
	st := configstate.Defaults()
	for k, v := range settings {
		st.Settings[k] = v
	}
	files, err := render.Render(st, render.Paths{})
	if err != nil {
		return nil, nil, err
	}
	var paths render.Paths
	p := &parser{dir: liveConfDir, read: func(path string) ([]byte, error) {
		b, ok := files[path]
		if !ok || path == paths.CustomSnippetConf() {
			return nil, fs.ErrNotExist
		}
		return b, nil
	}}
	p.parse(files[paths.UnboundConf()], 0, false)
	server := map[string][]string{}
	var others []*clause
	for _, c := range p.clauses {
		if c.name == "server" || c.name == "remote-control" {
			for _, o := range c.opts {
				server[o.key] = append(server[o.key], o.val)
			}
		} else {
			others = append(others, c)
		}
	}
	return server, others, nil
}

// SeedFromLiveConfig reads the live unbound.conf at path (read-only) into
// settings plus a custom snippet of everything the panel does not render.
// A missing file (or empty path) yields the production baseline.
func SeedFromLiveConfig(ctx context.Context, path string, support engine.Support, mem MemoryInfo) (SeedResult, error) {
	res := SeedResult{Settings: NewSettings{}, BloomfilterSupported: support.Bloomfilter}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	read := func(p string) ([]byte, error) { return openRegular(p, maxFileSize) }
	var body []byte
	err := error(fs.ErrNotExist)
	if path != "" {
		body, err = read(path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		res.Fresh = true
		if body, err = baseline(support.Bloomfilter); err != nil {
			return res, err
		}
	} else if err != nil {
		return res, fmt.Errorf("membaca unbound.conf: %w", err)
	}
	p := &parser{dir: filepath.Dir(filepath.Clean(path)), read: read}
	p.parse(body, 0, false)
	res.Warnings = p.warnings
	if !support.Bloomfilter {
		res.Warnings = append(res.Warnings, "Engine Unbound tidak mendukung bloomfilter: pengaturan dan zona bloomfilter tidak diimpor")
	}

	res.readSettings(p.clauses)
	if err := res.strip(p.clauses); err != nil {
		return res, err
	}
	res.build()
	return res, res.checkMemory(mem)
}

// Settings the renderer takes from the draft, keyed by live directive.
var settingDirectives = map[string]string{
	"msg-cache-size": "cache_msg", "rrset-cache-size": "cache_rrset", "key-cache-size": "cache_key",
	"neg-cache-size": "cache_neg", "infra-cache-numhosts": "cache_infra",
	"do-ip6": "do_ip6", "deny-any": "refuse_any", "extended-statistics": "extended_statistics",
	"val-permissive-mode":     "val_permissive_mode",
	engine.DirectiveBloomSize: "bloomfilter_size", engine.DirectiveBloomInterval: "bloomfilter_interval",
	engine.DirectiveBloomThreshold: "bloomfilter_threshold", engine.DirectiveBloomRateLimit: "bloomfilter_ratelimit",
}

func (r *SeedResult) readSettings(clauses []*clause) {
	for _, c := range clauses {
		if c.name == "rpz" && clauseName(c) == "rpz.safesearch" {
			r.Settings["safesearch"] = "yes"
		}
		// A local root zone means the operator runs the RFC 8806 preset; its
		// four zones then come from the panel instead of the snippet.
		if c.name == "auth-zone" && clauseName(c) == "." {
			r.Settings["local_root_zones"] = "yes"
		}
		if c.name != "server" {
			continue
		}
		for _, o := range c.opts {
			val := unquote(o.val)
			if o.key == "module-config" {
				r.Settings["dnssec"] = "no"
				if slices.Contains(strings.Fields(val), "validator") {
					r.Settings["dnssec"] = "yes"
				}
				continue
			}
			key, ok := settingDirectives[o.key]
			if !ok || strings.HasPrefix(key, "bloomfilter") && !r.BloomfilterSupported {
				continue
			}
			// The renderer is the validator.
			if _, err := render.RenderOptions(configstate.State{Settings: map[string]string{key: val}}); err != nil || val == "" {
				r.Warnings = append(r.Warnings, fmt.Sprintf("Nilai %s tidak valid (%q); memakai bawaan", o.key, truncate(val)))
				continue
			}
			r.Settings[key] = val
		}
	}
}

// strip removes everything the renderer emits, warning when the live value is
// about to change.
func (r *SeedResult) strip(clauses []*clause) error {
	effective, _, err := renderedModel(r.Settings)
	if err != nil {
		return fmt.Errorf("render konfigurasi hasil impor: %w", err)
	}
	// Everything the panel can ever emit, including conditional directives.
	maximal, maxOthers, err := renderedModel(map[string]string{
		"safesearch": "yes", "dnssec": "yes", "tproxy_enabled": "yes", "query_streaming_enabled": "yes",
		"val_permissive_mode": "yes", "local_root_zones": r.Settings["local_root_zones"]})
	if err != nil {
		return err
	}
	drop := func(key string, o option) {
		if !o.managed {
			r.StrippedModeled = append(r.StrippedModeled, key+": "+o.val)
		}
	}
	for _, c := range clauses {
		if c.name != "server" && c.name != "remote-control" {
			modeled := slices.ContainsFunc(maxOthers, func(m *clause) bool { return m.name == c.name && clauseName(m) == clauseName(c) })
			if modeled || len(c.opts) == 0 || c.opts[0].managed {
				for _, o := range c.opts {
					drop(c.name+"."+o.key, o)
				}
				continue
			}
			r.clauses = append(r.clauses, c)
			continue
		}
		keep := &clause{name: c.name}
		for _, o := range c.opts {
			key := o.key
			if a, ok := aliases[key]; ok {
				key = a
			}
			if key == "local-zone" {
				if f := strings.Fields(norm(o.val)); len(f) == 2 && f[1] == "bloomfilter" {
					r.addBloomZone(o, f[0])
					continue
				}
			}
			switch {
			// The sinkhole apex is entirely panel-owned (notice and lamanlabuh records).
			case key == "local-data" && strings.HasPrefix(norm(o.val), "blacklist "):
				drop(o.key, o)
				if !o.managed && !slices.ContainsFunc(effective[key], func(v string) bool { return norm(v) == norm(o.val) }) {
					r.overridden(o, "")
				}
			case strings.HasPrefix(key, "bloomfilter-") && !r.BloomfilterSupported:
				drop(o.key, o)
			case multiValued[key]:
				i := slices.IndexFunc(effective[key], func(v string) bool { return identity(key, v) == identity(key, o.val) })
				switch {
				case i >= 0:
					drop(o.key, o)
					if !o.managed && norm(effective[key][i]) != norm(o.val) {
						r.overridden(o, effective[key][i])
					}
				case !o.managed:
					keep.opts = append(keep.opts, o)
				}
			// Off under the imported settings but only ever emitted with this same value
			// (ip-transparent: yes): keep it, the panel can never contradict it.
			case !o.managed && settingDirectives[key] == "" && len(effective[key]) == 0 && len(maximal[key]) > 0 &&
				!slices.ContainsFunc(maximal[key], func(v string) bool { return norm(v) != norm(o.val) }):
				keep.opts = append(keep.opts, o)
			case len(maximal[key]) > 0 || settingDirectives[key] != "":
				drop(o.key, o)
				// Imported settings already carry the live value.
				if v := effective[key]; !o.managed && settingDirectives[key] == "" &&
					!slices.ContainsFunc(v, func(x string) bool { return norm(x) == norm(o.val) }) {
					panel := ""
					if len(v) > 0 {
						panel = v[len(v)-1]
					}
					r.overridden(o, panel)
				}
			case !o.managed:
				keep.opts = append(keep.opts, o)
			}
		}
		if len(keep.opts) > 0 {
			r.clauses = append(r.clauses, keep)
		}
	}
	hasPrivate := slices.ContainsFunc(clauses, func(c *clause) bool {
		return slices.ContainsFunc(c.opts, func(o option) bool { return o.key == "private-address" })
	})
	if !r.Fresh && !hasPrivate && len(effective["private-address"]) > 0 {
		r.Warnings = append(r.Warnings, "Panel menambahkan private-address (proteksi DNS rebinding) yang tidak ada di konfigurasi lama")
	}
	// A preserved rpz needs the respip module, which the panel only loads for SafeSearch.
	if r.Settings["safesearch"] != "yes" && slices.ContainsFunc(r.clauses, func(c *clause) bool { return c.name == "rpz" }) {
		r.Warnings = append(r.Warnings, "Ada rpz kustom: aktifkan SafeSearch agar modul respip dimuat")
	}
	return nil
}

func (r *SeedResult) overridden(o option, panel string) {
	if panel == "" {
		msg := fmt.Sprintf("%s: %s tidak dirender oleh panel dengan pengaturan saat impor", o.key, truncate(o.val))
		if o.key == "logfile" || strings.HasPrefix(o.key, "log-") {
			msg += "; log kueri panel: aktifkan Opsi → query streaming"
		}
		r.Warnings = append(r.Warnings, msg)
		return
	}
	r.Warnings = append(r.Warnings, fmt.Sprintf("%s: nilai lama %s diganti nilai panel %s", o.key, truncate(o.val), panel))
}

func (r *SeedResult) addBloomZone(o option, zone string) {
	r.StrippedModeled = append(r.StrippedModeled, o.key+": "+o.val)
	z, err := render.NormalizeBloomfilterZone(zone)
	switch {
	case !r.BloomfilterSupported:
		r.Warnings = append(r.Warnings, "Zona bloomfilter tidak diimpor: "+zone)
	case err != nil:
		r.Warnings = append(r.Warnings, "Zona bloomfilter tidak valid: "+zone)
	case !slices.ContainsFunc(r.BloomfilterZones, func(x configstate.BloomfilterZone) bool { return x.Zone == z }):
		r.BloomfilterZones = append(r.BloomfilterZones, configstate.BloomfilterZone{Zone: z, Note: "impor unbound.conf"})
	}
}

// build writes the snippet. It is included inside the server: section, so
// server options come first without a header, then the other clauses.
func (r *SeedResult) build() {
	var server, rest strings.Builder
	for _, c := range r.clauses {
		b := &server
		if c.name != "server" {
			b = &rest
			rest.WriteString(c.name + ":\n")
		}
		for _, o := range c.opts {
			b.WriteString("    " + o.raw + "\n")
		}
	}
	r.CustomSnippet = server.String() + rest.String()
}

// Reconcile drops snippet entries that would duplicate zones or records the
// imported panel data renders; panel data wins. Call it before using
// CustomSnippet together with a MappedState.
func (r *SeedResult) Reconcile(m MappedState) {
	forward, zones, records := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, z := range m.ForwarderZones {
		forward[norm(z.Name)] = true
	}
	if len(m.ParentResolvers) > 0 {
		forward["."] = true
	}
	for _, w := range m.Whitelist {
		zones[norm(w.Domain)] = true
	}
	for _, z := range r.BloomfilterZones {
		zones[z.Zone] = true
	}
	for _, h := range m.Hosts {
		for _, n := range h.Names {
			records[fmt.Sprintf("%s/%t", norm(n), strings.Contains(h.IP, ":"))] = true
		}
	}
	removed := func(what string) {
		r.Warnings = append(r.Warnings, what+" kustom dibuang karena sudah diatur oleh data panel")
		r.StrippedModeled = append(r.StrippedModeled, what)
	}
	r.clauses = slices.DeleteFunc(r.clauses, func(c *clause) bool {
		if c.name == "forward-zone" && forward[clauseName(c)] {
			removed("forward-zone " + clauseName(c))
			return true
		}
		if c.name == "server" {
			c.opts = slices.DeleteFunc(c.opts, func(o option) bool {
				f := strings.Fields(norm(o.val))
				switch {
				case o.key == "local-zone" && len(f) > 0 && zones[f[0]]:
					removed("local-zone " + f[0])
					return true
				case o.key == "local-data" && len(f) > 2:
					rr := f[len(f)-2]
					if (rr == "a" || rr == "aaaa") && records[fmt.Sprintf("%s/%t", f[0], rr == "aaaa")] {
						removed("local-data " + f[0])
						return true
					}
				}
				return false
			})
		}
		return false
	})
	r.build()
}

// unmodeledNames lists the preserved directives without their values.
func (r SeedResult) unmodeledNames() []string {
	var out []string
	for _, c := range r.clauses {
		for _, o := range c.opts {
			name := o.key
			if c.name != "server" {
				name = c.name + "." + o.key
			}
			if !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// checkMemory estimates cache plus both bloomfilter bitfields against RAM.
// Only a fresh install fails; a box already running this config is warned.
func (r *SeedResult) checkMemory(mem MemoryInfo) error {
	if mem.TotalBytes == 0 {
		return nil
	}
	defaults := configstate.Defaults().Settings
	keys := []string{"cache_msg", "cache_rrset", "cache_key", "cache_neg"}
	if r.BloomfilterSupported {
		// Twice: the engine alternates two bitfields.
		keys = append(keys, "bloomfilter_size", "bloomfilter_size")
	}
	var need uint64
	for _, k := range keys {
		v := r.Settings[k]
		if v == "" {
			v = defaults[k]
		}
		n, _, err := render.BloomfilterMemoryBytes(v) // same memsize grammar
		if err != nil {
			return fmt.Errorf("ukuran %s tidak valid: %w", k, err)
		}
		need += n
	}
	percent := float64(need) / float64(mem.TotalBytes) * 100
	if percent < memWarnPercent {
		return nil
	}
	msg := fmt.Sprintf("Perkiraan memori cache dan bloomfilter %d MB (%.0f%% dari RAM)", need>>20, percent)
	if percent >= memFailPercent && r.Fresh && !mem.Force {
		return errors.New(msg + "; instalasi dibatalkan, gunakan --force untuk melanjutkan")
	}
	r.Warnings = append(r.Warnings, msg+"; periksa sebelum menerapkan")
	return nil
}

// baseline is the production profile for a box without unbound.conf. Only the
// parts the renderer does not provide end up in the snippet; cache and
// bloomfilter values come from the settings defaults.
func baseline(bloomfilter bool) ([]byte, error) {
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	defaults := configstate.Defaults().Settings
	var b strings.Builder
	b.WriteString("server:\n")
	for _, d := range []string{"msg-cache-size", "rrset-cache-size", "key-cache-size", "neg-cache-size", "infra-cache-numhosts",
		engine.DirectiveBloomSize, engine.DirectiveBloomInterval, engine.DirectiveBloomThreshold, engine.DirectiveBloomRateLimit} {
		if bloomfilter || !strings.HasPrefix(d, "bloomfilter-") {
			b.WriteString(d + ": " + defaults[settingDirectives[d]] + "\n")
		}
	}
	b.WriteString("cookie-secret: " + hex.EncodeToString(secret) + "\n")
	for _, z := range []struct {
		name, file string
		masters    []string
	}{{".", "hints", rootServers}, {"arpa", "arpa", rootServers},
		{"in-addr.arpa", "in-addr.arpa", icannServers}, {"ip6.arpa", "ip6.arpa", icannServers}} {
		fmt.Fprintf(&b, "auth-zone:\nname: %q\nfor-upstream: yes\nfor-downstream: no\nfallback-enabled: yes\nzonefile: %q\n", z.name, liveConfDir+"/run/"+z.file)
		for _, m := range z.masters {
			b.WriteString("master: " + m + "\n")
		}
	}
	return []byte(b.String()), nil
}

var (
	rootServers = []string{`"b.root-servers.net"`, `"c.root-servers.net"`, `"d.root-servers.net"`,
		`"f.root-servers.net"`, `"g.root-servers.net"`, `"k.root-servers.net"`}
	icannServers = []string{"193.0.9.1", "193.0.9.2", "2001:67c:e0::1", "2001:67c:e0::2"}
)
