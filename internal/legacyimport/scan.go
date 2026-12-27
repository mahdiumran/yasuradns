// Package legacyimport reads the legacy PHP panel and the live
// Unbound configuration and maps them onto the yasuradns logical state.
//
// Everything here is read-only: legacy files are only ever opened O_RDONLY.
package legacyimport

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	_ "modernc.org/sqlite"

	"yasuradns/internal/configstate"
	"yasuradns/internal/engine"
	"yasuradns/internal/protection"
	"yasuradns/internal/render"
)

const (
	StatusImported = "imported"
	StatusPartial  = "partial"
	StatusSkipped  = "skipped"
	StatusInvalid  = "invalid"

	maxFileSize = 4 << 20
	maxDBSize   = 64 << 20
)

// ScanOptions locates the legacy installation. Empty paths are not scanned.
type ScanOptions struct {
	LegacyRoot  string // legacy webroot
	AuthDB      string // legacy auth.db; .htpasswd is read only if this does not exist
	UnboundConf string // live unbound.conf; db/sources.txt is read next to it
}

// DefaultScanOptions returns the paths used by the legacy installer.
func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		LegacyRoot:  "/var/www/manage",
		AuthDB:      "/var/lib/trustng-auth/auth.db",
		UnboundConf: "/etc/unbound/unbound.conf",
	}
}

// ScanReport is safe to persist and show: it holds no secrets. The parsed data
// (which includes the SNMP community) is deliberately not serialized.
type ScanReport struct {
	Version   int          `json:"version"`
	Files     []FileReport `json:"files"`
	Conflicts []Conflict   `json:"conflicts,omitempty"`
	Unmodeled []string     `json:"unmodeled,omitempty"` // unbound.conf directive names kept in the custom snippet
	Detected  bool         `json:"detected"`
	// UnboundSHA256 pins the exact unbound.conf an applied import may replace.
	UnboundSHA256 string     `json:"unbound_sha256,omitempty"`
	Legacy        LegacyData `json:"-"`
}

type FileReport struct {
	Path    string      `json:"path"`
	Kind    string      `json:"kind"`
	Status  string      `json:"status"`
	Count   int         `json:"count"`
	Skipped []LineIssue `json:"skipped,omitempty"`
	Message string      `json:"message,omitempty"`
}

type LineIssue struct {
	Line   int    `json:"line"`
	Value  string `json:"value,omitempty"` // empty for anything that may be sensitive
	Reason string `json:"reason"`
}

type Conflict struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// LegacyData holds the validated entries read from the legacy files.
type LegacyData struct {
	Whitelist   []Item
	Blacklist   []Item // Kind is "domain" or "url"
	Clients     []Item // v4 and v6 CIDRs
	Lamanlabuh  []Item // in lp1..lp6 order
	Forwarders  []LegacyForwarder
	Resolvers   []Item
	Hosts       []LegacyHost
	Sources     []Item
	Favorites   []Item
	Options     LegacyOptions
	AuthDBFound bool
	AuthUsers   []LegacyUser
	Htpasswd    []HtpasswdUser
}

type Item struct {
	Value string
	Kind  string
	From  string // "file:line"
}

type LegacyForwarder struct {
	Zone      string
	Upstreams []string
	From      string
}

type LegacyHost struct {
	IP, Name, From string
}

// LegacyOptions are the raw flag files; nil means the file does not exist.
type LegacyOptions struct {
	SafeSearch, TProxy, DNSSEC, SNMPEnabled, IP6, SNMPCommunity, SSLPort, SSHPort *string
}

// openRegular reads a regular file opened read-only, never following a final symlink.
func openRegular(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, errors.New("symlink tidak diikuti")
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("bukan file biasa")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file melebihi batas %d byte", limit)
	}
	return b, nil
}

type scanner struct{ r *ScanReport }

// add appends a file report and returns its index (the slice may move).
func (s scanner) add(f FileReport) int {
	s.r.Files = append(s.r.Files, f)
	return len(s.r.Files) - 1
}

// read loads one file and appends its report; ok is false when it cannot be read.
func (s scanner) read(path, kind string) (string, *FileReport, bool) {
	i := s.add(FileReport{Path: path, Kind: kind, Status: StatusImported})
	f := &s.r.Files[i]
	b, err := openRegular(path, maxFileSize)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		f.Status, f.Message = StatusSkipped, "tidak ditemukan"
	case errors.Is(err, fs.ErrPermission):
		f.Status, f.Message = StatusInvalid, "tidak ada izin baca"
	case err != nil:
		f.Status, f.Message = StatusInvalid, err.Error()
	case strings.TrimSpace(string(b)) == "":
		f.Status, f.Message = StatusSkipped, "kosong"
		return "", f, true
	default:
		return strings.TrimPrefix(string(b), "\ufeff"), f, true
	}
	return "", f, false
}

// lines parses a one-entry-per-line file. parse returns an error to reject a line.
func (s scanner) lines(path, kind string, showValue bool, parse func(line, from string) error) {
	body, f, ok := s.read(path, kind)
	if !ok || body == "" {
		return
	}
	for i, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if err := parse(l, fmt.Sprintf("%s:%d", filepath.Base(path), i+1)); err != nil {
			issue := LineIssue{Line: i + 1, Reason: err.Error()}
			if showValue {
				issue.Value = truncate(l)
			} else {
				issue.Reason = "entri tidak valid"
			}
			f.Skipped = append(f.Skipped, issue)
			continue
		}
		f.Count++
	}
	finish(f)
}

func finish(f *FileReport) {
	switch {
	case len(f.Skipped) > 0 && f.Count > 0:
		f.Status = StatusPartial
	case len(f.Skipped) > 0:
		f.Status = StatusInvalid
	case f.Count == 0:
		f.Status = StatusSkipped
	}
}

func truncate(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// Scan reads the legacy installation. A missing LegacyRoot is not an error.
func Scan(ctx context.Context, opts ScanOptions) (ScanReport, error) {
	r := ScanReport{Version: 1}
	if fi, err := os.Stat(opts.LegacyRoot); errors.Is(err, fs.ErrNotExist) || err == nil && !fi.IsDir() {
		return r, nil
	} else if err != nil {
		return r, fmt.Errorf("membaca direktori panel lama: %w", err)
	}
	r.Detected = true
	s := scanner{&r}
	d := &r.Legacy
	at := func(name string) string { return filepath.Join(opts.LegacyRoot, name) }

	s.lines(at("whitelist.db"), "whitelist", true, func(l, from string) error {
		v, err := protection.NormalizeDomain(l)
		if err == nil {
			d.Whitelist = append(d.Whitelist, Item{Value: v, From: from})
		}
		return err
	})
	s.lines(at("blacklist.local.db"), "blacklist", true, func(l, from string) error {
		kind, v, _, err := protection.NormalizeURLOrDomain(l)
		if err == nil {
			d.Blacklist = append(d.Blacklist, Item{Value: v, Kind: kind, From: from})
		}
		return err
	})
	for _, name := range []string{"clients.ip", "clients6.ip"} {
		s.lines(at(name), "clients", true, func(l, from string) error {
			p, err := netip.ParsePrefix(l)
			if err != nil {
				return errors.New("CIDR tidak valid")
			}
			d.Clients = append(d.Clients, Item{Value: p.Masked().String(), From: from})
			return nil
		})
	}
	for i := 1; i <= 6; i++ {
		s.lines(at(fmt.Sprintf("lp%d.ip", i)), "lamanlabuh", true, func(l, from string) error {
			ip := net.ParseIP(l)
			if ip == nil {
				return errors.New("alamat IP tidak valid")
			}
			d.Lamanlabuh = append(d.Lamanlabuh, Item{Value: ip.String(), From: from})
			return nil
		})
	}
	s.lines(at("forwarder.data"), "forwarder", true, func(l, from string) error {
		parts := strings.Split(l, ",")
		zone, err := protection.NormalizeDomain(parts[0])
		if err != nil {
			return errors.New("zona forwarder tidak valid")
		}
		fw := LegacyForwarder{Zone: zone, From: from}
		for _, u := range parts[1:] {
			if u = strings.TrimSpace(u); u == "" {
				continue
			}
			u, err := upstream(u)
			if err != nil {
				return err
			}
			fw.Upstreams = append(fw.Upstreams, u)
		}
		if len(fw.Upstreams) == 0 {
			return errors.New("forwarder tanpa upstream")
		}
		d.Forwarders = append(d.Forwarders, fw)
		return nil
	})
	if body, f, ok := s.read(at("resolver.data"), "resolver"); ok && body != "" {
		for i, v := range strings.Split(strings.TrimSpace(body), ",") {
			if v = strings.TrimSpace(v); v == "" {
				continue
			}
			u, err := upstream(v)
			if err != nil {
				f.Skipped = append(f.Skipped, LineIssue{Line: 1, Value: truncate(v), Reason: err.Error()})
				continue
			}
			d.Resolvers = append(d.Resolvers, Item{Value: u, From: fmt.Sprintf("resolver.data:%d", i+1)})
			f.Count++
		}
		finish(f)
	}
	for _, name := range []string{"hosts.data", "hosts6.data"} {
		s.lines(at(name), "hosts", true, func(l, from string) error {
			p := strings.Fields(l)
			if len(p) < 2 {
				return errors.New("format harus: IP nama")
			}
			ip, err := netip.ParseAddr(p[0])
			if err != nil || ip.Zone() != "" {
				return errors.New("alamat IP tidak valid")
			}
			// Legacy sethosts.sh only ever used the first name.
			n, err := protection.NormalizeDomain(p[1])
			if err != nil {
				return err
			}
			d.Hosts = append(d.Hosts, LegacyHost{IP: ip.String(), Name: n, From: from})
			return nil
		})
	}
	for i := 0; i <= 9; i++ {
		s.lines(at(fmt.Sprintf("d%d.dig", i)), "favorites", true, func(l, from string) error {
			v, err := protection.NormalizeDomain(l)
			if err == nil {
				d.Favorites = append(d.Favorites, Item{Value: v, From: from})
			}
			return err
		})
	}
	if opts.UnboundConf != "" {
		s.lines(filepath.Join(filepath.Dir(opts.UnboundConf), "db", "sources.txt"), "blocklist_sources", false, func(l, from string) error {
			u, err := url.Parse(l)
			if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
				return errors.New("URL sumber tidak valid")
			}
			d.Sources = append(d.Sources, Item{Value: l, From: from})
			return nil
		})
	}

	o := &d.Options
	for _, x := range []struct {
		name string
		dst  **string
	}{
		{"setsafesearch", &o.SafeSearch}, {"settproxy", &o.TProxy}, {"setdnssec", &o.DNSSEC},
		{"setsnmpd", &o.SNMPEnabled}, {"setip6", &o.IP6}, {"snmpd.community", &o.SNMPCommunity},
		{"ssl.port", &o.SSLPort}, {"ssh.port", &o.SSHPort},
	} {
		body, f, ok := s.read(at(x.name), "options")
		if !ok {
			continue
		}
		v := strings.TrimSpace(body)
		*x.dst = &v
		// An empty flag file is meaningful (option off / default).
		f.Status, f.Count, f.Message = StatusImported, 1, ""
	}

	for _, n := range []string{"ipaddr.data", "ip6addr.data", "ipalias.data", "ipalias6.data"} {
		if _, err := os.Lstat(at(n)); err == nil {
			s.add(FileReport{Path: at(n), Kind: "network", Status: StatusSkipped,
				Message: "pengaturan jaringan sistem tidak diimpor"})
		}
	}

	s.users(ctx, opts)
	if opts.UnboundConf != "" {
		s.unbound(ctx, opts.UnboundConf)
	}
	return r, ctx.Err()
}

// upstream validates one forward address with the renderer's own rules and
// returns the spelling the renderer would write (ip or ip@port).
func upstream(raw string) (string, error) {
	out, err := render.RenderResolvers([]configstate.ParentResolver{{Addr: raw}})
	if err != nil || strings.HasPrefix(strings.ToLower(raw), "tls://") {
		return "", errors.New("alamat upstream tidak valid")
	}
	_, rest, _ := strings.Cut(string(out), `forward-addr: "`)
	addr, _, _ := strings.Cut(rest, `"`)
	return addr, nil
}

func (s scanner) htpasswd(path string) ([]HtpasswdUser, *FileReport) {
	body, f, ok := s.read(path, "users")
	if !ok || body == "" {
		return nil, f
	}
	var users []HtpasswdUser
	for i, l := range strings.Split(body, "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		name, hash, found := strings.Cut(l, ":")
		if !found || name == "" || hash == "" {
			f.Skipped = append(f.Skipped, LineIssue{Line: i + 1, Reason: "format harus: pengguna:hash"})
			continue
		}
		users = append(users, HtpasswdUser{Username: name})
	}
	f.Count = len(users)
	finish(f)
	return users, f
}

func (s scanner) users(ctx context.Context, opts ScanOptions) {
	d := &s.r.Legacy
	htpasswd := filepath.Join(opts.LegacyRoot, ".htpasswd")
	i := s.add(FileReport{Path: opts.AuthDB, Kind: "users", Status: StatusSkipped, Message: "tidak ditemukan"})
	if opts.AuthDB != "" {
		if _, err := os.Lstat(opts.AuthDB); !errors.Is(err, fs.ErrNotExist) {
			d.AuthDBFound = true
		}
	}
	if !d.AuthDBFound {
		d.Htpasswd, _ = s.htpasswd(htpasswd)
		return
	}
	users, err := readAuthDB(ctx, opts.AuthDB)
	if err != nil {
		// Never fall back: .htpasswd may be stale once auth.db exists.
		s.r.Files[i].Status = StatusInvalid
		s.r.Files[i].Message = "auth.db tidak dapat dibaca; .htpasswd tidak dipakai: " + err.Error()
		return
	}
	d.AuthUsers = users
	s.r.Files[i] = FileReport{Path: opts.AuthDB, Kind: "users", Status: StatusImported, Count: len(users),
		Message: "hanya nama pengguna dan peran; password tidak diimpor"}

	if _, err := os.Lstat(htpasswd); err != nil {
		return
	}
	old, f := s.htpasswd(htpasswd)
	var only []string
	for _, h := range old {
		if !slices.ContainsFunc(users, func(u LegacyUser) bool { return u.Username == h.Username }) {
			only = append(only, h.Username)
		}
	}
	f.Status, f.Count, f.Message = StatusSkipped, 0, "diabaikan karena auth.db ada (kemungkinan basi)"
	if len(only) > 0 {
		f.Message += "; pengguna yang hanya ada di file ini: " + strings.Join(only, ", ")
	}
}

// readAuthDB queries a private copy of the database (and its WAL), so SQLite
// cannot create -wal/-shm/journal files next to the original and uncheckpointed
// rows are still seen. Password hashes are never selected.
func readAuthDB(ctx context.Context, path string) ([]LegacyUser, error) {
	tmp, err := os.MkdirTemp("", "yasuradns-authdb-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	copyPath := filepath.Join(tmp, "auth.db")
	for _, suffix := range []string{"", "-wal"} {
		b, err := openRegular(path+suffix, maxDBSize)
		if suffix != "" && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(copyPath+suffix, b, 0o600); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: copyPath}).EscapedPath())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var hasRole int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('users') WHERE name='role'`).Scan(&hasRole); err != nil {
		return nil, err
	}
	role := "''"
	if hasRole > 0 {
		role = "COALESCE(role,'')"
	}
	rows, err := db.QueryContext(ctx, `SELECT username, `+role+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LegacyUser{}
	for rows.Next() {
		var u LegacyUser
		if err := rows.Scan(&u.Username, &u.Role); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// unbound lists which live directives will end up in the custom snippet.
func (s scanner) unbound(ctx context.Context, path string) {
	f := FileReport{Path: path, Kind: "unbound", Status: StatusImported}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		f.Status, f.Message = StatusSkipped, "tidak ditemukan"
	} else if seed, err := SeedFromLiveConfig(ctx, path, engine.Support{Bloomfilter: true}, MemoryInfo{}); err != nil {
		f.Status, f.Message = StatusInvalid, err.Error()
	} else {
		if b, err := os.ReadFile(path); err == nil {
			s.r.UnboundSHA256 = sha256Hex(b)
		}
		s.r.Unmodeled = seed.unmodeledNames()
		f.Count = len(seed.StrippedModeled) + len(s.r.Unmodeled)
	}
	s.add(f)
}
