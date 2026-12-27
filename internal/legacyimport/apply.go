package legacyimport

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"yasuradns/internal/audit"
	"yasuradns/internal/configstate"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
)

// import_reports.status values.
const (
	ReportScanned = "scanned"
	ReportApplied = "applied"
	keepScans     = 20
)

// unusablePassword is not a hash auth.Verify accepts, so an imported account
// cannot log in until a superuser resets it.
const unusablePassword = "!"

// ErrStaleDraft means the draft changed since the caller read it (HTTP 409).
var ErrStaleDraft = errors.New("stale_draft: data berubah, muat ulang")

// Plan is everything read from the legacy box, ready to become a draft.
type Plan struct {
	Report ScanReport
	Mapped MappedState // holds secrets; do not serialize
	Seed   SeedResult  // CustomSnippet may hold cookie-secret
}

// Collect runs scan, map and seed. It is read-only.
func Collect(ctx context.Context, opts ScanOptions, support engine.Support, mem MemoryInfo) (Plan, error) {
	var p Plan
	var err error
	if p.Report, err = Scan(ctx, opts); err != nil {
		return p, err
	}
	if p.Mapped, err = Map(p.Report, MapOptions{}); err != nil {
		return p, err
	}
	if p.Seed, err = SeedFromLiveConfig(ctx, opts.UnboundConf, support, mem); err != nil {
		return p, err
	}
	p.Seed.Reconcile(p.Mapped)
	return p, nil
}

// HostMemory reads total RAM; zero (check skipped) when unknown.
func HostMemory() MemoryInfo {
	b, _ := os.ReadFile("/proc/meminfo")
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			return MemoryInfo{TotalBytes: kb << 10}
		}
	}
	return MemoryInfo{}
}

// Summary is the secret-free view of a Plan, safe to persist and display.
type Summary struct {
	ScanReport                // Conflicts holds scan and mapping conflicts
	Counts     map[string]int `json:"counts"`
	Users      []UserSeed     `json:"users,omitempty"`
	Notes      []string       `json:"notes,omitempty"`
	Warnings   []string       `json:"warnings,omitempty"`
	Stripped   []string       `json:"stripped_modeled,omitempty"`
}

func (p Plan) Summary() Summary { return summarize(p.Report, p.Mapped, p.Seed) }

func summarize(report ScanReport, m MappedState, seed SeedResult) Summary {
	report.Conflicts = m.Conflicts
	report.Legacy = LegacyData{}
	return Summary{
		ScanReport: report,
		Counts: map[string]int{
			"whitelist": len(m.Whitelist), "blacklist": len(m.Blacklist), "blocklist_sources": len(m.BlocklistSources),
			"clients": len(m.Clients), "lamanlabuh": len(m.Lamanlabuh), "forwarder_zones": len(m.ForwarderZones),
			"parent_resolvers": len(m.ParentResolvers), "hosts": len(m.Hosts), "favorites": len(m.Favorites),
			"users": len(m.Users), "bloomfilter_zones": len(seed.BloomfilterZones),
		},
		Users: m.Users, Notes: m.Notes, Warnings: seed.Warnings, Stripped: seed.StrippedModeled,
	}
}

// SaveReport stores a summary in import_reports.
func SaveReport(ctx context.Context, db audit.Execer, status string, s Summary) (int64, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return 0, err
	}
	res, err := db.ExecContext(ctx, `INSERT INTO import_reports(ts, status, summary_json) VALUES(?,?,?)`,
		time.Now().UTC().Format(time.RFC3339Nano), status, string(raw))
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil || status != ReportScanned {
		return id, err
	}
	// Scans are previews: keep the newest few so repeated scans cannot grow the table.
	_, err = db.ExecContext(ctx, `DELETE FROM import_reports WHERE status=? AND id <= ?`, ReportScanned, id-keepScans)
	return id, err
}

// Imported reports whether an import already wrote the draft.
func Imported(ctx context.Context, db *sql.DB) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM import_reports WHERE status=?`, ReportApplied).Scan(&n)
	return n > 0, err
}

// TakeoverAllowed reports whether conf is byte-for-byte the hand-written
// unbound.conf an applied import was read from. A later hand edit needs a new import.
func TakeoverAllowed(ctx context.Context, db *sql.DB, conf []byte) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM import_reports WHERE status=? AND json_extract(summary_json,'$.unbound_sha256')=?`,
		ReportApplied, sha256Hex(conf)).Scan(&n)
	return n > 0, err
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ApplyOptions identifies the caller; a nil ExpectedRevision skips the check.
type ApplyOptions struct {
	ExpectedRevision *int64
	ActorID          int64
	IP               string
}

// ApplyToDraft merges the import into the draft in one transaction and bumps
// the draft revision once. Rows are keyed by their natural key, so a re-run
// adds nothing twice and keeps what the operator added. It never touches /etc
// or services.
func ApplyToDraft(ctx context.Context, db *sql.DB, report ScanReport, mapped MappedState, seed SeedResult, opts ApplyOptions) (int64, []string, error) {
	seed.Reconcile(mapped) // no-op when the caller already did
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()

	prev, err := configstate.LoadTx(ctx, tx)
	if err != nil {
		return 0, nil, err
	}
	if opts.ExpectedRevision != nil && prev.Settings["draft_revision"] != strconv.FormatInt(*opts.ExpectedRevision, 10) {
		return 0, nil, ErrStaleDraft
	}
	warnings := slices.Clone(seed.Warnings)

	var execErr error
	exec := func(q string, args ...any) int64 {
		if execErr != nil {
			return 0
		}
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			execErr = err
			return 0
		}
		n, _ := res.RowsAffected()
		return n
	}
	set := func(k, v string) {
		exec(`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	}

	// Precedence: defaults < live unbound.conf < legacy panel.
	for _, settings := range []NewSettings{seed.Settings, mapped.Settings} {
		for k, v := range settings {
			set(k, v)
		}
	}
	if seed.CustomSnippet != "" {
		set("panel_custom_conf", seed.CustomSnippet)
	}
	if seed.BloomfilterSupported {
		exec(`DELETE FROM settings WHERE k=?`, render.SettingBloomfilterSupported)
	} else {
		set(render.SettingBloomfilterSupported, "no")
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, x := range mapped.Whitelist {
		exec(`INSERT INTO whitelist_entries(domain,note,created_at,updated_at) VALUES(?,?,?,?) ON CONFLICT(domain) DO NOTHING`, x.Domain, x.Note, now, now)
	}
	for _, x := range mapped.Blacklist {
		exec(`INSERT INTO blacklist_local(kind,value,note,created_at) VALUES(?,?,?,?) ON CONFLICT(value) DO NOTHING`, x.Kind, x.Value, x.Note, now)
	}
	for _, x := range mapped.BlocklistSources {
		exec(`INSERT INTO blocklist_sources(url,enabled,sort) VALUES(?,?,?) ON CONFLICT(url) DO NOTHING`, x.URL, x.Enabled, x.Sort)
	}
	// Overlapping prefixes would break the nftables interval sets.
	var have []netip.Prefix
	for _, c := range prev.Clients {
		if p, err := netip.ParsePrefix(c.CIDR); err == nil {
			have = append(have, p)
		}
	}
	for _, x := range mapped.Clients {
		p, err := netip.ParsePrefix(x.CIDR)
		if err != nil {
			return 0, nil, fmt.Errorf("CIDR klien tidak valid: %w", err)
		}
		if i := slices.IndexFunc(have, p.Overlaps); i >= 0 {
			if have[i] != p {
				warnings = append(warnings, fmt.Sprintf("Klien %s tidak diimpor: tumpang tindih dengan %s di draft", p, have[i]))
			}
			continue
		}
		exec(`INSERT INTO clients(cidr,family,note) VALUES(?,?,?) ON CONFLICT(cidr) DO NOTHING`, x.CIDR, x.Family, x.Note)
	}
	if len(have) == 0 && len(mapped.Clients) == 0 {
		warnings = append(warnings, "Draft tidak memiliki CIDR klien: isi sebelum menerapkan ACL")
	}
	for _, x := range mapped.Lamanlabuh {
		exec(`INSERT INTO lamanlabuh_ips(ip,family,enabled,sort) VALUES(?,?,?,?) ON CONFLICT(ip) DO NOTHING`, x.IP, x.Family, x.Enabled, x.Sort)
	}
	for _, x := range mapped.ForwarderZones {
		up, err := json.Marshal(x.Upstreams)
		if err != nil {
			return 0, nil, err
		}
		exec(`INSERT INTO forwarder_zones(name,upstreams_json,note) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET upstreams_json=excluded.upstreams_json`, x.Name, string(up), x.Note)
	}
	for _, x := range mapped.ParentResolvers {
		exec(`INSERT INTO parent_resolvers(addr,sort) VALUES(?,?) ON CONFLICT(addr) DO NOTHING`, x.Addr, x.Sort)
	}
	// hosts_entries has no unique key: one row per IP, names merged.
	for _, x := range mapped.Hosts {
		i := slices.IndexFunc(prev.Hosts, func(h configstate.HostEntry) bool { return h.IP == x.IP })
		names := x.Names
		if i >= 0 {
			names = slices.Clone(prev.Hosts[i].Names)
			for _, n := range x.Names {
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
		}
		raw, err := json.Marshal(names)
		if err != nil {
			return 0, nil, err
		}
		if i >= 0 {
			exec(`UPDATE hosts_entries SET names_json=? WHERE id=?`, string(raw), prev.Hosts[i].ID)
		} else {
			exec(`INSERT INTO hosts_entries(ip,family,names_json,note) VALUES(?,?,?,?)`, x.IP, x.Family, string(raw), x.Note)
		}
	}
	for _, x := range mapped.Favorites {
		exec(`INSERT INTO inspector_favorites(domain,rrtype,sort) VALUES(?,?,?) ON CONFLICT(domain,rrtype) DO NOTHING`, x.Domain, x.RRType, x.Sort)
	}
	for _, x := range seed.BloomfilterZones {
		exec(`INSERT INTO bloomfilter_zones(zone,note,created_at) VALUES(?,?,?) ON CONFLICT(zone) DO NOTHING`, x.Zone, x.Note, now)
	}
	for _, u := range mapped.Users {
		added := exec(`INSERT INTO users(username,password_hash,role,disabled,created_at,updated_at) VALUES(?,?,?,1,?,?) ON CONFLICT(username) DO NOTHING`,
			u.Username, unusablePassword, u.Role, now, now)
		if execErr == nil && added == 0 {
			warnings = append(warnings, "Pengguna "+u.Username+" sudah ada: akun panel dipertahankan")
		} else {
			warnings = append(warnings, "Pengguna "+u.Username+" diimpor nonaktif: reset kata sandi lalu aktifkan")
		}
	}
	if execErr != nil {
		return 0, nil, fmt.Errorf("menulis draft: %w", execErr)
	}
	var superusers int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role='superuser' AND disabled=0`).Scan(&superusers); err != nil {
		return 0, nil, err
	}
	if superusers == 0 {
		warnings = append(warnings, "Belum ada superuser aktif: buat akun administrator sebelum cutover")
	}

	// Never leave a draft the renderer cannot turn into files.
	st, err := configstate.LoadTx(ctx, tx)
	if err != nil {
		return 0, nil, err
	}
	if _, err := render.Render(st, render.Paths{}); err != nil {
		return 0, nil, fmt.Errorf("hasil impor tidak dapat dirender: %w", err)
	}

	summary := summarize(report, mapped, seed)
	summary.Warnings = warnings
	reportID, err := SaveReport(ctx, tx, ReportApplied, summary)
	if err != nil {
		return 0, nil, err
	}
	rev, err := configstate.BumpDraftTx(ctx, tx)
	if err != nil {
		return 0, nil, err
	}
	if err := audit.Write(ctx, tx, audit.Entry{
		ActorID: opts.ActorID, IP: opts.IP, Action: "import.apply", Entity: "import_report",
		EntityID: strconv.FormatInt(reportID, 10), Summary: fmt.Sprintf("impor panel lama ke draft revisi %d", rev), Result: "ok",
	}); err != nil {
		return 0, nil, err
	}
	return rev, warnings, tx.Commit()
}
