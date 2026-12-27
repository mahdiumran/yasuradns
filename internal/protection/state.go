// Package protection owns whitelist and local blacklist domain handling:
// normalization, rendering, conflict detection and precedence verdicts.
package protection

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"yasuradns/internal/cdb"
	"yasuradns/internal/configstate"
)

type WhitelistEntry = configstate.WhitelistEntry
type BlacklistEntry = configstate.BlacklistEntry
type BlocklistSource = configstate.BlocklistSource

// State is the protection-related slice of the logical configuration.
type State struct {
	Whitelist []WhitelistEntry  `json:"whitelist"`
	Blacklist []BlacklistEntry  `json:"blacklist"`
	Sources   []BlocklistSource `json:"sources"`
}

// LoadState reads the protection state from the draft tables.
func LoadState(ctx context.Context, db *sql.DB) (State, error) {
	st, err := configstate.Load(ctx, db)
	if err != nil {
		return State{}, err
	}
	out := State{
		Whitelist: append([]WhitelistEntry(nil), st.Whitelist...),
		Blacklist: append([]BlacklistEntry(nil), st.Blacklist...),
		Sources:   append([]BlocklistSource(nil), st.BlocklistSources...),
	}
	if out.Whitelist == nil {
		out.Whitelist = []WhitelistEntry{}
	}
	if out.Blacklist == nil {
		out.Blacklist = []BlacklistEntry{}
	}
	if out.Sources == nil {
		out.Sources = []BlocklistSource{}
	}
	sortState(&out)
	return out, nil
}

// RestoreState replaces only the protection tables in the draft database.
func RestoreState(ctx context.Context, db *sql.DB, st State) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range []string{"whitelist_entries", "blacklist_local", "blocklist_sources"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table); err != nil {
			return err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, x := range st.Whitelist {
		ca, ua := x.CreatedAt, x.UpdatedAt
		if ca == "" {
			ca = now
		}
		if ua == "" {
			ua = ca
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO whitelist_entries(domain,note,created_at,updated_at) VALUES(?,?,?,?)`, x.Domain, x.Note, ca, ua); err != nil {
			return err
		}
	}
	for _, x := range st.Blacklist {
		ca := x.CreatedAt
		if ca == "" {
			ca = now
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO blacklist_local(kind,value,note,created_at) VALUES(?,?,?,?)`, x.Kind, x.Value, x.Note, ca); err != nil {
			return err
		}
	}
	for _, x := range st.Sources {
		en := 0
		if x.Enabled {
			en = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO blocklist_sources(url,enabled,sort,last_status,last_checked_at) VALUES(?,?,?,?,?)`, x.URL, en, x.Sort, x.LastStatus, x.LastCheckedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func sortState(st *State) {
	sort.SliceStable(st.Whitelist, func(i, j int) bool { return st.Whitelist[i].Domain < st.Whitelist[j].Domain })
	sort.SliceStable(st.Blacklist, func(i, j int) bool {
		if st.Blacklist[i].Kind != st.Blacklist[j].Kind {
			return st.Blacklist[i].Kind < st.Blacklist[j].Kind
		}
		return st.Blacklist[i].Value < st.Blacklist[j].Value
	})
	sort.SliceStable(st.Sources, func(i, j int) bool {
		if st.Sources[i].Sort != st.Sources[j].Sort {
			return st.Sources[i].Sort < st.Sources[j].Sort
		}
		return st.Sources[i].ID < st.Sources[j].ID
	})
}

// NormalizeDomain validates and normalizes a hostname/domain: lowercase,
// trimmed, single trailing dot removed, ASCII letter/digit/hyphen labels.
func NormalizeDomain(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(s))
	if strings.HasSuffix(d, ".") {
		d = strings.TrimSuffix(d, ".")
	}
	if d == "" {
		return "", errors.New("domain kosong")
	}
	if strings.ContainsAny(d, "*/\\ :?#@") {
		return "", fmt.Errorf("domain tidak valid: %q", s)
	}
	if len(d) > 253 {
		return "", fmt.Errorf("domain terlalu panjang: %q", s)
	}
	labels := strings.Split(d, ".")
	for _, lab := range labels {
		if lab == "" || len(lab) > 63 {
			return "", fmt.Errorf("label domain tidak valid: %q", s)
		}
		if lab[0] == '-' || lab[len(lab)-1] == '-' {
			return "", fmt.Errorf("label domain tidak valid: %q", s)
		}
		for i := 0; i < len(lab); i++ {
			c := lab[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("domain tidak valid: %q", s)
			}
		}
	}
	return d, nil
}

// NormalizeURLOrDomain parses either a bare domain or an http(s) URL. URLs
// preserve their path/query in value while host is reduced to the domain
// used for CDB matching.
func NormalizeURLOrDomain(s string) (kind, value, host string, err error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return "", "", "", errors.New("entri kosong")
	}
	if strings.Contains(raw, "://") {
		u, perr := url.Parse(raw)
		if perr != nil {
			return "", "", "", fmt.Errorf("URL tidak valid: %q", s)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", "", "", fmt.Errorf("skema URL harus http atau https: %q", s)
		}
		if u.User != nil {
			return "", "", "", fmt.Errorf("URL tidak boleh memuat kredensial: %q", s)
		}
		hn := u.Hostname()
		normHost, herr := NormalizeDomain(hn)
		if herr != nil {
			return "", "", "", fmt.Errorf("host URL tidak valid: %q", s)
		}
		port := u.Port()
		if port != "" {
			var p int
			if _, perr := fmt.Sscanf(port, "%d", &p); perr != nil || p < 1 || p > 65535 {
				return "", "", "", fmt.Errorf("port URL tidak valid: %q", s)
			}
		}
		u.Scheme = scheme
		if port != "" {
			u.Host = normHost + ":" + port
		} else {
			u.Host = normHost
		}
		return "url", u.String(), normHost, nil
	}
	if strings.ContainsAny(raw, "/?#@") {
		return "", "", "", fmt.Errorf("URL harus diawali http:// atau https://: %q", s)
	}
	d, derr := NormalizeDomain(raw)
	if derr != nil {
		return "", "", "", derr
	}
	return "domain", d, d, nil
}

// DomainMatches reports whether query equals entry or is a subdomain of it.
func DomainMatches(entry, query string) bool {
	e, err := NormalizeDomain(entry)
	if err != nil {
		return false
	}
	q, err := NormalizeDomain(query)
	if err != nil {
		return false
	}
	return q == e || strings.HasSuffix(q, "."+e)
}

// HostForEntry returns the domain used for CDB/local matching for a blacklist
// entry (URL entries reduce to their host).
func HostForEntry(e BlacklistEntry) string {
	if e.Kind == "url" {
		_, _, host, err := NormalizeURLOrDomain(e.Value)
		if err == nil {
			return host
		}
		return ""
	}
	d, err := NormalizeDomain(e.Value)
	if err != nil {
		return ""
	}
	return d
}

// ConflictsWithBlacklist returns the blacklist host matching a whitelist
// domain, if any (conflict badge data).
func ConflictsWithBlacklist(domain string, bl []BlacklistEntry) (string, bool) {
	for _, b := range bl {
		h := HostForEntry(b)
		if h == "" {
			continue
		}
		if DomainMatches(h, domain) || DomainMatches(domain, h) {
			return b.Value, true
		}
	}
	return "", false
}

type Verdict struct {
	Verdict          string   `json:"verdict"`
	Chain            []string `json:"chain"`
	Match            string   `json:"match,omitempty"`
	Whitelist        bool     `json:"whitelisted"`
	BlacklistedLocal bool     `json:"blacklisted_local"`
	BlacklistedCDB   bool     `json:"blacklisted_cdb"`
	CDBHit           string   `json:"cdb_hit,omitempty"`
	CDBError         error    `json:"-"`
}

// Precedence evaluates the effective verdict in the product order:
// whitelist > local blacklist > Komdigi CDB > allowed.
func Precedence(domain string, wl []WhitelistEntry, bl []BlacklistEntry, reader *cdb.Reader) Verdict {
	v := Verdict{Verdict: "allowed", Chain: []string{}}
	d, err := NormalizeDomain(domain)
	if err != nil {
		v.Chain = append(v.Chain, "domain tidak valid")
		return v
	}
	for _, w := range wl {
		if DomainMatches(w.Domain, d) {
			v.Whitelist = true
			v.Verdict = "whitelisted"
			v.Match = w.Domain
			v.Chain = append(v.Chain, "whitelist cocok: "+w.Domain+" (menang atas blacklist/CDB)")
			return v
		}
	}
	for _, b := range bl {
		h := HostForEntry(b)
		if h == "" {
			continue
		}
		if DomainMatches(h, d) {
			v.BlacklistedLocal = true
			v.Verdict = "blacklisted_local"
			v.Match = b.Value
			v.Chain = append(v.Chain, "tidak ada whitelist", "blacklist lokal cocok: "+b.Value)
			return v
		}
	}
	if reader != nil {
		match, _, ok, rerr := reader.LookupDomain(d)
		if rerr != nil {
			v.CDBError = rerr
		} else if ok {
			v.BlacklistedCDB = true
			v.CDBHit = match
			v.Verdict = "blacklisted_cdb"
			v.Match = match
			v.Chain = append(v.Chain, "tidak ada whitelist", "tidak ada blacklist lokal", "CDB Komdigi cocok: "+match)
			return v
		}
	}
	v.Chain = append(v.Chain, "tidak ada whitelist", "tidak ada blacklist lokal", "tidak ada di CDB Komdigi")
	return v
}
