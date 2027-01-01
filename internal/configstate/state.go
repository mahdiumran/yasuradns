package configstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

type LamanlabuhIP struct {
	ID      int64  `json:"id,omitempty"`
	IP      string `json:"ip"`
	Family  string `json:"family,omitempty"`
	Enabled bool   `json:"enabled"`
	Sort    int    `json:"sort,omitempty"`
}

type WhitelistEntry struct {
	ID        int64  `json:"id,omitempty"`
	Domain    string `json:"domain"`
	Note      string `json:"note,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type BlacklistEntry struct {
	ID        int64  `json:"id,omitempty"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Note      string `json:"note,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

type BlocklistSource struct {
	ID            int64  `json:"id,omitempty"`
	URL           string `json:"url"`
	Enabled       bool   `json:"enabled"`
	Sort          int    `json:"sort"`
	LastStatus    string `json:"last_status,omitempty"`
	LastCheckedAt string `json:"last_checked_at,omitempty"`
}

type Client struct {
	ID     int64  `json:"id,omitempty"`
	CIDR   string `json:"cidr"`
	Family string `json:"family,omitempty"`
	Note   string `json:"note,omitempty"`
}

type ForwarderZone struct {
	ID            int64    `json:"id,omitempty"`
	Name          string   `json:"name"`
	Upstreams     []string `json:"upstreams"`
	Note          string   `json:"note,omitempty"`
	UpstreamsJSON string   `json:"-"`
}

type ParentResolver struct {
	ID   int64  `json:"id,omitempty"`
	Addr string `json:"addr"`
	Sort int    `json:"sort"`
}

type HostEntry struct {
	ID     int64    `json:"id,omitempty"`
	IP     string   `json:"ip"`
	Family string   `json:"family,omitempty"`
	Names  []string `json:"names"`
	Note   string   `json:"note,omitempty"`
}

type BloomfilterZone struct {
	ID        int64  `json:"id,omitempty"`
	Zone      string `json:"zone"`
	Note      string `json:"note,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

type Fail2banWhitelist struct {
	ID        int64  `json:"id,omitempty"`
	CIDR      string `json:"cidr"`
	Note      string `json:"note,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

type State struct {
	Settings          map[string]string   `json:"settings"`
	Lamanlabuh        []LamanlabuhIP      `json:"lamanlabuh"`
	Whitelist         []WhitelistEntry    `json:"whitelist,omitempty"`
	Blacklist         []BlacklistEntry    `json:"blacklist,omitempty"`
	BlocklistSources  []BlocklistSource   `json:"blocklist_sources,omitempty"`
	Clients           []Client            `json:"clients,omitempty"`
	ForwarderZones    []ForwarderZone     `json:"forwarder_zones,omitempty"`
	ParentResolvers   []ParentResolver    `json:"parent_resolvers,omitempty"`
	Hosts             []HostEntry         `json:"hosts,omitempty"`
	BloomfilterZones  []BloomfilterZone   `json:"bloomfilter_zones,omitempty"`
	Fail2banWhitelist []Fail2banWhitelist `json:"fail2ban_whitelist,omitempty"`
}

func defaultSettingsMap() map[string]string {
	return map[string]string{
		"draft_revision":             "0",
		"applied_revision":           "0",
		"dnssec":                     "yes",
		"safesearch":                 "no",
		"do_ip6":                     "yes",
		"refuse_any":                 "no",
		"web_port":                   "40443",
		"ssh_port":                   "22",
		"tproxy_enabled":             "no",
		"extended_statistics":        "yes",
		"query_streaming_enabled":    "no",
		"val_permissive_mode":        "no",
		"local_root_zones":           "no",
		"bloomfilter_size":           "256m",
		"bloomfilter_interval":       "86400",
		"bloomfilter_threshold":      "200",
		"bloomfilter_ratelimit":      "1000",
		"fail2ban_ssh_enabled":       "no",
		"fail2ban_ssh_bantime":       "1h",
		"fail2ban_ssh_findtime":      "10m",
		"fail2ban_ssh_maxretry":      "5",
		"snmp_community":             "",
		"snmp_enabled":               "no",
		"smartdns_enabled":           "no",
		"smartdns_mode":              "domains",
		"smartdns_domains":           "",
		"smartdns_servers":           "1.1.1.1:53\n8.8.8.8:53",
		"smartdns_speed_check":       "ping,tcp:80,tcp:443",
		"smartdns_response_mode":     "first-ping",
		"smartdns_dualstack":         "no",
		"smartdns_prefetch":          "no",
		"smartdns_serve_expired":     "yes",
		"smartdns_cache_size":        "32768",
		"smartdns_max_ips":           "",
		"smartdns_ttl_min":           "",
		"smartdns_ttl_max":           "",
		"smartdns_ecs":               "",
		"smartdns_ttl_reply_max":     "",
		"smartdns_expired_ttl":       "",
		"smartdns_expired_reply_ttl": "",
		"smartdns_cache_persist":     "no",
		"smartdns_block_https":       "no",
		"smartdns_alias_from":        "",
		"smartdns_alias_to":          "",
		"smartdns_no_alias":          "",
		"smartdns_editor":            "form",
		"smartdns_config":            "",
		"cache_msg":                  "256m",
		"cache_rrset":                "640m",
		"cache_key":                  "256m",
		"cache_neg":                  "120m",
		"cache_infra":                "400000",
	}
}

// Defaults returns the fresh-install logical state.
func Defaults() State {
	return State{Settings: defaultSettingsMap()}
}

type dbQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func Load(ctx context.Context, db *sql.DB) (State, error) { return load(ctx, db) }

// LoadTx loads the draft state inside an existing transaction, avoiding a
// deadlock with single-connection SQLite when a draft mutation holds the
// write lock.
func LoadTx(ctx context.Context, tx *sql.Tx) (State, error) { return load(ctx, tx) }

func load(ctx context.Context, db dbQueryer) (State, error) {
	st := State{Settings: map[string]string{}}
	rows, err := db.QueryContext(ctx, `SELECT k, v FROM settings`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return st, err
		}
		st.Settings[k] = v
	}
	rows.Close()
	for k, v := range defaultSettingsMap() {
		if _, ok := st.Settings[k]; !ok {
			st.Settings[k] = v
		}
	}
	rows, err = db.QueryContext(ctx, `SELECT id, ip, family, enabled, sort FROM lamanlabuh_ips ORDER BY sort, id`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var x LamanlabuhIP
		var en int
		if err := rows.Scan(&x.ID, &x.IP, &x.Family, &en, &x.Sort); err != nil {
			rows.Close()
			return st, err
		}
		x.Enabled = en != 0
		st.Lamanlabuh = append(st.Lamanlabuh, x)
	}
	rows.Close()
	if err := loadExtras(ctx, db, &st); err != nil {
		return st, err
	}
	stableSort(&st)
	return st, nil
}

func loadExtras(ctx context.Context, db dbQueryer, st *State) error {
	rows, err := db.QueryContext(ctx, `SELECT id, domain, note, created_at, updated_at FROM whitelist_entries ORDER BY domain`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x WhitelistEntry
		if err := rows.Scan(&x.ID, &x.Domain, &x.Note, &x.CreatedAt, &x.UpdatedAt); err != nil {
			rows.Close()
			return err
		}
		st.Whitelist = append(st.Whitelist, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, kind, value, note, created_at FROM blacklist_local ORDER BY kind, value`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x BlacklistEntry
		if err := rows.Scan(&x.ID, &x.Kind, &x.Value, &x.Note, &x.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		st.Blacklist = append(st.Blacklist, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, url, enabled, sort, last_status, last_checked_at FROM blocklist_sources ORDER BY sort, id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x BlocklistSource
		var en int
		if err := rows.Scan(&x.ID, &x.URL, &en, &x.Sort, &x.LastStatus, &x.LastCheckedAt); err != nil {
			rows.Close()
			return err
		}
		x.Enabled = en != 0
		st.BlocklistSources = append(st.BlocklistSources, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, cidr, family, note FROM clients ORDER BY family, cidr`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x Client
		if err := rows.Scan(&x.ID, &x.CIDR, &x.Family, &x.Note); err != nil {
			rows.Close()
			return err
		}
		st.Clients = append(st.Clients, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, name, upstreams_json, note FROM forwarder_zones ORDER BY name`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x ForwarderZone
		if err := rows.Scan(&x.ID, &x.Name, &x.UpstreamsJSON, &x.Note); err != nil {
			rows.Close()
			return err
		}
		_ = json.Unmarshal([]byte(x.UpstreamsJSON), &x.Upstreams)
		if x.Upstreams == nil {
			x.Upstreams = []string{}
		}
		st.ForwarderZones = append(st.ForwarderZones, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, addr, sort FROM parent_resolvers ORDER BY sort, id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x ParentResolver
		if err := rows.Scan(&x.ID, &x.Addr, &x.Sort); err != nil {
			rows.Close()
			return err
		}
		st.ParentResolvers = append(st.ParentResolvers, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, ip, family, names_json, note FROM hosts_entries ORDER BY ip, id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x HostEntry
		var nj string
		if err := rows.Scan(&x.ID, &x.IP, &x.Family, &nj, &x.Note); err != nil {
			rows.Close()
			return err
		}
		_ = json.Unmarshal([]byte(nj), &x.Names)
		st.Hosts = append(st.Hosts, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, zone, note, created_at FROM bloomfilter_zones ORDER BY zone`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x BloomfilterZone
		if err := rows.Scan(&x.ID, &x.Zone, &x.Note, &x.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		st.BloomfilterZones = append(st.BloomfilterZones, x)
	}
	rows.Close()
	rows, err = db.QueryContext(ctx, `SELECT id, cidr, note, created_at FROM fail2ban_whitelist ORDER BY cidr`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var x Fail2banWhitelist
		if err := rows.Scan(&x.ID, &x.CIDR, &x.Note, &x.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		st.Fail2banWhitelist = append(st.Fail2banWhitelist, x)
	}
	rows.Close()
	return nil
}

func stableSort(st *State) {
	sort.SliceStable(st.Lamanlabuh, func(i, j int) bool {
		a, b := st.Lamanlabuh[i], st.Lamanlabuh[j]
		if a.Sort != b.Sort {
			return a.Sort < b.Sort
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.IP < b.IP
	})
	sort.SliceStable(st.Whitelist, func(i, j int) bool { return st.Whitelist[i].Domain < st.Whitelist[j].Domain })
	sort.SliceStable(st.Blacklist, func(i, j int) bool {
		if st.Blacklist[i].Kind != st.Blacklist[j].Kind {
			return st.Blacklist[i].Kind < st.Blacklist[j].Kind
		}
		return st.Blacklist[i].Value < st.Blacklist[j].Value
	})
	sort.SliceStable(st.Clients, func(i, j int) bool {
		if st.Clients[i].Family != st.Clients[j].Family {
			return st.Clients[i].Family < st.Clients[j].Family
		}
		return st.Clients[i].CIDR < st.Clients[j].CIDR
	})
	sort.SliceStable(st.ForwarderZones, func(i, j int) bool { return st.ForwarderZones[i].Name < st.ForwarderZones[j].Name })
	sort.SliceStable(st.ParentResolvers, func(i, j int) bool {
		if st.ParentResolvers[i].Sort != st.ParentResolvers[j].Sort {
			return st.ParentResolvers[i].Sort < st.ParentResolvers[j].Sort
		}
		if st.ParentResolvers[i].ID != st.ParentResolvers[j].ID {
			return st.ParentResolvers[i].ID < st.ParentResolvers[j].ID
		}
		return st.ParentResolvers[i].Addr < st.ParentResolvers[j].Addr
	})
	sort.SliceStable(st.Hosts, func(i, j int) bool {
		if st.Hosts[i].IP != st.Hosts[j].IP {
			return st.Hosts[i].IP < st.Hosts[j].IP
		}
		return st.Hosts[i].ID < st.Hosts[j].ID
	})
	sort.SliceStable(st.BloomfilterZones, func(i, j int) bool { return st.BloomfilterZones[i].Zone < st.BloomfilterZones[j].Zone })
	sort.SliceStable(st.Fail2banWhitelist, func(i, j int) bool { return st.Fail2banWhitelist[i].CIDR < st.Fail2banWhitelist[j].CIDR })
}

func Snapshot(ctx context.Context, db *sql.DB) (State, error) { return Load(ctx, db) }

func Restore(ctx context.Context, db *sql.DB, s State) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A snapshot older than a setting key lacks it; reset that key to its default
	// instead of leaving the current draft value behind.
	settings := defaultSettingsMap()
	for k, v := range s.Settings {
		settings[k] = v
	}
	for k, v := range settings {
		if k == "draft_revision" || k == "applied_revision" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v); err != nil {
			return err
		}
	}
	replacements := []struct {
		table string
		del   string
	}{
		{"lamanlabuh_ips", ""},
		{"whitelist_entries", ""}, {"blacklist_local", ""}, {"clients", ""},
		{"forwarder_zones", ""}, {"parent_resolvers", ""}, {"hosts_entries", ""},
		{"bloomfilter_zones", ""}, {"fail2ban_whitelist", ""}, {"blocklist_sources", ""},
	}
	for _, r := range replacements {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+r.table); err != nil {
			return err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for i, x := range s.Lamanlabuh {
		sortVal := x.Sort
		if sortVal == 0 {
			sortVal = i
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO lamanlabuh_ips(ip,family,enabled,sort) VALUES(?,?,?,?)`, x.IP, x.Family, boolInt(x.Enabled), sortVal); err != nil {
			return err
		}
	}
	for _, x := range s.Whitelist {
		ca := x.CreatedAt
		if ca == "" {
			ca = now
		}
		ua := x.UpdatedAt
		if ua == "" {
			ua = now
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO whitelist_entries(domain,note,created_at,updated_at) VALUES(?,?,?,?)`, x.Domain, x.Note, ca, ua); err != nil {
			return err
		}
	}
	for _, x := range s.Blacklist {
		ca := x.CreatedAt
		if ca == "" {
			ca = now
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO blacklist_local(kind,value,note,created_at) VALUES(?,?,?,?)`, x.Kind, x.Value, x.Note, ca); err != nil {
			return err
		}
	}
	for _, x := range s.BlocklistSources {
		if _, err := tx.ExecContext(ctx, `INSERT INTO blocklist_sources(url,enabled,sort,last_status,last_checked_at) VALUES(?,?,?,?,?)`, x.URL, boolInt(x.Enabled), x.Sort, x.LastStatus, x.LastCheckedAt); err != nil {
			return err
		}
	}
	for _, x := range s.Clients {
		if _, err := tx.ExecContext(ctx, `INSERT INTO clients(cidr,family,note) VALUES(?,?,?)`, x.CIDR, x.Family, x.Note); err != nil {
			return err
		}
	}
	for _, x := range s.ForwarderZones {
		up := x.UpstreamsJSON
		if up == "" {
			b, _ := json.Marshal(x.Upstreams)
			up = string(b)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO forwarder_zones(name,upstreams_json,note) VALUES(?,?,?)`, x.Name, up, x.Note); err != nil {
			return err
		}
	}
	for _, x := range s.ParentResolvers {
		if _, err := tx.ExecContext(ctx, `INSERT INTO parent_resolvers(addr,sort) VALUES(?,?)`, x.Addr, x.Sort); err != nil {
			return err
		}
	}
	for _, x := range s.Hosts {
		nj, _ := json.Marshal(x.Names)
		if _, err := tx.ExecContext(ctx, `INSERT INTO hosts_entries(ip,family,names_json,note) VALUES(?,?,?,?)`, x.IP, x.Family, string(nj), x.Note); err != nil {
			return err
		}
	}
	for _, x := range s.BloomfilterZones {
		ca := x.CreatedAt
		if ca == "" {
			ca = now
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO bloomfilter_zones(zone,note,created_at) VALUES(?,?,?)`, x.Zone, x.Note, ca); err != nil {
			return err
		}
	}
	for _, x := range s.Fail2banWhitelist {
		ca := x.CreatedAt
		if ca == "" {
			ca = now
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO fail2ban_whitelist(cidr,note,created_at) VALUES(?,?,?)`, x.CIDR, x.Note, ca); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

var _ = fmt.Sprintf
