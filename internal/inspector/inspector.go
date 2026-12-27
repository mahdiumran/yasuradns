// Package inspector performs isolated DNS queries against the local Unbound
// resolver and explains how configured protection data relates to the query.
package inspector

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
	"yasuradns/internal/cdb"
	"yasuradns/internal/configstate"
	"yasuradns/internal/protection"
)

const DefaultServer = "127.0.0.1:53"
const defaultTimeout = 3 * time.Second

var defaultTypes = []string{"A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "SRV", "ANY"}

type Answer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   string `json:"ttl"`
	Value string `json:"value"`
}
type QueryResult struct {
	Domain    string   `json:"domain"`
	Type      string   `json:"type"`
	RCode     string   `json:"rcode"`
	RCodeNum  int      `json:"rcode_num"`
	Answers   []Answer `json:"answers"`
	ElapsedMS int64    `json:"elapsed_ms"`
	Verdict   string   `json:"verdict"`
	Error     string   `json:"error,omitempty"`
}
type Context struct {
	Whitelist   []configstate.WhitelistEntry
	Blacklist   []configstate.BlacklistEntry
	Hosts       []configstate.HostEntry
	Forwarders  []configstate.ForwarderZone
	SinkholeIPs []string
	CDB         *cdb.Reader
	CDBErr      error
}
type Exchanger func(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, time.Duration, error)

func DefaultExchanger(c *dns.Client) Exchanger {
	if c == nil {
		c = &dns.Client{Net: "udp", Timeout: defaultTimeout}
	}
	return func(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
		return c.ExchangeContext(ctx, msg, server)
	}
}

type ContextSummary struct {
	WhitelistMatched   bool     `json:"whitelist_matched"`
	WhitelistEntry     string   `json:"whitelist_entry,omitempty"`
	BlacklistMatched   bool     `json:"blacklist_matched"`
	BlacklistEntry     string   `json:"blacklist_entry,omitempty"`
	CDBAvailable       bool     `json:"cdb_available"`
	CDBHit             bool     `json:"cdb_hit"`
	CDBMatch           string   `json:"cdb_match,omitempty"`
	CDBError           string   `json:"cdb_error,omitempty"`
	LocalDataMatched   bool     `json:"local_data_matched"`
	LocalDataIP        string   `json:"local_data_ip,omitempty"`
	LocalDataNames     []string `json:"local_data_names"`
	ForwarderMatched   bool     `json:"forwarder_matched"`
	ForwarderZone      string   `json:"forwarder_zone,omitempty"`
	ForwarderUpstreams []string `json:"forwarder_upstreams"`
	SinkholeIPs        []string `json:"sinkhole_ips"`
	Recursion          string   `json:"recursion"`
}
type Inspection struct {
	Domain      string         `json:"domain"`
	Results     []QueryResult  `json:"results"`
	Explanation []string       `json:"explanation"`
	Verdict     string         `json:"verdict"`
	Context     ContextSummary `json:"context"`
}

func Inspect(ctx context.Context, domain string, types []string, sc Context, ex Exchanger, timeout time.Duration) (Inspection, error) {
	d, err := protection.NormalizeDomain(domain)
	if err != nil {
		return Inspection{}, err
	}
	if len(types) == 0 {
		types = append([]string(nil), defaultTypes...)
	}
	if len(types) > 12 {
		return Inspection{}, fmt.Errorf("maksimal 12 tipe DNS")
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if ex == nil {
		ex = DefaultExchanger(nil)
	}
	normTypes := make([]string, 0, len(types))
	seen := map[string]bool{}
	for _, typ := range types {
		typ = strings.ToUpper(strings.TrimSpace(typ))
		if _, ok := dns.StringToType[typ]; !ok {
			return Inspection{}, fmt.Errorf("tipe DNS tidak dikenal: %q", typ)
		}
		if !seen[typ] {
			seen[typ] = true
			normTypes = append(normTypes, typ)
		}
	}
	if len(normTypes) == 0 {
		return Inspection{}, fmt.Errorf("minimal satu tipe DNS diperlukan")
	}
	out := Inspection{Domain: d, Results: []QueryResult{}, Explanation: []string{fmt.Sprintf("Domain dinormalisasi menjadi %s.", d)}, Context: explainContext(d, sc)}
	for _, typ := range normTypes {
		q := queryOne(ctx, d, typ, sc, ex, timeout)
		out.Results = append(out.Results, q)
	}
	out.Verdict = aggregate(out.Results)
	s := out.Context
	if s.WhitelistMatched {
		out.Explanation = append(out.Explanation, "Whitelist cocok (subtree suffix): "+s.WhitelistEntry+"; whitelist mengungguli blacklist lokal dan CDB.")
	} else {
		out.Explanation = append(out.Explanation, "Tidak ada whitelist yang cocok (pencocokan domain/subdomain).")
	}
	if s.BlacklistMatched {
		out.Explanation = append(out.Explanation, "Blacklist lokal cocok: "+s.BlacklistEntry+".")
	} else {
		out.Explanation = append(out.Explanation, "Tidak ada blacklist lokal yang cocok.")
	}
	switch {
	case s.CDBError != "":
		out.Explanation = append(out.Explanation, "Lookup CDB gagal: "+s.CDBError+".")
	case !s.CDBAvailable:
		out.Explanation = append(out.Explanation, "CDB tidak tersedia.")
	case s.CDBHit:
		out.Explanation = append(out.Explanation, "CDB Komdigi cocok: "+s.CDBMatch+".")
	default:
		out.Explanation = append(out.Explanation, "Tidak ada kecocokan di CDB Komdigi.")
	}
	if s.LocalDataMatched {
		out.Explanation = append(out.Explanation, fmt.Sprintf("Local-data hosts cocok: %s (%s).", strings.Join(s.LocalDataNames, ", "), s.LocalDataIP))
	} else {
		out.Explanation = append(out.Explanation, "Tidak ada local-data hosts yang cocok.")
	}
	if s.ForwarderMatched {
		out.Explanation = append(out.Explanation, "Forwarder zone cocok: "+s.ForwarderZone+" → "+strings.Join(s.ForwarderUpstreams, ", ")+".")
	} else {
		out.Explanation = append(out.Explanation, "Tidak ada forwarder zone yang cocok.")
	}
	out.Explanation = append(out.Explanation, "Precedence efektif: whitelist > blacklist lokal > CDB Komdigi > local-data/forwarder > recursion.", "Query dikirim ke resolver lokal yang dikonfigurasi melalui 127.0.0.1:53; jalur recursion resolver: "+s.Recursion+".")
	if out.Verdict == "blocked" {
		out.Explanation = append(out.Explanation, "Jawaban resolver mengandung indikator sinkhole/BLOCKED; hasil diklasifikasikan blocked.")
	}
	return out, nil
}

func queryOne(parent context.Context, domain, typ string, sc Context, ex Exchanger, timeout time.Duration) QueryResult {
	q := QueryResult{Domain: domain, Type: typ, Answers: []Answer{}, RCode: "SERVFAIL", RCodeNum: dns.RcodeServerFailure}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.StringToType[typ])
	start := time.Now()
	resp, elapsed, err := ex(ctx, m, DefaultServer)
	if elapsed <= 0 {
		elapsed = time.Since(start)
	}
	q.ElapsedMS = elapsed.Milliseconds()
	if err != nil {
		q.Error = err.Error()
		q.Verdict = "servfail"
		return q
	}
	if resp == nil {
		q.Error = "resolver returned no response"
		q.Verdict = "servfail"
		return q
	}
	q.RCodeNum = resp.Rcode
	if s, ok := dns.RcodeToString[resp.Rcode]; ok {
		q.RCode = s
	} else {
		q.RCode = fmt.Sprintf("RCODE%d", resp.Rcode)
	}
	blocked := false
	for _, rr := range resp.Answer {
		a := answerFromRR(rr)
		q.Answers = append(q.Answers, a)
		if blockedRR(rr, sc.SinkholeIPs) {
			blocked = true
		}
	}
	switch {
	case resp.Rcode == dns.RcodeServerFailure:
		q.Verdict = "servfail"
	case resp.Rcode == dns.RcodeNameError:
		q.Verdict = "nxdomain"
	case blocked:
		q.Verdict = "blocked"
	case len(q.Answers) > 0:
		if matchingWhitelist(domain, sc.Whitelist) != "" {
			q.Verdict = "whitelisted"
		} else {
			q.Verdict = "resolved"
		}
	default:
		q.Verdict = "noanswer"
	}
	return q
}
func answerFromRR(rr dns.RR) Answer {
	h := rr.Header()
	a := Answer{Name: strings.TrimSuffix(h.Name, "."), Type: dns.TypeToString[h.Rrtype], TTL: fmt.Sprint(h.Ttl)}
	switch x := rr.(type) {
	case *dns.A:
		a.Value = x.A.String()
	case *dns.AAAA:
		a.Value = x.AAAA.String()
	case *dns.CNAME:
		a.Value = x.Target
	case *dns.MX:
		a.Value = fmt.Sprintf("%d %s", x.Preference, x.Mx)
	case *dns.TXT:
		a.Value = strings.Join(x.Txt, " ")
	case *dns.HINFO:
		a.Value = x.Cpu + " " + x.Os
	case *dns.NS:
		a.Value = x.Ns
	case *dns.SOA:
		a.Value = fmt.Sprintf("%s %s", x.Ns, x.Mbox)
	case *dns.SRV:
		a.Value = fmt.Sprintf("%d %d %d %s", x.Priority, x.Weight, x.Port, x.Target)
	default:
		a.Value = rr.String()
	}
	return a
}
func blockedRR(rr dns.RR, ips []string) bool {
	switch x := rr.(type) {
	case *dns.A:
		return sinkhole(x.A.String(), ips)
	case *dns.AAAA:
		return sinkhole(x.AAAA.String(), ips)
	case *dns.TXT:
		return strings.Contains(strings.ToUpper(strings.Join(x.Txt, " ")), "BLOCKED")
	case *dns.HINFO:
		return strings.Contains(strings.ToUpper(x.Cpu+" "+x.Os), "BLOCKED")
	case *dns.CNAME:
		return strings.EqualFold(strings.TrimSuffix(x.Target, "."), "blacklist")
	}
	return false
}
func sinkhole(s string, ips []string) bool {
	a, e := netip.ParseAddr(s)
	if e != nil {
		return false
	}
	for _, x := range ips {
		b, err := netip.ParseAddr(strings.TrimSpace(x))
		if err == nil && a == b {
			return true
		}
	}
	return false
}
func matchingWhitelist(d string, entries []configstate.WhitelistEntry) string {
	for _, e := range entries {
		if protection.DomainMatches(e.Domain, d) {
			return e.Domain
		}
	}
	return ""
}
func aggregate(rs []QueryResult) string {
	blocked, white, resolved, nxdomain, allFail := false, false, false, false, len(rs) > 0
	for _, r := range rs {
		blocked = blocked || r.Verdict == "blocked"
		white = white || r.Verdict == "whitelisted"
		resolved = resolved || r.Verdict == "resolved"
		nxdomain = nxdomain || r.Verdict == "nxdomain"
		allFail = allFail && r.Verdict == "servfail"
	}
	switch {
	case blocked:
		return "blocked"
	case white:
		return "whitelisted"
	case resolved:
		return "resolved"
	case allFail:
		return "servfail"
	case nxdomain:
		return "nxdomain"
	default:
		return "noanswer"
	}
}

func explainContext(d string, sc Context) ContextSummary {
	s := ContextSummary{LocalDataNames: []string{}, ForwarderUpstreams: []string{}, SinkholeIPs: append([]string{}, sc.SinkholeIPs...), Recursion: "configured resolver"}
	if m := matchingWhitelist(d, sc.Whitelist); m != "" {
		s.WhitelistMatched = true
		s.WhitelistEntry = m
	}
	for _, b := range sc.Blacklist {
		h := protection.HostForEntry(b)
		if h != "" && protection.DomainMatches(h, d) {
			s.BlacklistMatched = true
			s.BlacklistEntry = b.Value
			break
		}
	}
	if sc.CDB != nil {
		s.CDBAvailable = true
		m, _, ok, e := sc.CDB.LookupDomain(d)
		if e != nil {
			s.CDBError = e.Error()
		} else if ok {
			s.CDBHit = true
			s.CDBMatch = m
		}
	} else if sc.CDBErr != nil {
		s.CDBError = sc.CDBErr.Error()
	}
	for _, h := range sc.Hosts {
		for _, n := range h.Names {
			if protection.DomainMatches(n, d) {
				s.LocalDataMatched = true
				s.LocalDataIP = h.IP
				s.LocalDataNames = append(s.LocalDataNames, n)
			}
		}
	}
	sort.Strings(s.LocalDataNames)
	for _, f := range sc.Forwarders {
		z, e := protection.NormalizeDomain(f.Name)
		if e == nil && protection.DomainMatches(z, d) {
			s.ForwarderMatched = true
			s.ForwarderZone = z
			s.ForwarderUpstreams = append([]string{}, f.Upstreams...)
			break
		}
	}
	return s
}
