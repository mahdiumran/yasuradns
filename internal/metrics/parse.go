package metrics

import (
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Bucket is one extended-statistics response-time histogram bucket
// [Lo, Hi) in seconds with its (cumulative since reset) count.
type Bucket struct {
	Lo    float64 `json:"lo"`
	Hi    float64 `json:"hi"`
	Count int64   `json:"count"`
}

// RawStats is a parsed `unbound-control stats_noreset` output.
type RawStats struct {
	Values map[string]float64 `json:"values"`
	// Histogram is empty when extended-statistics is off/unsupported.
	Histogram []Bucket `json:"histogram,omitempty"`
}

func (r RawStats) Get(k string) float64 { return r.Values[k] }

// Has reports whether key k was present in the output.
func (r RawStats) Has(k string) bool { _, ok := r.Values[k]; return ok }

// derived keys Unbound prints as total.* but legacy/threaded builds may only
// print per thread; they are summed like the legacy PHP panel did.
var derivedKeys = []string{"num.queries", "num.blacklist", "num.cachehits", "num.cachemiss", "num.recursivereplies", "num.prefetch"}

// ParseStats parses key=value lines. Garbage lines are ignored; output without
// `total.num.queries` (empty, an error message, ...) is an error so callers
// never mistake it for zeros.
func ParseStats(text string) (RawStats, error) {
	rs := RawStats{Values: map[string]float64{}}
	for _, ln := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || k == "" {
			continue
		}
		if b, ok := parseBucketKey(k, f); ok {
			rs.Histogram = append(rs.Histogram, b)
			continue
		}
		rs.Values[k] = f
	}
	for _, suf := range derivedKeys {
		if rs.Has("total." + suf) {
			continue
		}
		if v, ok := rs.Values[suf]; ok {
			rs.Values["total."+suf] = v
			continue
		}
		sum, found := 0.0, false
		for k, v := range rs.Values {
			if strings.HasPrefix(k, "thread") && strings.HasSuffix(k, "."+suf) {
				sum, found = sum+v, true
			}
		}
		if found {
			rs.Values["total."+suf] = sum
		}
	}
	if !rs.Has("total.num.queries") {
		return RawStats{}, errors.New("keluaran stats tidak valid: total.num.queries tidak ada")
	}
	sort.Slice(rs.Histogram, func(i, j int) bool { return rs.Histogram[i].Lo < rs.Histogram[j].Lo })
	return rs, nil
}

// parseBucketKey parses `histogram.000000.000064.to.000000.000128=12`.
func parseBucketKey(k string, v float64) (Bucket, bool) {
	rest, ok := strings.CutPrefix(k, "histogram.")
	if !ok {
		return Bucket{}, false
	}
	lo, hi, ok := strings.Cut(rest, ".to.")
	if !ok {
		return Bucket{}, false
	}
	l, ok1 := parseSecMicro(lo)
	h, ok2 := parseSecMicro(hi)
	if !ok1 || !ok2 || h <= l {
		return Bucket{}, false
	}
	return Bucket{Lo: l, Hi: h, Count: int64(v)}, true
}

func parseSecMicro(s string) (float64, bool) {
	sec, micro, ok := strings.Cut(s, ".")
	if !ok {
		return 0, false
	}
	a, err1 := strconv.ParseFloat(sec, 64)
	b, err2 := strconv.ParseFloat(micro, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return a + b/1e6, true
}

// PercentilesFromHistogram returns p50/p95/p99 in milliseconds, interpolating
// linearly inside the bucket that contains the target rank. ok=false when the
// histogram is empty or has no observations (no data, not "0 ms").
func PercentilesFromHistogram(h []Bucket) (p50, p95, p99 float64, ok bool) {
	var total int64
	for _, b := range h {
		total += b.Count
	}
	if total <= 0 {
		return 0, 0, 0, false
	}
	pct := func(p float64) float64 {
		target := p * float64(total)
		var cum float64
		for _, b := range h {
			if b.Count > 0 && cum+float64(b.Count) >= target {
				return (b.Lo + (b.Hi-b.Lo)*(target-cum)/float64(b.Count)) * 1000
			}
			cum += float64(b.Count)
		}
		return h[len(h)-1].Hi * 1000
	}
	return pct(0.50), pct(0.95), pct(0.99), true
}

// ParseRequestList parses `dump_requestlist` (same tolerant format as the
// legacy panel: `thread N` headers, then `[idx] TYPE CLASS name seconds ...`).
// At most max rows are returned.
func ParseRequestList(text string, max int) []RequestRow {
	rows := []RequestRow{}
	thread := "-"
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || ln[0] == '#' {
			continue
		}
		f := strings.Fields(ln)
		if len(f) >= 2 && strings.EqualFold(f[0], "thread") {
			thread = strings.TrimPrefix(f[1], "#")
			continue
		}
		if _, err := strconv.Atoi(f[0]); err == nil { // leading index column
			f = f[1:]
		}
		if len(f) < 4 {
			continue
		}
		secs, err := strconv.ParseFloat(f[3], 64)
		if err != nil {
			continue
		}
		rows = append(rows, RequestRow{Thread: thread, Type: f[0], Class: f[1], Name: strings.TrimSuffix(f[2], "."),
			Seconds: secs, Detail: strings.Join(f[4:], " ")})
		if len(rows) >= max {
			break
		}
	}
	return rows
}

// ClientsFromRows counts in-flight requests per client address using the first
// IP-looking token in each row's detail. ok=false when no row carries one.
func ClientsFromRows(rows []RequestRow) ([]ClientUse, bool) {
	counts := map[string]int{}
	for _, r := range rows {
		for _, tok := range strings.Fields(r.Detail) {
			if a, err := netip.ParseAddr(strings.Trim(tok, "[](),")); err == nil {
				counts[a.String()]++
				break
			}
		}
	}
	out := make([]ClientUse, 0, len(counts))
	for a, n := range counts {
		out = append(out, ClientUse{Addr: a, Active: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Active != out[j].Active {
			return out[i].Active > out[j].Active
		}
		return out[i].Addr < out[j].Addr
	})
	return out, len(out) > 0
}
