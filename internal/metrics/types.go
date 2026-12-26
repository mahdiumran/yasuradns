// Package metrics samples Unbound statistics into SQLite and serves rollups.
//
// JSON field names are snake_case (matching the rest of the API) and are part
// of the contract consumed by the web UI.
package metrics

import "time"

// Retention caps disk growth: at one sample/minute the tables hold at most
// 10,080 raw rows, 43,200 one-minute rows and 8,760 one-hour rows.
const (
	RawRetention    = 7 * 24 * time.Hour
	MinuteRetention = 30 * 24 * time.Hour
	HourRetention   = 365 * 24 * time.Hour

	IntervalMinute = 60
	IntervalHour   = 3600
	// IntervalRaw marks raw rows in query results (not a metrics_rollup interval).
	IntervalRaw = 0

	// TSFormat is the stored timestamp layout (UTC, second precision, sortable).
	TSFormat = "2006-01-02T15:04:05Z"
)

// Sample is one per-interval row. Counter fields are deltas over the interval
// (not cumulative). Rollup rows only fill the columns metrics_rollup has.
type Sample struct {
	At             time.Time `json:"ts"`
	TotalQueries   int64     `json:"queries"`
	Allowed        int64     `json:"allowed"`
	Blocked        int64     `json:"blocked"`
	CacheHits      int64     `json:"cache_hits"`
	CacheMisses    int64     `json:"cache_miss"`
	RecursionCount int64     `json:"recursion"`
	DNSSEC         int64     `json:"dnssec"`
	TCPQueries     int64     `json:"tcp_queries"`
	UDPQueries     int64     `json:"udp_queries"`
	P50Ms          float64   `json:"p50_ms"`
	P95Ms          float64   `json:"p95_ms"`
	P99Ms          float64   `json:"p99_ms"`
	LiveClients    int64     `json:"live_clients"`
	RSSBytes       int64     `json:"rss"`
	CPUPct         float64   `json:"cpu_pct"`
	Load1          float64   `json:"load1"`
	DiskUsed       int64     `json:"disk_used"`
	DiskTotal      int64     `json:"disk_total"`
	TempC          *float64  `json:"temp_c"` // nil when no sensor
	BlocklistHits  int64     `json:"blocklist_hits"`
	// UnboundOK is false when Unbound could not be read at sample time; all
	// counter fields are then zero and MUST NOT be read as "healthy, idle".
	UnboundOK bool `json:"unbound_ok"`
}

// StatsDump is the typed result of the helper's stats.dump op.
type StatsDump struct {
	Text       string   `json:"text"`
	Parsed     RawStats `json:"parsed"`
	ExtendedOK bool     `json:"extended_ok"`
	UnboundOK  bool     `json:"unbound_ok"`
}

// RequestRow is one line of `dump_requestlist`.
type RequestRow struct {
	Thread  string  `json:"thread"`
	Type    string  `json:"type"`
	Class   string  `json:"class"`
	Name    string  `json:"name"`
	Seconds float64 `json:"seconds"`
	Detail  string  `json:"detail,omitempty"`
}

// ClientUse is the number of in-flight requests per client address, only
// populated when the request list carries client addresses.
type ClientUse struct {
	Addr   string `json:"addr"`
	Active int    `json:"active"`
}

// ClientsSnapshot is the typed result of the helper's stats.clients op.
type ClientsSnapshot struct {
	// Available is false when requests carry no client address (stock Unbound
	// builds): Clients is then empty, not "zero clients".
	Available bool         `json:"available"`
	Clients   []ClientUse  `json:"clients"`
	Requests  []RequestRow `json:"requests"`
}
