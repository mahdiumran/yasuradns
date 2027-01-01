package metrics

import (
	"context"
	"database/sql"
	"math"
	"sort"
	"time"
)

// RetentionPolicy bounds disk growth per table.
type RetentionPolicy struct{ Raw, Minute, Hour time.Duration }

var DefaultRetention = RetentionPolicy{Raw: RawRetention, Minute: MinuteRetention, Hour: HourRetention}

// Aggregate combines samples of one bucket. Only unbound_ok samples count;
// if none are ok the result has UnboundOK=false and zero values (a gap).
// Rules (documented contract, exact when every minute is present):
//   - counters (queries, allowed, blocked, cache, recursion, dnssec, tcp, udp,
//     blocklist hits) are summed;
//   - p50 is the query-weighted mean (plain mean if no queries); p95/p99 are the
//     maximum over samples that saw queries (an upper bound, never understated);
//   - live_clients is the maximum; rss, cpu, load1, disk, temp are averaged.
func Aggregate(at time.Time, in []Sample) Sample {
	out := Sample{At: at}
	var n, tn int
	var wq, p50w, p50s, rss, cpu, load, du, dt, temp float64
	for _, s := range in {
		if !s.UnboundOK {
			continue
		}
		n++
		out.TotalQueries += s.TotalQueries
		out.Allowed += s.Allowed
		out.Blocked += s.Blocked
		out.CacheHits += s.CacheHits
		out.CacheMisses += s.CacheMisses
		out.RecursionCount += s.RecursionCount
		out.DNSSEC += s.DNSSEC
		out.TCPQueries += s.TCPQueries
		out.UDPQueries += s.UDPQueries
		out.BlocklistHits += s.BlocklistHits
		if s.TotalQueries > 0 {
			wq += float64(s.TotalQueries)
			p50w += s.P50Ms * float64(s.TotalQueries)
			out.P95Ms = math.Max(out.P95Ms, s.P95Ms)
			out.P99Ms = math.Max(out.P99Ms, s.P99Ms)
		}
		p50s += s.P50Ms
		out.LiveClients = max(out.LiveClients, s.LiveClients)
		rss += float64(s.RSSBytes)
		cpu += s.CPUPct
		load += s.Load1
		du += float64(s.DiskUsed)
		dt += float64(s.DiskTotal)
		if s.TempC != nil {
			temp += *s.TempC
			tn++
		}
	}
	if n == 0 {
		return out
	}
	out.UnboundOK = true
	if wq > 0 {
		out.P50Ms = p50w / wq
	} else {
		out.P50Ms = p50s / float64(n)
	}
	f := float64(n)
	out.RSSBytes, out.CPUPct, out.Load1 = int64(rss/f), cpu/f, load/f
	out.DiskUsed, out.DiskTotal = int64(du/f), int64(dt/f)
	if tn > 0 {
		t := temp / float64(tn)
		out.TempC = &t
	}
	return out
}

// groupBy buckets samples (any order) by floor(epoch/step) and aggregates.
func groupBy(in []Sample, step int) []Sample {
	groups := map[int64][]Sample{}
	for _, s := range in {
		k := s.At.Unix() / int64(step)
		groups[k] = append(groups[k], s)
	}
	keys := make([]int64, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := make([]Sample, 0, len(keys))
	for _, k := range keys {
		out = append(out, Aggregate(time.Unix(k*int64(step), 0).UTC(), groups[k]))
	}
	return out
}

// Rollup (re)computes the 1 m rows from raw samples and the 1 h rows from the
// 1 m rows for buckets overlapping [from, to). Buckets without any healthy
// sample are not written (they stay gaps). Recomputation is from source rows,
// so re-running is idempotent and never double counts.
func Rollup(ctx context.Context, db *sql.DB, from, to time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, step := range []int{IntervalMinute, IntervalHour} {
		lo := from.UTC().Truncate(time.Duration(step) * time.Second)
		hi := to.UTC().Add(time.Duration(step)*time.Second - 1).Truncate(time.Duration(step) * time.Second)
		src, err := readSource(ctx, tx, step, lo, hi)
		if err != nil {
			return err
		}
		for _, b := range groupBy(src, step) {
			if !b.UnboundOK {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO metrics_rollup(ts,interval_s,queries,allowed,blocked,cache_hits,cache_miss,resp_ms_p50,resp_ms_p95,resp_ms_p99,live_clients,rss_avg,cpu_avg,disk_used,disk_total,temp_avg)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
				ON CONFLICT(ts,interval_s) DO UPDATE SET queries=excluded.queries,allowed=excluded.allowed,blocked=excluded.blocked,
				cache_hits=excluded.cache_hits,cache_miss=excluded.cache_miss,resp_ms_p50=excluded.resp_ms_p50,resp_ms_p95=excluded.resp_ms_p95,
				resp_ms_p99=excluded.resp_ms_p99,live_clients=excluded.live_clients,rss_avg=excluded.rss_avg,cpu_avg=excluded.cpu_avg,
				disk_used=excluded.disk_used,disk_total=excluded.disk_total,temp_avg=excluded.temp_avg`,
				b.At.Format(TSFormat), step, b.TotalQueries, b.Allowed, b.Blocked, b.CacheHits, b.CacheMisses, b.P50Ms, b.P95Ms, b.P99Ms,
				b.LiveClients, float64(b.RSSBytes), b.CPUPct, float64(b.DiskUsed), float64(b.DiskTotal), b.TempC); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

type queryer interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

// readSource loads the rows a rollup of `step` is built from: raw samples for
// 1 m, 1 m rollup rows for 1 h.
func readSource(ctx context.Context, q queryer, step int, lo, hi time.Time) ([]Sample, error) {
	if step == IntervalMinute {
		return readRaw(ctx, q, lo, hi)
	}
	return readRollup(ctx, q, IntervalMinute, lo, hi)
}

func readRaw(ctx context.Context, q queryer, lo, hi time.Time) ([]Sample, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+sampleCols+` FROM metrics_samples WHERE ts>=? AND ts<? ORDER BY ts`, lo.Format(TSFormat), hi.Format(TSFormat))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		s, err := scanSample(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// readRollup returns rollup rows as Samples (all unbound_ok: gaps have no row).
func readRollup(ctx context.Context, q queryer, interval int, lo, hi time.Time) ([]Sample, error) {
	rows, err := q.QueryContext(ctx, `SELECT ts,queries,allowed,blocked,cache_hits,cache_miss,resp_ms_p50,resp_ms_p95,resp_ms_p99,live_clients,rss_avg,cpu_avg,disk_used,disk_total,temp_avg
		FROM metrics_rollup WHERE interval_s=? AND ts>=? AND ts<? ORDER BY ts`, interval, lo.Format(TSFormat), hi.Format(TSFormat))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		var s Sample
		var ts string
		var rss, du, dt float64
		var temp sql.NullFloat64
		if err := rows.Scan(&ts, &s.TotalQueries, &s.Allowed, &s.Blocked, &s.CacheHits, &s.CacheMisses, &s.P50Ms, &s.P95Ms, &s.P99Ms,
			&s.LiveClients, &rss, &s.CPUPct, &du, &dt, &temp); err != nil {
			return nil, err
		}
		s.At, _ = time.Parse(TSFormat, ts)
		s.RSSBytes, s.DiskUsed, s.DiskTotal, s.UnboundOK = int64(rss), int64(du), int64(dt), true
		s.BlocklistHits = s.Blocked
		if temp.Valid {
			s.TempC = &temp.Float64
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Prune deletes rows older than the policy. Boundaries are inclusive of the
// cut-off (a row exactly at now-retention is kept).
func Prune(ctx context.Context, db *sql.DB, now time.Time, p RetentionPolicy) error {
	cut := func(d time.Duration) string { return now.UTC().Add(-d).Format(TSFormat) }
	if _, err := db.ExecContext(ctx, `DELETE FROM metrics_samples WHERE ts<?`, cut(p.Raw)); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM metrics_rollup WHERE interval_s=? AND ts<?`, IntervalMinute, cut(p.Minute)); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `DELETE FROM metrics_rollup WHERE interval_s=? AND ts<?`, IntervalHour, cut(p.Hour))
	return err
}

// Clear deletes every stored sample and rollup. The sampler baseline in settings
// is kept, so the next sample is still a correct delta.
func Clear(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{`DELETE FROM metrics_samples`, `DELETE FROM metrics_rollup`, `DELETE FROM smartdns_checks`} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return tx.Commit()
}
