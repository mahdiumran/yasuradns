package metrics

// Counters are the cumulative Unbound counters (since the last stats reset)
// that the sampler and the SSE stream turn into per-interval deltas.
type Counters struct {
	Queries   int64    `json:"queries"`
	Blocked   int64    `json:"blocked"`
	CacheHits int64    `json:"cache_hits"`
	CacheMiss int64    `json:"cache_miss"`
	Recursion int64    `json:"recursion"`
	DNSSEC    int64    `json:"dnssec"`
	TCP       int64    `json:"tcp"`
	UDP       int64    `json:"udp"`
	Elapsed   float64  `json:"elapsed"`
	Hist      []Bucket `json:"hist,omitempty"`
}

// CountersFrom extracts the cumulative counters. UDP is derived from the
// total when this Unbound build has no num.query.udp.
func CountersFrom(r RawStats) Counters {
	c := Counters{
		Queries:   int64(r.Get("total.num.queries")),
		Blocked:   int64(r.Get("total.num.blacklist")),
		CacheHits: int64(r.Get("total.num.cachehits")),
		CacheMiss: int64(r.Get("total.num.cachemiss")),
		Recursion: int64(r.Get("total.num.recursivereplies")),
		DNSSEC:    int64(r.Get("num.answer.secure") + r.Get("num.answer.bogus")),
		TCP:       int64(r.Get("num.query.tcp")),
		Elapsed:   r.Get("time.elapsed"),
		Hist:      r.Histogram,
	}
	if r.Has("num.query.udp") {
		c.UDP = int64(r.Get("num.query.udp"))
	} else if u := c.Queries - c.TCP - int64(r.Get("num.query.tls")); u > 0 {
		c.UDP = u
	}
	return c
}

// Delta is the increase of a cumulative counter. A decrease means the counter
// was reset or wrapped: the delta is then the current value (never negative)
// and ok is false.
func Delta(prev, cur int64) (int64, bool) {
	if cur < prev {
		return cur, false
	}
	return cur - prev, true
}

// Sub returns c-prev. reset is true when Unbound restarted or stats were
// reset (time.elapsed went backwards or any counter decreased); after an
// elapsed reset every field is the current value, otherwise decreased
// fields alone fall back to their current value.
func (c Counters) Sub(prev Counters) (d Counters, reset bool) {
	if prev.Elapsed > 0 && c.Elapsed < prev.Elapsed {
		c.Hist = append([]Bucket(nil), c.Hist...)
		return c, true
	}
	ok := true
	step := func(p, cur int64) int64 {
		v, good := Delta(p, cur)
		ok = ok && good
		return v
	}
	d = Counters{
		Queries: step(prev.Queries, c.Queries), Blocked: step(prev.Blocked, c.Blocked),
		CacheHits: step(prev.CacheHits, c.CacheHits), CacheMiss: step(prev.CacheMiss, c.CacheMiss),
		Recursion: step(prev.Recursion, c.Recursion), DNSSEC: step(prev.DNSSEC, c.DNSSEC),
		TCP: step(prev.TCP, c.TCP), UDP: step(prev.UDP, c.UDP),
		Elapsed: c.Elapsed - prev.Elapsed,
	}
	pm := map[[2]float64]int64{}
	for _, b := range prev.Hist {
		pm[[2]float64{b.Lo, b.Hi}] = b.Count
	}
	for _, b := range c.Hist {
		b.Count = step(pm[[2]float64{b.Lo, b.Hi}], b.Count)
		d.Hist = append(d.Hist, b)
	}
	return d, !ok
}
