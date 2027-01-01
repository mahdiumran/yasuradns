package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"yasuradns/internal/auth"
	"yasuradns/internal/httpx"
	"yasuradns/internal/render"
)

const (
	smartDNSCheckEvery = time.Minute
	smartDNSSlot       = 30 * time.Minute
	smartDNSSlots      = 48 // 24 hours
)

type smartDNSSlotCount struct {
	OK    int `json:"ok"`
	Total int `json:"total"`
}

type smartDNSUpstreamHistory struct {
	smartDNSUpstreamStatus                     // the last check; status "pending" before the first one
	CheckedAt              *time.Time          `json:"checked_at"`
	OK                     int                 `json:"ok"`
	Total                  int                 `json:"total"`
	AvgLatencyMS           int64               `json:"avg_latency_ms"`
	Slots                  []smartDNSSlotCount `json:"slots"` // oldest first
}

// appliedSmartDNSServers lists what SmartDNS runs with now, not the draft.
// The result is empty while SmartDNS is off or nothing has been applied yet.
func (s *Server) appliedSmartDNSServers(ctx context.Context) ([]string, error) {
	st, _, _, err := s.appliedStateAndFiles(ctx)
	if err != nil {
		return nil, err
	}
	return render.SmartDNSUpstreams(st)
}

// MonitorSmartDNS checks the upstreams every minute until ctx ends.
func (s *Server) MonitorSmartDNS(ctx context.Context) {
	tick := time.NewTicker(smartDNSCheckEvery)
	defer tick.Stop()
	for {
		if err := s.checkSmartDNS(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("cek upstream SmartDNS", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) checkSmartDNS(ctx context.Context) error {
	now := s.now()
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM smartdns_checks WHERE ts<?`, now.Add(-smartDNSSlot*smartDNSSlots).Unix()); err != nil {
		return err
	}
	servers, err := s.appliedSmartDNSServers(ctx)
	if err != nil || len(servers) == 0 {
		return err
	}
	return s.recordSmartDNSChecks(ctx, now, servers)
}

func (s *Server) recordSmartDNSChecks(ctx context.Context, now time.Time, servers []string) error {
	// A second try, so one lost packet does not count as an outage.
	results := probeSmartDNSUpstreams(ctx, servers)
	var failed []string
	for _, r := range results {
		if r.Status == "error" {
			failed = append(failed, r.Server)
		}
	}
	for _, retry := range probeSmartDNSUpstreams(ctx, failed) {
		for i := range results {
			if results[i].Server == retry.Server {
				results[i] = retry
			}
		}
	}
	if ctx.Err() != nil {
		return nil // stopping, not an outage
	}
	for _, r := range results {
		if r.Status == "unsupported" {
			continue
		}
		if _, err := s.DB.ExecContext(ctx, `INSERT OR REPLACE INTO smartdns_checks(ts,server,ok,latency_ms,error) VALUES(?,?,?,?,?)`,
			now.Unix(), r.Server, r.Status == "ok", r.LatencyMS, r.Error); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleSmartDNSUpstreams(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	servers, err := s.appliedSmartDNSServers(r.Context())
	if err != nil {
		httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat konfigurasi SmartDNS")
		return
	}
	start := s.now().Truncate(smartDNSSlot).Add(-smartDNSSlot * (smartDNSSlots - 1))
	out := []smartDNSUpstreamHistory{}
	for _, server := range servers {
		h, err := s.smartDNSHistory(r.Context(), server, start)
		if err != nil {
			httpx.WriteProblem(w, http.StatusInternalServerError, "internal_error", "gagal memuat riwayat upstream")
			return
		}
		out = append(out, h)
	}
	httpx.WriteData(w, http.StatusOK, map[string]any{"upstreams": out, "slots_from": start, "slot_seconds": int(smartDNSSlot.Seconds())}, nil)
}

func (s *Server) smartDNSHistory(ctx context.Context, server string, start time.Time) (smartDNSUpstreamHistory, error) {
	h := smartDNSUpstreamHistory{Slots: make([]smartDNSSlotCount, smartDNSSlots)}
	h.Server, h.Status = server, "pending"
	if smartDNSUnsupported(server) {
		h.smartDNSUpstreamStatus = probeSmartDNSUpstream(ctx, server, nil) // answers without using the network
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT ts,ok,latency_ms,error FROM smartdns_checks WHERE server=? AND ts>=? ORDER BY ts`, server, start.Unix())
	if err != nil {
		return h, err
	}
	defer rows.Close()
	var sum int64
	for rows.Next() {
		var ts int64
		var ok bool
		if err := rows.Scan(&ts, &ok, &h.LatencyMS, &h.Error); err != nil {
			return h, err
		}
		at := time.Unix(ts, 0).UTC()
		h.CheckedAt, h.Status = &at, "error"
		i := min(int(at.Sub(start)/smartDNSSlot), smartDNSSlots-1)
		h.Slots[i].Total++
		h.Total++
		if ok {
			h.Status = "ok"
			h.Slots[i].OK++
			h.OK++
			sum += h.LatencyMS
		}
	}
	if h.OK > 0 {
		h.AvgLatencyMS = sum / int64(h.OK)
	}
	return h, rows.Err()
}
