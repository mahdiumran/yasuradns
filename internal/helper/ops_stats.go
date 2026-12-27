package helper

import (
	"context"
	"errors"
	"strings"
	"time"

	"yasuradns/internal/metrics"
)

const (
	statsMaxText  = 256 << 10 // raw stats text returned to callers is capped
	maxRequestRow = 500
)

// statsTimeout bounds every unbound-control stats call (var for tests).
var statsTimeout = 5 * time.Second

// StatsResetInput must carry Confirm=true; the API layer owns the typed phrase.
type StatsResetInput struct {
	Confirm bool `json:"confirm"`
}

type StatsResetResult struct {
	OK bool `json:"ok"`
}

// statsRun runs `unbound-control <cmd>` with a bounded timeout. Failures are
// structured (stats_timeout / unbound_unavailable) and never turn into zeros.
func (s *server) statsRun(ctx context.Context, cmd string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, statsTimeout)
	defer cancel()
	out, err := s.deps.Env.Run(cctx, s.control(), cmd)
	if errors.Is(cctx.Err(), context.DeadlineExceeded) {
		return "", &RemoteError{Code: "stats_timeout", Message: "unbound-control " + cmd + " melebihi " + statsTimeout.String()}
	}
	if err != nil {
		return "", &RemoteError{Code: "unbound_unavailable", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	return out, nil
}

// statsDump is stats.dump: cumulative counters via `stats_noreset`.
func (s *server) statsDump(ctx context.Context) (metrics.StatsDump, error) {
	out, err := s.statsRun(ctx, "stats_noreset")
	if err != nil {
		return metrics.StatsDump{}, err
	}
	parsed, perr := metrics.ParseStats(out)
	if perr != nil {
		return metrics.StatsDump{}, &RemoteError{Code: "stats_invalid", Message: perr.Error() + ": " + strings.TrimSpace(truncate(out, 200))}
	}
	return metrics.StatsDump{Text: truncate(out, statsMaxText), Parsed: parsed, ExtendedOK: len(parsed.Histogram) > 0, UnboundOK: true}, nil
}

// statsClients is stats.clients: the in-flight request list, plus per-client
// counts when the build prints client addresses.
func (s *server) statsClients(ctx context.Context) (metrics.ClientsSnapshot, error) {
	out, err := s.statsRun(ctx, "dump_requestlist")
	if err != nil {
		return metrics.ClientsSnapshot{}, err
	}
	rows := metrics.ParseRequestList(out, maxRequestRow)
	clients, avail := metrics.ClientsFromRows(rows)
	if clients == nil {
		clients = []metrics.ClientUse{}
	}
	return metrics.ClientsSnapshot{Available: avail, Clients: clients, Requests: rows}, nil
}

// statsReset is stats.reset: `flush_stats` zeroes Unbound's counters.
func (s *server) statsReset(ctx context.Context, in StatsResetInput) (StatsResetResult, error) {
	if !in.Confirm {
		return StatsResetResult{}, &RemoteError{Code: "confirmation_required", Message: "reset statistik memerlukan konfirmasi eksplisit"}
	}
	if _, err := s.statsRun(ctx, "flush_stats"); err != nil {
		return StatsResetResult{}, err
	}
	return StatsResetResult{OK: true}, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
