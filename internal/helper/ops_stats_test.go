package helper

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/apply"
)

type blockEnv struct{ apply.SimulatedEnv }

func (*blockEnv) Run(ctx context.Context, _ string, _ ...string) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func codeOf(err error) string {
	var re *RemoteError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

func TestStatsDumpClientsReset(t *testing.T) {
	e := &maintEnv{}
	s := &server{deps: Deps{Env: e}}
	ctx := context.Background()
	d, err := s.statsDump(ctx)
	if err != nil || !d.UnboundOK || !d.ExtendedOK || d.Parsed.Get("total.num.queries") < 1000 || !e.Ran("unbound-control", "stats_noreset") {
		t.Fatalf("dump %+v %v", d, err)
	}
	c, err := s.statsClients(ctx)
	if err != nil || len(c.Requests) == 0 || c.Available || c.Clients == nil {
		t.Fatalf("clients %+v %v", c, err)
	}
	if _, err := s.statsReset(ctx, StatsResetInput{}); codeOf(err) != "confirmation_required" || e.Ran("unbound-control", "flush_stats") {
		t.Fatalf("reset without confirm must be refused: %v", err)
	}
	if r, err := s.statsReset(ctx, StatsResetInput{Confirm: true}); err != nil || !r.OK || !e.Ran("unbound-control", "flush_stats") {
		t.Fatalf("reset %+v %v", r, err)
	}
}

func TestStatsFailuresAreStructured(t *testing.T) {
	s := &server{deps: Deps{Env: &maintEnv{failBin: "unbound-control"}}}
	if _, err := s.statsDump(context.Background()); codeOf(err) != "unbound_unavailable" {
		t.Fatalf("exit failure: %v", err)
	}
	old := statsTimeout
	statsTimeout = 30 * time.Millisecond
	defer func() { statsTimeout = old }()
	s = &server{deps: Deps{Env: &blockEnv{}}}
	if _, err := s.statsDump(context.Background()); codeOf(err) != "stats_timeout" {
		t.Fatalf("timeout: %v", err)
	}
}

func TestStatsGarbageOutputIsInvalidNotZero(t *testing.T) {
	s := &server{deps: Deps{Env: &garbageEnv{}}}
	_, err := s.statsDump(context.Background())
	if codeOf(err) != "stats_invalid" || !strings.Contains(err.Error(), "tidak valid") {
		t.Fatalf("%v", err)
	}
}

type garbageEnv struct{ apply.SimulatedEnv }

func (*garbageEnv) Run(context.Context, string, ...string) (string, error) {
	return "error: remote-control: not enabled\n", nil
}
