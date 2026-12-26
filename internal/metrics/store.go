package metrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RangeSpec describes a named chart range: how far back, which table feeds it
// (Source = IntervalRaw, IntervalMinute or IntervalHour) and the default step.
type RangeSpec struct {
	Dur     time.Duration
	Source  int
	Step    int // seconds
	MaxStep int // seconds; coarser buckets than this are refused
}

// Ranges are the accepted ?range= values. 1h reads raw samples (so it keeps
// load1 and unhealthy minutes); 24h/7d read 1 m rollups; 30d/1y read 1 h rollups.
var Ranges = map[string]RangeSpec{
	"1h":  {time.Hour, IntervalRaw, 60, 3600},
	"24h": {24 * time.Hour, IntervalMinute, 300, 3600},
	"7d":  {7 * 24 * time.Hour, IntervalMinute, 900, 6 * 3600},
	"30d": {30 * 24 * time.Hour, IntervalHour, 3600, 86400},
	"1y":  {365 * 24 * time.Hour, IntervalHour, 86400, 7 * 86400},
}

// ErrBadStep is returned for a step that is not a multiple of the source
// resolution or is outside [source resolution, MaxStep].
var ErrBadStep = errors.New("step tidak valid untuk rentang ini")

// Series returns downsampled points for [now-range, now]. step=0 uses the
// range default. Buckets with no data are omitted (an empty range returns an
// empty, non-nil slice); raw buckets that only saw unhealthy samples come back
// with UnboundOK=false so the UI can draw a gap/error marker.
func Series(ctx context.Context, db *sql.DB, now time.Time, rng string, step int) ([]Sample, RangeSpec, int, error) {
	spec, ok := Ranges[rng]
	if !ok {
		return nil, spec, 0, fmt.Errorf("rentang tidak dikenal: %q", rng)
	}
	base := IntervalMinute
	if spec.Source == IntervalHour {
		base = IntervalHour
	}
	if step == 0 {
		step = spec.Step
	}
	if step < base || step%base != 0 || step > spec.MaxStep {
		return nil, spec, 0, ErrBadStep
	}
	lo := now.UTC().Add(-spec.Dur).Truncate(time.Duration(step) * time.Second)
	hi := now.UTC().Add(time.Second)
	var src []Sample
	var err error
	if spec.Source == IntervalRaw {
		src, err = readRaw(ctx, db, lo, hi)
	} else {
		src, err = readRollup(ctx, db, spec.Source, lo, hi)
	}
	if err != nil {
		return nil, spec, 0, err
	}
	out := groupBy(src, step)
	if out == nil {
		out = []Sample{}
	}
	return out, spec, step, nil
}

// Latest returns the newest raw sample (healthy or not), nil if none.
func Latest(ctx context.Context, db *sql.DB) (*Sample, error) {
	s, err := scanSample(db.QueryRowContext(ctx, `SELECT `+sampleCols+` FROM metrics_samples ORDER BY ts DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}
