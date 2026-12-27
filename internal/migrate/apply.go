package migrate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"yasuradns/internal/apply"
	"yasuradns/internal/audit"
	"yasuradns/internal/configstate"
	"yasuradns/internal/jobs"
	"yasuradns/internal/render"
)

// ApplyDraft runs the normal apply pipeline for the current draft and records
// the applied revision the way the web panel does.
func ApplyDraft(ctx context.Context, db *sql.DB, runner apply.Runner, paths render.Paths, revision int64, out io.Writer) error {
	if active, err := (&jobs.Manager{DB: db}).ActiveApply(ctx); err != nil {
		return err
	} else if active {
		return errors.New("proses apply lain sedang berjalan")
	}
	state, err := configstate.Load(ctx, db)
	if err != nil {
		return err
	}
	prev := configstate.Defaults()
	rev, err := configstate.LatestApplied(ctx, db)
	if err == nil {
		prev, err = configstate.StateFromRevision(rev)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	res, err := runner.Apply(ctx, apply.Request{Revision: revision, State: state, PreviousState: prev, RestartConfirmed: true, Paths: paths},
		func(s apply.Step) { fmt.Fprintf(out, "[%s] %s %s\n", s.Name, s.Status, s.Detail) })
	entry := audit.Entry{Action: "config.apply", Entity: "config", EntityID: strconv.FormatInt(revision, 10), Summary: "migrasi", Result: "ok"}
	if err != nil {
		entry.Result, entry.Summary = "failed", "migrasi (gagal)"
		_ = audit.Write(ctx, db, entry)
		if res.RolledBack {
			err = fmt.Errorf("%w (konfigurasi sebelumnya dikembalikan)", err)
		}
		return err
	}
	files, err := render.Render(state, paths)
	if err != nil {
		return err
	}
	filesJSON, sha, err := configstate.FilesJSON(files)
	if err != nil {
		return err
	}
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return err
	}
	id, err := configstate.CreateRevision(ctx, db, revision, stateJSON, filesJSON, sha, 0, "migrasi")
	if err == nil {
		err = configstate.MarkApplied(ctx, db, id)
	}
	if err == nil {
		err = configstate.SetApplied(ctx, db, revision)
	}
	if err != nil {
		return fmt.Errorf("diterapkan tetapi revisi gagal disimpan: %w", err)
	}
	return audit.Write(ctx, db, entry)
}
