// Package maintenance implements the safe panel/DNS reset.
package maintenance

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"yasuradns/internal/apply"
	"yasuradns/internal/configstate"
	"yasuradns/internal/render"
)

// preservedSettings survive a reset: web/SSH ports, fail2ban jail settings
// (network/SSH hardening), TProxy routing toggle (network) and the confirmed
// lockout IP. Client CIDR sets and the fail2ban whitelist are also preserved
// (see DefaultState): resetting them could lock the operator out.
var preservedSettings = map[string]bool{
	"web_port": true, "ssh_port": true, "tproxy_enabled": true, "lockout_confirmed_ip": true,
	"fail2ban_ssh_enabled": true, "fail2ban_ssh_bantime": true, "fail2ban_ssh_findtime": true, "fail2ban_ssh_maxretry": true,
}

// DefaultState returns the fresh-install DNS/panel state while keeping the
// preserved data from cur. Users, sessions and passwords live in other tables
// and are never part of this state.
func DefaultState(cur configstate.State) configstate.State {
	def := configstate.Defaults()
	for k, v := range cur.Settings {
		switch {
		case k == "draft_revision" || k == "applied_revision":
		case preservedSettings[k]:
			def.Settings[k] = v
		default:
			if _, ok := def.Settings[k]; !ok {
				def.Settings[k] = "" // non-default key: cleared, not left behind
			}
		}
	}
	def.Clients = append([]configstate.Client(nil), cur.Clients...)
	def.Fail2banWhitelist = append([]configstate.Fail2banWhitelist(nil), cur.Fail2banWhitelist...)
	return def
}

type Deps struct {
	DB      *sql.DB
	Applier apply.Runner
	Paths   render.Paths
}

type Result struct {
	SnapshotID int64  `json:"snapshot_id"`
	RevisionID int64  `json:"revision_id"`
	Revision   int64  `json:"revision"`
	Activation string `json:"activation"`
	Health     string `json:"health"`
	RolledBack bool   `json:"rolled_back"`
}

func filesJSON(files map[string][]byte) ([]byte, string) {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	m := make(map[string]string, len(files))
	for _, k := range keys {
		m[k] = string(files[k])
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write(files[k])
		h.Write([]byte{0})
	}
	raw, _ := json.Marshal(m)
	return raw, hex.EncodeToString(h.Sum(nil))
}

// Reset snapshots the current draft as a revision, restores default state
// through the normal apply pipeline, and on any failure puts the prior draft
// back (the applier itself rolls back files/service). The snapshot stays
// available as a version for later re-apply.
func Reset(ctx context.Context, d Deps, actorID int64, ip string, logf func(string, ...any)) (Result, error) {
	var res Result
	cur, err := configstate.Load(ctx, d.DB)
	if err != nil {
		return res, fmt.Errorf("muat state saat ini: %w", err)
	}
	prev := configstate.Defaults()
	if rev, err := configstate.LatestApplied(ctx, d.DB); err == nil {
		if prev, err = configstate.StateFromRevision(rev); err != nil {
			return res, fmt.Errorf("muat state diterapkan: %w", err)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return res, err
	}
	target := DefaultState(cur)
	// TProxy is live routing: keep what is applied, never an unapplied draft toggle.
	if v, ok := prev.Settings["tproxy_enabled"]; ok {
		target.Settings["tproxy_enabled"] = v
	}
	files, err := render.Render(target, d.Paths)
	if err != nil {
		return res, fmt.Errorf("render default: %w", err)
	}

	// Snapshot first: nothing is changed until this exists.
	curFiles, _ := render.Render(cur, d.Paths)
	curRaw, curSHA := filesJSON(curFiles)
	curState, _ := json.Marshal(cur)
	draft, _ := configstate.DraftRevision(ctx, d.DB)
	if res.SnapshotID, err = configstate.CreateRevision(ctx, d.DB, draft, curState, curRaw, curSHA, actorID, "snapshot sebelum reset"); err != nil {
		return res, fmt.Errorf("buat snapshot: %w", err)
	}
	logf("snapshot sebelum reset tersimpan (versi %d)", res.SnapshotID)

	restoreDraft := func() {
		if rerr := configstate.Restore(context.WithoutCancel(ctx), d.DB, cur); rerr != nil {
			logf("PERINGATAN: gagal memulihkan draft sebelumnya: %v", rerr)
		}
		_, _ = configstate.BumpDraft(context.WithoutCancel(ctx), d.DB)
	}
	if err := configstate.Restore(ctx, d.DB, target); err != nil {
		restoreDraft()
		return res, fmt.Errorf("tulis state default: %w", err)
	}
	if res.Revision, err = configstate.BumpDraft(ctx, d.DB); err != nil {
		restoreDraft()
		return res, err
	}
	logf("menerapkan konfigurasi default (revisi %d)", res.Revision)
	ar, aerr := d.Applier.Apply(ctx, apply.Request{
		Revision: res.Revision, State: target, PreviousState: prev, RestartConfirmed: true, Paths: d.Paths, OperatorIP: ip,
	}, func(st apply.Step) {
		line := fmt.Sprintf("[%s] %s", st.Name, st.Status)
		if st.Detail != "" {
			line += ": " + st.Detail
		}
		logf("%s", line)
	})
	res.Activation, res.Health, res.RolledBack = string(ar.Activation), ar.Health, ar.RolledBack
	if aerr != nil {
		restoreDraft()
		logf("reset gagal, state sebelumnya dipulihkan (rolled_back=%v): %v", ar.RolledBack, aerr)
		return res, aerr
	}
	raw, sha := filesJSON(files)
	stateJSON, _ := json.Marshal(target)
	if res.RevisionID, err = configstate.CreateRevision(ctx, d.DB, res.Revision, stateJSON, raw, sha, actorID, "reset ke default"); err == nil {
		if err = configstate.MarkApplied(ctx, d.DB, res.RevisionID); err == nil {
			err = configstate.SetApplied(ctx, d.DB, res.Revision)
		}
	}
	if err != nil {
		return res, fmt.Errorf("simpan revisi reset: %w", err)
	}
	return res, nil
}
