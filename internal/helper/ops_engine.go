package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path/filepath"
	"strings"
	"time"

	"yasuradns/internal/engine"
)

type EngineStatus struct {
	Support          engine.Support     `json:"support"`
	SupportError     string             `json:"support_error,omitempty"`
	Supervision      engine.Supervision `json:"supervision"`
	SupervisionError string             `json:"supervision_error,omitempty"`
}

func decodeIn(raw json.RawMessage, out any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &RemoteError{Code: "bad_request", Message: "payload tidak valid: " + err.Error()}
	}
	return nil
}

func mapEngineError(err error) error {
	var ue *engine.UnsupportedError
	if errors.As(err, &ue) {
		return &RemoteError{Code: "engine_unsupported", Message: ue.Error()}
	}
	var ude *engine.UpdateError
	if errors.As(err, &ude) {
		return &RemoteError{Code: ude.Code, Message: ude.Error()}
	}
	return err
}

func (s *server) verifyUnboundHealth(ctx context.Context) error {
	if s.deps.Engine == nil {
		return nil
	}
	_, _ = s.deps.Env.Run(ctx, "/usr/bin/sleep", "1") // an immediate crash still looks active right after systemctl returns
	sup, err := s.deps.Engine.CheckSupervision(ctx)
	if err != nil {
		return fmt.Errorf("cek kesehatan Unbound gagal: %w", err)
	}
	if !sup.Active || !sup.Supervised {
		detail := strings.Join(sup.Details, "; ")
		if detail == "" {
			detail = "unbound tidak aktif atau tidak tersupervisi"
		}
		return errors.New(detail)
	}
	return nil
}

func (s *server) recordCrashEvidence(ctx context.Context) {
	if s.deps.Evidence == nil || s.deps.DB == nil {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
	defer cancel()
	ev, err := engine.Collect(cctx, s.deps.Evidence)
	if err != nil {
		s.deps.Logger.Error("collect crash evidence", "err", err)
		return
	}
	if err := engine.WriteEvent(cctx, s.deps.DB, ev); err != nil {
		s.deps.Logger.Error("write crash event", "err", err)
	}
}

func (s *server) handleEngineSupport(ctx context.Context, conn net.Conn) {
	if s.deps.Engine == nil {
		s.respond(conn, nil, &RemoteError{Code: "unavailable", Message: "engine checker not configured"})
		return
	}
	sup, err := s.deps.Engine.Check(ctx)
	if err != nil {
		s.respond(conn, nil, mapEngineError(err))
		return
	}
	s.respond(conn, sup, nil)
}

func (s *server) handleEngineSupervision(ctx context.Context, conn net.Conn) {
	if s.deps.Engine == nil {
		s.respond(conn, nil, &RemoteError{Code: "unavailable", Message: "engine checker not configured"})
		return
	}
	sup, err := s.deps.Engine.CheckSupervision(ctx)
	if err != nil {
		s.respond(conn, nil, &RemoteError{Code: "supervision_check_failed", Message: err.Error()})
		return
	}
	s.respond(conn, sup, nil)
}

func (s *server) handleEngineStatus(ctx context.Context, conn net.Conn) {
	if s.deps.Engine == nil {
		s.respond(conn, nil, &RemoteError{Code: "unavailable", Message: "engine checker not configured"})
		return
	}
	var st EngineStatus
	sup, err := s.deps.Engine.Check(ctx)
	st.Support = sup
	if err != nil {
		st.SupportError = err.Error()
	}
	supv, err := s.deps.Engine.CheckSupervision(ctx)
	st.Supervision = supv
	if err != nil {
		st.SupervisionError = err.Error()
	}
	s.respond(conn, st, nil)
}

func (s *server) handleEngineCrash(ctx context.Context, conn net.Conn) {
	if s.deps.Evidence == nil || s.deps.DB == nil {
		s.respond(conn, nil, &RemoteError{Code: "unavailable", Message: "evidence source or database not configured"})
		return
	}
	ev, err := engine.Collect(ctx, s.deps.Evidence)
	if err != nil {
		s.respond(conn, nil, &RemoteError{Code: "evidence_failed", Message: err.Error()})
		return
	}
	if err := engine.WriteEvent(ctx, s.deps.DB, ev); err != nil {
		s.respond(conn, nil, &RemoteError{Code: "event_failed", Message: err.Error()})
		return
	}
	s.respond(conn, ev, nil)
}

func (s *server) handleEngineUpdate(ctx context.Context, conn net.Conn, req Request) {
	var in engine.UpdateRequest
	if err := decodeIn(req.In, &in); err != nil {
		s.respond(conn, nil, err)
		return
	}
	if s.deps.Updater == nil {
		s.respond(conn, nil, &RemoteError{Code: "unavailable", Message: "engine updater not configured"})
		return
	}
	// The candidates run as root, so the web user must not be able to supply them.
	for _, p := range []string{"", "unbound", "unbound-checkconf", "unbound-control", "bin", "sbin",
		"bin/unbound", "bin/unbound-checkconf", "bin/unbound-control",
		"sbin/unbound", "sbin/unbound-checkconf", "sbin/unbound-control"} {
		if err := rootOwned(filepath.Join(in.CandidateDir, p)); err != nil && (p == "" || !errors.Is(err, fs.ErrNotExist)) {
			s.respond(conn, nil, &RemoteError{Code: "invalid_candidate", Message: err.Error()})
			return
		}
	}
	if !s.lockApply() {
		s.respond(conn, nil, &RemoteError{Code: "busy", Message: "another mutating operation is in progress"})
		return
	}
	defer s.applyMu.Unlock()
	res, err := s.deps.Updater.Update(ctx, in, func(msg string) {
		s.deps.Logger.Info("engine update", "msg", msg)
	})
	s.recordEngineUpdateEvent(ctx, res, err)
	if err != nil {
		s.respond(conn, nil, mapEngineError(err))
		return
	}
	s.respond(conn, res, nil)
}

func (s *server) recordEngineUpdateEvent(ctx context.Context, res engine.UpdateResult, err error) {
	if s.deps.DB == nil {
		return
	}
	detail, _ := json.Marshal(map[string]any{
		"result": res,
		"error":  errorString(err),
	})
	severity := "info"
	title := "Pembaruan engine Unbound berhasil"
	if err != nil {
		severity = "warning"
		title = "Pembaruan engine Unbound gagal"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.deps.DB.ExecContext(ctx,
		`INSERT INTO events(ts, kind, severity, title, detail_json) VALUES(?,?,?,?,?)`,
		now, "engine_update", severity, title, string(detail))
	_, _ = s.deps.DB.ExecContext(ctx,
		`INSERT INTO audit(ts, actor_id, ip, action, entity, entity_id, summary, after_json, result) VALUES(?,?,?,?,?,?,?,?,?)`,
		now, 0, "", "engine.update", "engine", "", title, string(detail), resultString(err))
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func resultString(err error) string {
	if err != nil {
		return "failed"
	}
	return "ok"
}
