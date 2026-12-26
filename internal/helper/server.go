package helper

import (
	"bufio"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"dnsku/internal/apply"
	"dnsku/internal/engine"
)

type Deps struct {
	Applier      apply.Runner
	Version      string
	Logger       *slog.Logger
	Env          apply.Env
	ControlBin   string
	SystemctlBin string
	Engine       *engine.Checker
	Evidence     engine.EvidenceSource
	DB           *sql.DB
	Updater      *engine.Updater
}

type server struct {
	deps         Deps
	token        string
	applyMu      sync.Mutex
	allowedUIDs  map[uint32]bool
	controlBin   string
	systemctlBin string
}

func Serve(ctx context.Context, socket, tokenFile string, deps Deps) error {
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return fmt.Errorf("read helper token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 16 {
		return errors.New("helper token missing or too short")
	}
	if deps.Version == "" {
		deps.Version = "2.0.0"
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if deps.Env == nil {
		deps.Env = apply.LocalEnv{}
	}
	s := &server{
		deps:         deps,
		token:        token,
		allowedUIDs:  map[uint32]bool{0: true, uint32(os.Getuid()): true},
		controlBin:   deps.ControlBin,
		systemctlBin: deps.SystemctlBin,
	}
	if s.controlBin == "" {
		s.controlBin = "/usr/local/sbin/unbound-control"
	}
	if s.systemctlBin == "" {
		s.systemctlBin = engine.SystemctlPath
	}
	if s.deps.Engine == nil {
		s.deps.Engine = engine.NewChecker(s.deps.Env)
	}
	if s.deps.Evidence == nil && s.deps.DB != nil {
		src := engine.NewSystemEvidenceSource(s.deps.Env, s.deps.DB)
		src.SystemctlBin = s.systemctlBin
		s.deps.Evidence = src
	}
	if s.deps.Updater == nil && s.deps.Env != nil {
		s.deps.Updater = &engine.Updater{Runner: s.deps.Env, SystemctlBin: s.systemctlBin}
	}
	if err := os.MkdirAll(dir(socket), 0755); err != nil {
		return err
	}
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(socket, 0660); err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.handle(ctx, conn)
	}
}

func dir(path string) string {
	i := strings.LastIndexByte(path, '/')
	if i <= 0 {
		return "."
	}
	return path[:i]
}

func peerUID(conn net.Conn) (uint32, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	return cred.Uid, nil
}

func (s *server) handle(parent context.Context, conn net.Conn) {
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil || !s.allowedUIDs[uid] {
		_ = writeFrame(conn, Frame{Type: "error", Code: "unauthorized", Error: "peer not permitted"})
		return
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	if !sc.Scan() {
		return
	}
	var req Request
	if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
		_ = writeFrame(conn, Frame{Type: "error", Code: "bad_request", Error: "invalid json request"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.token)) != 1 {
		_ = writeFrame(conn, Frame{Type: "error", Code: "unauthorized", Error: "bad token"})
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	switch req.Op {
	case OpVersion:
		s.respond(conn, VersionInfo{Version: s.deps.Version}, nil)
	case OpConfigApply:
		if req.Apply == nil {
			s.respond(conn, nil, &RemoteError{Code: "bad_request", Message: "missing apply request"})
			return
		}
		if s.deps.Applier == nil {
			s.respond(conn, nil, &RemoteError{Code: "unavailable", Message: "applier not configured"})
			return
		}
		if !s.applyMu.TryLock() {
			s.respond(conn, nil, &RemoteError{Code: "busy", Message: "another apply is in progress"})
			return
		}
		defer s.applyMu.Unlock()
		res, err := s.deps.Applier.Apply(ctx, *req.Apply, func(st apply.Step) {
			_ = writeFrame(conn, Frame{Type: "step", Step: &st})
		})
		if err != nil {
			code := apply.ErrCode(err)
			if code == "activation_failed" || code == "supervision_failed" || code == "probe_failed" {
				s.recordCrashEvidence(ctx)
			}
			_ = writeFrame(conn, Frame{Type: "error", Code: code, Error: err.Error()})
			return
		}
		s.respond(conn, res, nil)
	case OpEngineSupport:
		s.handleEngineSupport(ctx, conn)
	case OpEngineSupervision:
		s.handleEngineSupervision(ctx, conn)
	case OpEngineStatus:
		s.handleEngineStatus(ctx, conn)
	case OpEngineCrash:
		s.handleEngineCrash(ctx, conn)
	case OpEngineUpdate:
		s.handleEngineUpdate(ctx, conn, req)
	case OpServiceReload:
		out, err := s.deps.Env.Run(ctx, s.controlBin, "reload")
		if err == nil {
			err = s.verifyUnboundHealth(ctx)
		}
		if err != nil {
			s.recordCrashEvidence(ctx)
			s.respond(conn, nil, &RemoteError{Code: "service_unhealthy", Message: strings.TrimSpace(out + " " + err.Error())})
			return
		}
		s.respond(conn, map[string]any{"ok": true, "output": strings.TrimSpace(out)}, nil)
	case OpServiceRestart:
		out, err := s.deps.Env.Run(ctx, s.systemctlBin, "restart", "unbound")
		if err == nil {
			err = s.verifyUnboundHealth(ctx)
		}
		if err != nil {
			s.recordCrashEvidence(ctx)
			s.respond(conn, nil, &RemoteError{Code: "service_unhealthy", Message: strings.TrimSpace(out + " " + err.Error())})
			return
		}
		s.respond(conn, map[string]any{"ok": true, "output": strings.TrimSpace(out)}, nil)
	case OpStatsDump:
		out, err := s.deps.Env.Run(ctx, s.controlBin, "stats")
		s.respond(conn, map[string]any{"output": out}, err)
	case OpStatsClients:
		out, err := s.deps.Env.Run(ctx, s.controlBin, "stats", "clients")
		s.respond(conn, map[string]any{"output": out}, err)
	case OpStatsReset:
		out, err := s.deps.Env.Run(ctx, s.controlBin, "stats_noreset")
		_ = out
		s.respond(conn, map[string]any{"ok": err == nil}, err)
	case OpBlocklistUpd:
		s.handleBlocklistUpdate(ctx, conn, req)
	case OpCDBValidate:
		s.handleCDBValidate(ctx, conn, req)
	case OpCDBSwap:
		s.handleCDBSwap(ctx, conn, req)
	case OpCDBRollback:
		s.handleCDBRollback(ctx, conn, req)
	default:
		if isKnownOp(req.Op) {
			s.respond(conn, nil, &RemoteError{Code: "not_implemented", Message: "operation not implemented in this milestone"})
			return
		}
		s.respond(conn, nil, &RemoteError{Code: "unknown_op", Message: "unknown operation: " + req.Op})
	}
}

func isKnownOp(op string) bool {
	switch op {
	case OpDriftCheck, OpEngineSupport, OpBlocklistUpd, OpCDBValidate, OpCDBSwap, OpCDBRollback,
		OpUnboundLookup, OpUnboundZones, OpUnboundZoneRem, OpNftApply, OpNftVerify,
		OpTProxyApply, OpTProxyVerify, OpTProxyCleanup, OpTProxyRoutes, OpTProxyRouteVer,
		OpFail2banStatus, OpFail2banUnban, OpFail2banConf, OpPortValidate, OpPortApplyWeb,
		OpPortApplySSH, OpMaintGraph, OpMaintReset, OpMaintReboot, OpImportScan, OpImportApply,
		OpBackupCreate, OpBackupRestore:
		return true
	}
	return false
}

func (s *server) respond(conn net.Conn, result any, err error) {
	if err != nil {
		code := ""
		var re *RemoteError
		if errors.As(err, &re) {
			code = re.Code
		}
		_ = writeFrame(conn, Frame{Type: "error", Code: code, Error: err.Error()})
		return
	}
	raw, merr := json.Marshal(result)
	if merr != nil {
		_ = writeFrame(conn, Frame{Type: "error", Code: "internal_error", Error: merr.Error()})
		return
	}
	rm := json.RawMessage(raw)
	_ = writeFrame(conn, Frame{Type: "result", Result: &rm})
}

func writeFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

var _ = time.Now
