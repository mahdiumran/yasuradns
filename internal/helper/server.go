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
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"yasuradns/internal/apply"
	"yasuradns/internal/engine"
	"yasuradns/internal/render"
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
	Paths        render.Paths
	Migration    *MigrationDeps // nil disables the import and backup ops
	// ClientUID is the unprivileged web user allowed to connect besides root;
	// SocketGID owns the socket (mode 0660). Zero means root only.
	ClientUID uint32
	SocketGID uint32
}

type server struct {
	deps         Deps
	token        string
	applyMu      sync.Mutex
	ownershipMu  sync.Mutex
	tproxyOwned  map[string]string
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
		allowedUIDs:  map[uint32]bool{0: true, uint32(os.Getuid()): true, deps.ClientUID: true},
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
	go trimQueryLogLoop(ctx, s.deps.Paths.QueryLog(), time.Minute)
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if deps.SocketGID != 0 {
		if err := os.Chown(socket, -1, int(deps.SocketGID)); err != nil {
			return err
		}
	}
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

// PeerUID returns the uid of the process on the other end of a unix socket.
func PeerUID(conn net.Conn) (uint32, error) {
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
	uid, err := PeerUID(conn)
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
		// Never the caller's choice: these are the files root overwrites.
		req.Apply.Paths = s.deps.Paths
		if err := checkSnippet(s.deps.Paths, req.Apply.State.Settings["panel_custom_conf"]); err != nil {
			s.respond(conn, nil, err)
			return
		}
		if !s.lockApply() {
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
		res, err := s.serviceReload(ctx)
		s.respond(conn, res, err)
	case OpServiceRestart:
		res, err := s.serviceRestart(ctx)
		s.respond(conn, res, err)
	case OpLogsClear:
		res, err := s.logsClear()
		s.respond(conn, res, err)
	case OpMaintReboot:
		res, err := s.maintReboot(ctx)
		s.respond(conn, res, err)
	case OpPanelUpdateCheck:
		res, err := s.panelUpdateCheck(ctx)
		s.respond(conn, res, err)
	case OpPanelUpdateStart:
		var in PanelUpdateInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.panelUpdate(ctx, in)
		s.respond(conn, res, err)
	case OpStatsDump:
		res, err := s.statsDump(ctx)
		s.respond(conn, res, err)
	case OpStatsClients:
		res, err := s.statsClients(ctx)
		s.respond(conn, res, err)
	case OpRequestsTail:
		var in RequestsTailInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.requestsTail(in)
		s.respond(conn, res, err)
	case OpStatsReset:
		var in StatsResetInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.statsReset(ctx, in)
		s.respond(conn, res, err)
	case OpBlocklistUpd:
		s.handleBlocklistUpdate(ctx, conn, req)
	case OpCDBValidate:
		s.handleCDBValidate(ctx, conn, req)
	case OpCDBSwap:
		s.handleCDBSwap(ctx, conn, req)
	case OpCDBRollback:
		s.handleCDBRollback(ctx, conn, req)
	case OpNftApply:
		var in NftApplyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.nftApply(ctx, in)
		s.respond(conn, res, err)
	case OpNftVerify:
		var in NftVerifyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.nftVerify(ctx, in)
		s.respond(conn, res, err)
	case OpTProxyApply:
		var in TProxyApplyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.tproxyApply(ctx, in)
		s.respond(conn, res, err)
	case OpTProxyVerify:
		var in TProxyVerifyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.tproxyVerify(ctx, in)
		s.respond(conn, res, err)
	case OpTProxyCleanup:
		var in TProxyCleanupInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.tproxyCleanup(ctx, in)
		s.respond(conn, res, err)
	case OpTProxyRoutes:
		var in TProxyRoutesInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.tproxyRoutesApply(ctx, in)
		s.respond(conn, res, err)
	case OpTProxyRouteVer:
		var in TProxyRoutesInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.tproxyRoutesVerify(ctx, in)
		s.respond(conn, res, err)
	case OpTProxyRoutesCleanup:
		var in TProxyRoutesInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.tproxyRoutesCleanup(ctx, in)
		s.respond(conn, res, err)
	case OpUnboundZones:
		var in UnboundZonesInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.unboundZonesList(ctx, in)
		s.respond(conn, res, err)
	case OpUnboundZoneRem:
		var in UnboundZoneRemoveInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.unboundZoneRemove(ctx, in)
		s.respond(conn, res, err)
	case OpSNMPApply:
		var in SNMPApplyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.snmpApply(ctx, in)
		s.respond(conn, res, err)
	case OpSmartDNSApply:
		var in SmartDNSApplyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.smartDNSApply(ctx, in)
		s.respond(conn, res, err)
	case OpSmartDNSMaintain:
		var in SmartDNSMaintainInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.smartDNSMaintain(ctx, in)
		s.respond(conn, res, err)
	case OpFail2banStatus:
		var in Fail2banStatusInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.fail2banStatus(ctx, in)
		s.respond(conn, res, err)
	case OpFail2banUnban:
		var in Fail2banUnbanInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.fail2banUnban(ctx, in)
		s.respond(conn, res, err)
	case OpFail2banConf:
		var in Fail2banApplyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.fail2banApplyConfig(ctx, in)
		s.respond(conn, res, err)
	case OpPortStatus:
		res, err := s.portStatus(ctx)
		s.respond(conn, res, err)
	case OpPortApply:
		var in PortApplyInput
		if err := decodeIn(req.In, &in); err != nil {
			s.respond(conn, nil, err)
			return
		}
		res, err := s.portApply(ctx, in)
		s.respond(conn, res, err)
	case OpImportScan, OpImportApply, OpBackupCreate, OpBackupRestore:
		if !s.lockApply() {
			s.respond(conn, nil, &RemoteError{Code: "busy", Message: "another apply is in progress"})
			return
		}
		defer s.applyMu.Unlock()
		res, err := s.migrationOp(ctx, req.Op, req.In)
		s.respond(conn, res, err)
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
		OpTProxyRoutesCleanup, OpSNMPApply, OpSmartDNSApply,
		OpFail2banStatus, OpFail2banUnban, OpFail2banConf, OpPortValidate, OpPortApplyWeb,
		OpPortApplySSH, OpMaintReset, OpImportScan, OpImportApply,
		OpBackupCreate, OpBackupRestore:
		return true
	}
	return false
}

func (s *server) systemctl() string {
	if s.systemctlBin != "" {
		return s.systemctlBin
	}
	if s.deps.SystemctlBin != "" {
		return s.deps.SystemctlBin
	}
	return engine.SystemctlPath
}

func (s *server) control() string {
	if s.controlBin != "" {
		return s.controlBin
	}
	if s.deps.ControlBin != "" {
		return s.deps.ControlBin
	}
	return "/usr/local/sbin/unbound-control"
}

// lockApply waits briefly: an operation answers its caller just before it
// releases applyMu, so the caller's next request may arrive a moment early.
func (s *server) lockApply() bool {
	for range 25 {
		if s.applyMu.TryLock() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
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

// ErrLocked means another helper or `yasuradns migrate --apply` holds the mutation lock.
var ErrLocked = errors.New("helper lain atau yasuradns migrate --apply sedang berjalan")

// LockMutations takes the cross-process lock that serializes the helper with
// `yasuradns migrate --apply`. It is held until the returned file is closed.
func LockMutations(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return f, nil
}
