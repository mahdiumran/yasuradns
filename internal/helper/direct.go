package helper

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"yasuradns/internal/apply"
	"yasuradns/internal/engine"
)

// DirectCaller invokes helper operations in-process. It is used by dev mode
// (where no privileged helper daemon is running) and by the boot-time
// policy-routing command. Callers must only pass typed operation inputs.
type DirectCaller struct {
	Deps Deps
}

func newRuntimeServer(deps Deps) *server {
	if deps.Env == nil {
		deps.Env = apply.LocalEnv{}
	}
	s := &server{
		deps:         deps,
		controlBin:   deps.ControlBin,
		systemctlBin: deps.SystemctlBin,
	}
	if s.controlBin == "" {
		s.controlBin = "/usr/local/sbin/unbound-control"
	}
	if s.systemctlBin == "" {
		s.systemctlBin = engine.SystemctlPath
	}
	return s
}

func (d DirectCaller) Call(ctx context.Context, op string, in, out any) error {
	s := newRuntimeServer(d.Deps)
	raw := json.RawMessage("{}")
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		raw = b
	}
	var (
		result any
		err    error
	)
	switch op {
	case OpNftApply:
		var x NftApplyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.nftApply(ctx, x)
		}
	case OpNftVerify:
		var x NftVerifyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.nftVerify(ctx, x)
		}
	case OpTProxyApply:
		var x TProxyApplyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.tproxyApply(ctx, x)
		}
	case OpTProxyVerify:
		var x TProxyVerifyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.tproxyVerify(ctx, x)
		}
	case OpTProxyCleanup:
		var x TProxyCleanupInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.tproxyCleanup(ctx, x)
		}
	case OpTProxyRoutes:
		var x TProxyRoutesInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.tproxyRoutesApply(ctx, x)
		}
	case OpTProxyRouteVer:
		var x TProxyRoutesInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.tproxyRoutesVerify(ctx, x)
		}
	case OpTProxyRoutesCleanup:
		var x TProxyRoutesInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.tproxyRoutesCleanup(ctx, x)
		}
	case OpUnboundZones:
		var x UnboundZonesInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.unboundZonesList(ctx, x)
		}
	case OpUnboundZoneRem:
		var x UnboundZoneRemoveInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.unboundZoneRemove(ctx, x)
		}
	case OpSNMPApply:
		var x SNMPApplyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.snmpApply(ctx, x)
		}
	case OpSmartDNSApply:
		var x SmartDNSApplyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.smartDNSApply(ctx, x)
		}
	case OpSmartDNSMaintain:
		var x SmartDNSMaintainInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.smartDNSMaintain(ctx, x)
		}
	case OpFail2banStatus:
		var x Fail2banStatusInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.fail2banStatus(ctx, x)
		}
	case OpFail2banUnban:
		var x Fail2banUnbanInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.fail2banUnban(ctx, x)
		}
	case OpFail2banConf:
		var x Fail2banApplyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.fail2banApplyConfig(ctx, x)
		}
	case OpPortStatus:
		result, err = s.portStatus(ctx)
	case OpPortApply:
		var x PortApplyInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.portApply(ctx, x)
		}
	case OpStatsDump:
		result, err = s.statsDump(ctx)
	case OpStatsClients:
		result, err = s.statsClients(ctx)
	case OpRequestsTail:
		var x RequestsTailInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.requestsTail(x)
		}
	case OpStatsReset:
		var x StatsResetInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.statsReset(ctx, x)
		}
	case OpServiceReload:
		result, err = s.serviceReload(ctx)
	case OpServiceRestart:
		result, err = s.serviceRestart(ctx)
	case OpLogsClear:
		result, err = s.logsClear()
	case OpMaintReboot:
		result, err = s.maintReboot(ctx)
	case OpPanelUpdateCheck:
		result, err = s.panelUpdateCheck(ctx)
	case OpPanelUpdateStart:
		var x PanelUpdateInput
		if err = decodeIn(raw, &x); err == nil {
			result, err = s.panelUpdate(ctx, x)
		}
	case OpImportScan, OpImportApply, OpBackupCreate, OpBackupRestore:
		result, err = s.migrationOp(ctx, op, raw)
	default:
		return &RemoteError{Code: "unknown_op", Message: "unknown operation: " + op}
	}
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// TProxyRoutesAction runs apply/verify/cleanup for the persistent boot-time
// routing unit without going through the helper socket. It shares the exact
// typed route operations and ownership markers used by the daemon.
func TProxyRoutesAction(ctx context.Context, env apply.Env, db *sql.DB, action string, families []string) (any, error) {
	if action == "" {
		action = "apply"
	}
	s := newRuntimeServer(Deps{Env: env, DB: db, SystemctlBin: engine.SystemctlPath})
	in := TProxyRoutesInput{Families: families}
	switch action {
	case "apply":
		return s.tproxyRoutesApply(ctx, in)
	case "verify":
		return s.tproxyRoutesVerify(ctx, in)
	case "cleanup":
		return s.tproxyRoutesCleanup(ctx, in)
	default:
		return nil, fmt.Errorf("aksi tproxy-routes tidak dikenal: %s", action)
	}
}
