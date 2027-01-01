package helper

import (
	"encoding/json"

	"yasuradns/internal/apply"
)

// Closed operation enum shared by server and clients. Milestones extend this
// list; unknown names are rejected.
const (
	OpVersion             = "version"
	OpConfigApply         = "config.apply"
	OpServiceReload       = "service.reload"
	OpServiceRestart      = "service.restart"
	OpStatsDump           = "stats.dump"
	OpStatsClients        = "stats.clients"
	OpStatsReset          = "stats.reset"
	OpRequestsTail        = "requests.tail"
	OpDriftCheck          = "drift.check"
	OpEngineSupport       = "engine.support_check"
	OpEngineStatus        = "engine.status"
	OpEngineSupervision   = "engine.supervision_check"
	OpEngineCrash         = "engine.record_crash"
	OpEngineUpdate        = "engine.update"
	OpBlocklistUpd        = "blocklist.update"
	OpCDBValidate         = "cdb.validate"
	OpCDBSwap             = "cdb.swap"
	OpCDBRollback         = "cdb.rollback"
	OpUnboundLookup       = "unbound.lookup"
	OpUnboundZones        = "unbound.zones.list"
	OpUnboundZoneRem      = "unbound.zone.remove"
	OpNftApply            = "nft.apply"
	OpNftVerify           = "nft.verify"
	OpTProxyApply         = "tproxy.apply"
	OpTProxyVerify        = "tproxy.verify"
	OpTProxyCleanup       = "tproxy.cleanup"
	OpTProxyRoutes        = "tproxy.routes.apply"
	OpTProxyRouteVer      = "tproxy.routes.verify"
	OpTProxyRoutesCleanup = "tproxy.routes.cleanup"
	OpSNMPApply           = "snmp.apply"
	OpSmartDNSApply       = "smartdns.apply"
	OpSmartDNSMaintain    = "smartdns.maintain"
	OpFail2banStatus      = "fail2ban.status"
	OpFail2banUnban       = "fail2ban.unban"
	OpFail2banConf        = "fail2ban.apply_config"
	OpPortStatus          = "port.status"
	OpPortApply           = "port.apply"
	OpPortValidate        = "port.validate"
	OpPortApplyWeb        = "port.apply_web"
	OpPortApplySSH        = "port.apply_ssh"
	OpLogsClear           = "logs.clear"
	OpMaintReset          = "maintenance.reset"
	OpMaintReboot         = "maintenance.reboot"
	OpPanelUpdateCheck    = "panel.update_check"
	OpPanelUpdateStart    = "panel.update"
	OpImportScan          = "import.scan"
	OpImportApply         = "import.apply"
	OpBackupCreate        = "backup.create"
	OpBackupRestore       = "backup.restore"
)

type Frame struct {
	Type   string           `json:"type"` // step|log|result|error
	Step   *apply.Step      `json:"step,omitempty"`
	Text   string           `json:"text,omitempty"`
	Result *json.RawMessage `json:"result,omitempty"`
	Error  string           `json:"error,omitempty"`
	Code   string           `json:"code,omitempty"`
}

type Request struct {
	Op    string          `json:"op"`
	Token string          `json:"token,omitempty"`
	Apply *apply.Request  `json:"apply,omitempty"`
	In    json.RawMessage `json:"in,omitempty"`
}

type VersionInfo struct {
	Version string `json:"version"`
}

// RemoteError represents an error frame returned by the helper.
type RemoteError struct {
	Code    string
	Message string
}

func (e *RemoteError) ProblemCode() string { return e.Code }
func (e *RemoteError) Error() string {
	if e.Code != "" {
		return e.Code + ": " + e.Message
	}
	return e.Message
}
