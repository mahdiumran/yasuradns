package helper

import (
	"context"
	"strings"
)

const snmpUnit = "snmpd.service"

type SNMPApplyInput struct {
	Enabled bool `json:"enabled"`
}

type SNMPApplyResult struct {
	OK        bool   `json:"ok"`
	Available bool   `json:"available"`
	Changed   bool   `json:"changed"`
	Enabled   bool   `json:"enabled"`
	Detail    string `json:"detail"`
}

// snmpApply toggles the packaged SNMP daemon without ever touching the
// community string. A missing package is deliberately a successful no-op, as
// the legacy panel behaved the same way.
func (s *server) snmpApply(ctx context.Context, in SNMPApplyInput) (SNMPApplyResult, error) {
	res := SNMPApplyResult{OK: true}
	out, err := s.deps.Env.Run(ctx, s.systemctl(), "is-enabled", snmpUnit)
	errDetail := errText(err)
	if unitMissingOutput(out + " " + errDetail) {
		res.Available = false
		res.Detail = "snmpd tidak terpasang (no-op)"
		return res, nil
	}
	if err != nil && !systemdUnitState(out) {
		return res, &RemoteError{Code: "snmp_apply_failed", Message: strings.TrimSpace(out + " " + errDetail)}
	}
	res.Available = true

	action := "disable"
	if in.Enabled {
		action = "enable"
	}
	out, err = s.deps.Env.Run(ctx, s.systemctl(), action, "--now", snmpUnit)
	if err != nil {
		return res, &RemoteError{Code: "snmp_apply_failed", Message: strings.TrimSpace(out + " " + err.Error())}
	}
	res.Changed = true
	res.Enabled = in.Enabled

	activeOut, activeErr := s.deps.Env.Run(ctx, s.systemctl(), "is-active", snmpUnit)
	active := strings.TrimSpace(activeOut)
	if in.Enabled {
		if activeErr != nil || active != "active" {
			return res, &RemoteError{Code: "snmp_apply_failed", Message: "snmpd tidak aktif setelah enable: " + strings.TrimSpace(activeOut+" "+errText(activeErr))}
		}
		enabledOut, enabledErr := s.deps.Env.Run(ctx, s.systemctl(), "is-enabled", snmpUnit)
		enabled := strings.TrimSpace(enabledOut)
		if enabledErr != nil || (enabled != "enabled" && enabled != "enabled-runtime" && enabled != "linked" && enabled != "linked-runtime") {
			return res, &RemoteError{Code: "snmp_apply_failed", Message: "snmpd tidak enabled setelah enable: " + strings.TrimSpace(enabledOut+" "+errText(enabledErr))}
		}
		res.Detail = "snmpd aktif"
	} else {
		if activeErr == nil || (active != "inactive" && active != "failed") {
			return res, &RemoteError{Code: "snmp_apply_failed", Message: "status snmpd tidak dapat diverifikasi setelah disable: " + strings.TrimSpace(activeOut+" "+errText(activeErr))}
		}
		enabledOut, enabledErr := s.deps.Env.Run(ctx, s.systemctl(), "is-enabled", snmpUnit)
		enabled := strings.TrimSpace(enabledOut)
		if enabledErr == nil || (enabled != "disabled" && enabled != "masked" && enabled != "masked-runtime") {
			return res, &RemoteError{Code: "snmp_apply_failed", Message: "snmpd masih enabled setelah disable: " + strings.TrimSpace(enabledOut+" "+errText(enabledErr))}
		}
		res.Detail = "snmpd nonaktif"
	}
	return res, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func systemdUnitState(out string) bool {
	switch strings.ToLower(strings.TrimSpace(out)) {
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "static", "indirect",
		"disabled", "masked", "masked-runtime", "alias", "generated", "transient", "bad":
		return true
	}
	return false
}
