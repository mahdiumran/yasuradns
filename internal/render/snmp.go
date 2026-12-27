package render

import (
	"fmt"
	"strings"

	"yasuradns/internal/configstate"
)

func RenderSNMP(s configstate.State) ([]byte, error) {
	if err := validateBoolSetting(s.Settings, "snmp_enabled"); err != nil {
		return nil, err
	}
	if !settingBool(s.Settings, "snmp_enabled", false) {
		return []byte(Header), nil
	}
	community := strings.TrimSpace(s.Settings["snmp_community"])
	if !validCommunity(community) {
		if community == "" {
			return nil, fmt.Errorf("SNMP is enabled but snmp_community is empty")
		}
		return nil, fmt.Errorf("invalid SNMP community")
	}
	if !plainCommunity(community) {
		// net-snmp reads a double-quoted token verbatim, so # and @ stay part of it.
		community = `"` + community + `"`
	}
	return []byte(Header +
		"agentaddress udp:161\n" +
		"rocommunity " + community + " 0.0.0.0/0\n" +
		"agentaddress udp6:161\n" +
		"rocommunity6 " + community + " ::/0\n"), nil
}

// validCommunity accepts printable ASCII without spaces, quotes or backslashes.
func validCommunity(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

func plainCommunity(s string) bool {
	for _, r := range s {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || strings.ContainsRune("_.-", r)) {
			return false
		}
	}
	return true
}
