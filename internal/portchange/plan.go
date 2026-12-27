// Package portchange holds the pure logic for guarded web/SSH port changes.
package portchange

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	KindWeb = "web"
	KindSSH = "ssh"
	// DefaultWeb / DefaultSSH are the ports used when no managed file defines one.
	DefaultWeb = 40443
	DefaultSSH = 22
)

// ValidatePortChange rejects ports that are out of range, reserved, or already
// listening (which includes the current port of the service being changed).
func ValidatePortChange(kind string, newPort int, currentListeners []int) error {
	if kind != KindWeb && kind != KindSSH {
		return errors.New("jenis port harus web atau ssh")
	}
	if newPort == 53 {
		return errors.New("port 53 dipakai layanan DNS")
	}
	if newPort < 1024 && !(kind == KindSSH && newPort == 22) {
		return errors.New("port harus 1024-65535" + map[bool]string{true: " (SSH juga boleh 22)", false: ""}[kind == KindSSH])
	}
	if newPort > 65535 {
		return errors.New("port harus 1024-65535")
	}
	for _, p := range currentListeners {
		if p == newPort {
			return fmt.Errorf("port %d sudah dipakai (port saat ini atau layanan lain)", newPort)
		}
	}
	return nil
}

var (
	vhostListen = regexp.MustCompile(`(?m)^(\s*listen\s+(?:\[::\]:)?)(\d+)(\s+ssl\s*;)`)
	dropinPort  = regexp.MustCompile(`(?m)^\s*Port\s+(\d+)\s*$`)
)

// VhostPort returns the port of the first `listen N ssl;` line.
func VhostPort(content string) (int, bool) {
	m := vhostListen.FindStringSubmatch(content)
	if m == nil {
		return 0, false
	}
	p, err := strconv.Atoi(m[2])
	return p, err == nil
}

// RewriteVhost changes only the `listen ... ssl;` port lines.
func RewriteVhost(content string, port int) (string, error) {
	if _, ok := VhostPort(content); !ok {
		return "", errors.New("baris listen tidak ditemukan di vhost yasuradns")
	}
	return vhostListen.ReplaceAllString(content, "${1}"+strconv.Itoa(port)+"${3}"), nil
}

func SSHDropin(port int) string {
	return "# Dikelola yasuradns; jangan ubah manual.\nPort " + strconv.Itoa(port) + "\n"
}

// DropinPort returns the port defined by yasuradns's sshd drop-in.
func DropinPort(content string) (int, bool) {
	m := dropinPort.FindStringSubmatch(strings.ReplaceAll(content, "\r", ""))
	if m == nil {
		return 0, false
	}
	p, err := strconv.Atoi(m[1])
	return p, err == nil
}
