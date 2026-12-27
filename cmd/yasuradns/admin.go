package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"yasuradns/internal/audit"
	"yasuradns/internal/auth"
	"yasuradns/internal/db"
)

const adminUsage = "penggunaan: yasuradns admin set-password [--username admin] [--disable-2fa] [--db FILE]"

// Same rule as the web panel's user form.
var usernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

// runAdmin creates or recovers a superuser from the server console: the only
// way to get the first production account and out of a lockout.
func runAdmin(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] != "set-password" {
		return errors.New(adminUsage)
	}
	fl := flag.NewFlagSet("yasuradns admin set-password", flag.ContinueOnError)
	username := fl.String("username", "admin", "nama pengguna")
	disable2FA := fl.Bool("disable-2fa", false, "matikan 2FA akun (pemulihan)")
	dbPath := fl.String("db", envOr("YASURADNS_DB", "/var/lib/yasuradns/yasuradns.db"), "sqlite database path")
	if err := fl.Parse(args[1:]); err != nil {
		return err
	}
	name := strings.TrimSpace(*username)
	if fl.NArg() > 0 || !usernameRe.MatchString(name) {
		return errors.New(adminUsage)
	}
	// Creating it here could leave it owned by root and unusable by the service.
	if _, err := os.Stat(*dbPath); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("basis data %s belum ada: jalankan install.sh lalu start yasuradns.service", *dbPath)
	}
	password, err := readPassword(in, out)
	if err != nil {
		return err
	}
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("kata sandi harus 12 sampai 1024 karakter")
	}
	hash, err := auth.Hash(password)
	if err != nil {
		return err
	}
	ctx := context.Background()
	d, err := db.OpenAndMigrate(ctx, *dbPath)
	if err != nil {
		return err
	}
	defer d.Close()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO users(username,password_hash,role,pw_version,created_at,updated_at) VALUES(?,?,'superuser',1,?,?)
		ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, role='superuser', disabled=0,
		pw_version=pw_version+1, updated_at=excluded.updated_at`, name, hash, now, now); err != nil {
		return err
	}
	var id int64
	var totp bool
	if err := tx.QueryRowContext(ctx, `SELECT id, totp_enabled FROM users WHERE username=?`, name).Scan(&id, &totp); err != nil {
		return err
	}
	stmts := []string{`DELETE FROM sessions WHERE user_id=?`, `DELETE FROM mfa_challenges WHERE user_id=?`}
	if *disable2FA {
		stmts = append(stmts, `DELETE FROM recovery_codes WHERE user_id=?`,
			`UPDATE users SET totp_enabled=0, totp_secret_enc='', totp_last_step=0 WHERE id=?`)
	}
	for _, q := range stmts {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	// Lockouts are per source IP, so console recovery clears them all.
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_attempts WHERE ok=0`); err != nil {
		return err
	}
	if err := audit.Write(ctx, tx, audit.Entry{
		IP: "console", Action: "user.console_set_password", Entity: "user", EntityID: fmt.Sprint(id),
		Summary: "kata sandi superuser " + name + " diatur dari konsol", Result: "ok",
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "Superuser %s aktif; kata sandi diatur, sesi dicabut, lockout dibersihkan.\n", name)
	if totp && !*disable2FA {
		fmt.Fprintln(out, "2FA akun ini masih aktif; tambahkan --disable-2fa bila perangkatnya hilang.")
	}
	return nil
}

// readPassword prompts twice without echo on a terminal, else reads one line.
func readPassword(in io.Reader, out io.Writer) (string, error) {
	r := bufio.NewReader(in)
	line := func() (string, error) {
		s, err := r.ReadString('\n')
		if err != nil && !(errors.Is(err, io.EOF) && s != "") {
			return "", errors.New("kata sandi tidak terbaca")
		}
		return strings.TrimRight(s, "\r\n"), nil
	}
	f, ok := in.(*os.File)
	if !ok {
		return line()
	}
	old, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil { // a pipe or file
		return line()
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(int(f.Fd()), unix.TCSETS, &quiet); err != nil {
		return "", err
	}
	defer unix.IoctlSetTermios(int(f.Fd()), unix.TCSETS, old)
	fmt.Fprint(out, "Kata sandi baru (min. 12 karakter): ")
	first, err := line()
	if err != nil {
		return "", err
	}
	fmt.Fprint(out, "\nUlangi: ")
	second, err := line()
	fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("kata sandi tidak sama")
	}
	return first, nil
}
