// Package migrate orchestrates the one-time move from the legacy panel:
// scan, report, confirm, backup, import to draft and optionally apply.
package migrate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"yasuradns/internal/legacyimport"
)

// ConfirmWord must be typed in interactive mode.
const ConfirmWord = "MIGRASI"

var (
	ErrAborted         = errors.New("migrasi dibatalkan; tidak ada yang diubah")
	ErrAlreadyImported = errors.New("impor sudah pernah dijalankan; gunakan --force untuk mengimpor ulang ke draft")
	ErrNoLegacy        = errors.New("panel lama tidak ditemukan; gunakan --force untuk mengimpor unbound.conf saja")
)

type Options struct {
	Yes, Apply, DryRun, Force bool
	ReportPath, BackupDir     string
	ExpectedRevision          *int64
}

type Result struct {
	BackupPath    string               `json:"backup_path,omitempty"`
	DraftRevision int64                `json:"draft_revision,omitempty"`
	Applied       bool                 `json:"applied"`
	Report        legacyimport.Summary `json:"report"`
	RollbackHint  string               `json:"rollback_hint,omitempty"`
	Error         string               `json:"error,omitempty"`
}

// IO is the console and the host operations, each injectable for tests.
type IO struct {
	In  io.Reader
	Out io.Writer

	Collect  func(ctx context.Context, force bool) (legacyimport.Plan, error)
	Imported func(ctx context.Context) (bool, error)
	Backup   func(ctx context.Context, dir string) (string, error) // create and verify
	Import   func(ctx context.Context, p legacyimport.Plan, expected *int64) (int64, []string, error)
	Apply    func(ctx context.Context, revision int64) error
}

// Run executes the migration. Any error means a non-zero exit; legacy files are
// never written by any step.
func Run(ctx context.Context, opts Options, h IO) (res Result, err error) {
	// The report file is created first so a bad path fails before any change.
	if opts.ReportPath != "" {
		f, ferr := os.OpenFile(opts.ReportPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if ferr != nil {
			return res, fmt.Errorf("membuat file laporan: %w", ferr)
		}
		defer func() {
			if err != nil {
				res.Error = err.Error()
			}
			enc := json.NewEncoder(f)
			enc.SetIndent("", "  ")
			if werr := errors.Join(enc.Encode(res), f.Close()); werr != nil && err == nil {
				err = fmt.Errorf("menulis laporan: %w", werr)
			}
		}()
	}

	plan, err := h.Collect(ctx, opts.Force)
	if err != nil {
		return res, fmt.Errorf("pemindaian gagal: %w", err)
	}
	res.Report = plan.Summary()
	printReport(h.Out, res.Report)
	if !res.Report.Detected && !opts.Force {
		return res, ErrNoLegacy
	}
	if opts.DryRun {
		fmt.Fprintln(h.Out, "\nDry-run: tidak ada yang diubah.")
		return res, nil
	}
	done, err := h.Imported(ctx)
	if err != nil {
		return res, err
	}
	if done && !opts.Force {
		return res, ErrAlreadyImported
	}

	fmt.Fprintf(h.Out, "\nRencana: cadangkan ke %s, lalu impor ke draft", opts.BackupDir)
	if opts.Apply {
		fmt.Fprint(h.Out, ", lalu terapkan (Unbound akan direstart; DNS terhenti beberapa detik)")
	}
	fmt.Fprintln(h.Out, ". Panel lama tidak diubah.")
	if !opts.Yes {
		fmt.Fprintf(h.Out, "Ketik %s untuk melanjutkan: ", ConfirmWord)
		line, _ := bufio.NewReader(h.In).ReadString('\n')
		if strings.TrimSpace(line) != ConfirmWord {
			return res, ErrAborted
		}
	}

	if res.BackupPath, err = h.Backup(ctx, opts.BackupDir); err != nil {
		return res, fmt.Errorf("cadangan gagal, impor tidak dijalankan: %w", err)
	}
	res.RollbackHint = RollbackHint(res.BackupPath)
	fmt.Fprintln(h.Out, "Cadangan dibuat: "+res.BackupPath)

	var warnings []string
	if res.DraftRevision, warnings, err = h.Import(ctx, plan, opts.ExpectedRevision); err != nil {
		fmt.Fprintln(h.Out, res.RollbackHint)
		return res, fmt.Errorf("impor gagal, draft tidak berubah: %w", err)
	}
	res.Report.Warnings = warnings
	fmt.Fprintf(h.Out, "Draft revisi %d dibuat.\n", res.DraftRevision)
	list(h.Out, "Peringatan impor", warnings)

	if opts.Apply {
		if err = h.Apply(ctx, res.DraftRevision); err != nil {
			fmt.Fprintln(h.Out, res.RollbackHint)
			return res, fmt.Errorf("penerapan gagal (draft tetap tersimpan): %w", err)
		}
		res.Applied = true
		fmt.Fprintln(h.Out, "Konfigurasi diterapkan.")
	} else {
		fmt.Fprintln(h.Out, "Tinjau draft di panel, lalu terapkan dari halaman Maintenance.")
	}
	fmt.Fprintln(h.Out, res.RollbackHint)
	return res, nil
}

// RollbackHint tells the operator how to restore from the pre-migration archive.
func RollbackHint(path string) string {
	return fmt.Sprintf(`Rollback: hentikan yasuradns dan yasuradns-helper, lalu pulihkan dari %[1]s, contoh:
  tar -xzpf %[1]s -C / --strip-components=1 files/etc/unbound
lalu restart unbound dan aktifkan kembali vhost panel lama (docs/runbook.md).`, path)
}

func list(w io.Writer, title string, lines []string) {
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s:\n", title)
	for _, l := range lines {
		fmt.Fprintln(w, "  - "+l)
	}
}

func printReport(w io.Writer, s legacyimport.Summary) {
	fmt.Fprintln(w, "Laporan impor panel lama")
	if !s.Detected {
		fmt.Fprintln(w, "Panel lama tidak ditemukan.")
	}
	var files []string
	for _, f := range s.Files {
		line := fmt.Sprintf("%s [%s] %s: %d entri", f.Path, f.Kind, f.Status, f.Count)
		if f.Message != "" {
			line += " (" + f.Message + ")"
		}
		for _, k := range f.Skipped {
			line += fmt.Sprintf("\n      baris %d: %s %s", k.Line, k.Reason, k.Value)
		}
		files = append(files, line)
	}
	list(w, "File", files)
	var counts []string
	for _, k := range []string{"whitelist", "blacklist", "blocklist_sources", "clients", "lamanlabuh", "forwarder_zones",
		"parent_resolvers", "hosts", "favorites", "users", "bloomfilter_zones"} {
		counts = append(counts, fmt.Sprintf("%s: %d", k, s.Counts[k]))
	}
	list(w, "Akan diimpor", counts)
	var users, conflicts []string
	for _, u := range s.Users {
		users = append(users, fmt.Sprintf("%s -> %s (nonaktif, wajib reset kata sandi)", u.Username, u.Role))
	}
	list(w, "Pemetaan peran", users)
	for _, c := range s.Conflicts {
		conflicts = append(conflicts, fmt.Sprintf("%s %s: %s", c.Kind, c.Value, c.Reason))
	}
	list(w, "Konflik", conflicts)
	list(w, "Direktif tak dimodelkan (disalin ke panel-custom.conf)", s.Unmodeled)
	list(w, "Direktif yang dikelola panel (tidak disalin)", s.Stripped)
	list(w, "Peringatan", s.Warnings)
	list(w, "Catatan", s.Notes)
}
