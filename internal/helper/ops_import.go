package helper

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"

	"yasuradns/internal/audit"
	"yasuradns/internal/backup"
	"yasuradns/internal/engine"
	"yasuradns/internal/legacyimport"
)

// MigrationDeps fixes every path on the helper side: callers of the import and
// backup ops can never choose what the root process reads or writes.
type MigrationDeps struct {
	Scan        legacyimport.ScanOptions
	BackupPaths []string
	BackupDir   string
	SQLite      []string // yasuradns databases; snapshotted on backup, skipped on restore
}

type ImportScanOutput struct {
	ReportID int64                `json:"report_id"`
	Summary  legacyimport.Summary `json:"summary"`
	// CustomSnippet is the panel-custom.conf preview with secrets redacted.
	CustomSnippet string `json:"custom_snippet"`
}

type ImportApplyInput struct {
	ExpectedRevision *int64 `json:"expected_revision,omitempty"`
	ActorID          int64  `json:"actor_id,omitempty"`
	IP               string `json:"ip,omitempty"`
}

type ImportApplyOutput struct {
	DraftRevision int64    `json:"draft_revision"`
	Warnings      []string `json:"warnings,omitempty"`
}

type BackupCreateInput struct {
	ActorID int64  `json:"actor_id,omitempty"`
	IP      string `json:"ip,omitempty"`
}

type BackupCreateOutput struct {
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Items   int      `json:"items"`
	Missing []string `json:"missing,omitempty"`
}

type BackupRestoreInput struct {
	Name    string `json:"name"`    // archive file name inside the backup directory
	Confirm string `json:"confirm"` // backup.RestoreConfirm
	ActorID int64  `json:"actor_id,omitempty"`
	IP      string `json:"ip,omitempty"`
}

var secretLine = regexp.MustCompile(`(?m)^(\s*[a-z-]*(?:secret|password)[a-z-]*:).*$`)

func (s *server) migrationOp(ctx context.Context, op string, raw json.RawMessage) (any, error) {
	switch op {
	case OpImportApply:
		var in ImportApplyInput
		if err := decodeIn(raw, &in); err != nil {
			return nil, err
		}
		return s.importApply(ctx, in)
	case OpBackupCreate:
		var in BackupCreateInput
		if err := decodeIn(raw, &in); err != nil {
			return nil, err
		}
		return s.backupCreate(ctx, in)
	case OpBackupRestore:
		var in BackupRestoreInput
		if err := decodeIn(raw, &in); err != nil {
			return nil, err
		}
		return s.backupRestore(ctx, in)
	}
	return s.importScan(ctx)
}

func (s *server) migration() (*MigrationDeps, error) {
	if s.deps.Migration == nil || s.deps.DB == nil {
		return nil, &RemoteError{Code: "unavailable", Message: "impor/cadangan tidak dikonfigurasi"}
	}
	return s.deps.Migration, nil
}

func (s *server) collect(ctx context.Context) (legacyimport.Plan, error) {
	m, err := s.migration()
	if err != nil {
		return legacyimport.Plan{}, err
	}
	checker := s.deps.Engine
	if checker == nil { // DirectCaller
		checker = engine.NewChecker(s.deps.Env)
	}
	// An unsupported engine still reports which features it has.
	support, _ := checker.Check(ctx)
	p, err := legacyimport.Collect(ctx, m.Scan, support, legacyimport.HostMemory())
	if err != nil {
		return p, &RemoteError{Code: "import_scan_failed", Message: err.Error()}
	}
	return p, nil
}

func (s *server) importScan(ctx context.Context) (ImportScanOutput, error) {
	p, err := s.collect(ctx)
	if err != nil {
		return ImportScanOutput{}, err
	}
	out := ImportScanOutput{Summary: p.Summary(), CustomSnippet: secretLine.ReplaceAllString(p.Seed.CustomSnippet, "$1 [disembunyikan]")}
	// A stored report is what makes the panel offer the import pages.
	if out.Summary.Detected {
		out.ReportID, err = legacyimport.SaveReport(ctx, s.deps.DB, legacyimport.ReportScanned, out.Summary)
	}
	return out, err
}

// importApply re-reads the legacy files rather than trusting caller data.
func (s *server) importApply(ctx context.Context, in ImportApplyInput) (ImportApplyOutput, error) {
	p, err := s.collect(ctx)
	if err != nil {
		return ImportApplyOutput{}, err
	}
	rev, warnings, err := legacyimport.ApplyToDraft(ctx, s.deps.DB, p.Report, p.Mapped, p.Seed,
		legacyimport.ApplyOptions{ExpectedRevision: in.ExpectedRevision, ActorID: in.ActorID, IP: in.IP})
	if errors.Is(err, legacyimport.ErrStaleDraft) {
		return ImportApplyOutput{}, &RemoteError{Code: "stale_draft", Message: "data berubah, muat ulang"}
	}
	if err != nil {
		return ImportApplyOutput{}, &RemoteError{Code: "import_apply_failed", Message: err.Error()}
	}
	if err := ApproveSnippet(s.deps.Paths, p.Seed.CustomSnippet); err != nil {
		return ImportApplyOutput{}, &RemoteError{Code: "import_apply_failed", Message: err.Error()}
	}
	return ImportApplyOutput{DraftRevision: rev, Warnings: warnings}, nil
}

func (s *server) auditBackup(ctx context.Context, action, name, ip string, actor int64, err error) {
	result := "ok"
	if err != nil {
		result = "failed"
	}
	_ = audit.Write(context.WithoutCancel(ctx), s.deps.DB, audit.Entry{
		ActorID: actor, IP: ip, Action: action, Entity: "backup", EntityID: name, Summary: action + " " + name, Result: result,
	})
}

func (s *server) backupCreate(ctx context.Context, in BackupCreateInput) (BackupCreateOutput, error) {
	m, err := s.migration()
	if err != nil {
		return BackupCreateOutput{}, err
	}
	man, path, err := backup.Create(ctx, backup.CreateOptions{Paths: m.BackupPaths, Dir: m.BackupDir, SQLite: m.SQLite})
	if err == nil {
		err = backup.Verify(ctx, path)
	}
	out := BackupCreateOutput{Path: path, Items: len(man.Items), Missing: man.Missing}
	if path != "" {
		out.Name = filepath.Base(path)
	}
	s.auditBackup(ctx, "backup.create", out.Name, in.IP, in.ActorID, err)
	if err != nil {
		return BackupCreateOutput{}, &RemoteError{Code: "backup_failed", Message: err.Error()}
	}
	return out, nil
}

func (s *server) backupRestore(ctx context.Context, in BackupRestoreInput) (backup.RestoreResult, error) {
	m, err := s.migration()
	if err != nil {
		return backup.RestoreResult{}, err
	}
	if in.Name == "" || in.Name != filepath.Base(in.Name) {
		return backup.RestoreResult{}, &RemoteError{Code: "bad_request", Message: "nama arsip tidak valid"}
	}
	if in.Confirm != backup.RestoreConfirm {
		return backup.RestoreResult{}, &RemoteError{Code: "confirmation_required", Message: "ketik " + backup.RestoreConfirm}
	}
	// The running services hold the yasuradns database open.
	res, err := backup.Restore(ctx, filepath.Join(m.BackupDir, in.Name), backup.RestoreOptions{Confirm: in.Confirm, Allowed: m.BackupPaths, Skip: m.SQLite})
	s.auditBackup(ctx, "backup.restore", in.Name, in.IP, in.ActorID, err)
	if err != nil {
		return res, &RemoteError{Code: "restore_failed", Message: err.Error()}
	}
	return res, nil
}
