package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"yasuradns/internal/backup"
)

const keepBackups = 3

var (
	stopUnits  = []string{"yasuradns-metrics.timer", "yasuradns-metrics.service", "yasuradns.service", "yasuradns-helper.service"}
	startUnits = []string{"yasuradns-helper.service", "yasuradns.service", "yasuradns-metrics.timer"}
)

// DefaultPaths lists what install.sh overwrites, besides the database.
func DefaultPaths() []string {
	const units = "/etc/systemd/system/"
	return []string{
		"/usr/local/sbin/yasuradns",
		units + "yasuradns.service", units + "yasuradns-helper.service", units + "yasuradns-update@.service",
		units + "yasuradns-metrics.service", units + "yasuradns-metrics.timer", units + "yasuradns-tproxy-routing.service",
		units + "yasuradns-smartdns.service", "/usr/local/sbin/yasuradns-smartdns",
		units + "unbound.service.d/10-yasuradns.conf",
		"/etc/nginx/sites-available/yasuradns", "/etc/nginx/sites-available/yasuradns-staging",
	}
}

// Updater replaces the running panel. It must not run inside a yasuradns unit it
// stops; yasuradns-update@.service is its own unit. Unbound keeps running;
// install.sh restarts it only after rebuilding a changed engine.
type Updater struct {
	Source    Source
	Current   string
	DB        string
	Paths     []string
	BackupDir string
	// Idle reports why the update must wait (e.g. a running apply job).
	Idle    func(ctx context.Context) error
	Run     func(ctx context.Context, name string, args ...string) error
	Healthy func(ctx context.Context, version string) error
	Log     func(format string, args ...any)
}

func (u *Updater) systemctl(ctx context.Context, verb string, units ...string) error {
	return u.Run(ctx, "systemctl", append([]string{verb}, units...)...)
}

// Update installs version, or leaves/restores the previous one and returns an error.
func (u *Updater) Update(ctx context.Context, version string) error {
	if !Newer(version, u.Current) {
		return fmt.Errorf("versi %s tidak lebih baru dari %s", version, u.Current)
	}
	work, err := os.MkdirTemp("", "yasuradns-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	u.Log("mengunduh dan memeriksa rilis v%s", version)
	pkg, err := u.Source.Download(ctx, version, work)
	if err != nil {
		return err
	}
	if err := u.Run(ctx, "tar", "-xzf", pkg, "-C", work, "--no-same-owner"); err != nil {
		return fmt.Errorf("mengekstrak paket: %w", err)
	}
	if err := u.Idle(ctx); err != nil {
		return err
	}

	// Past this point the panel is down, so finish even if the caller gives up.
	ctx = context.WithoutCancel(ctx)
	u.Log("menghentikan panel (DNS tetap berjalan)")
	if err := u.systemctl(ctx, "stop", stopUnits...); err != nil {
		return errors.Join(fmt.Errorf("menghentikan panel: %w", err), u.systemctl(ctx, "start", startUnits...))
	}
	_, archive, err := backup.Create(ctx, backup.CreateOptions{
		Paths: append(slices.Clone(u.Paths), u.DB), Dir: u.BackupDir, SQLite: []string{u.DB},
	})
	if err != nil {
		return errors.Join(fmt.Errorf("membuat cadangan: %w", err), u.systemctl(ctx, "start", startUnits...))
	}
	u.Log("cadangan: %s", archive)

	err = u.Run(ctx, "bash", filepath.Join(work, "yasuradns", "install.sh"))
	if err == nil {
		err = u.Healthy(ctx, version)
	}
	if err == nil {
		u.prune()
		return nil
	}
	err = fmt.Errorf("memasang v%s: %w", version, err)
	u.Log("%v; memulihkan v%s", err, u.Current)
	if rerr := u.rollback(ctx, archive); rerr != nil {
		return errors.Join(err, fmt.Errorf("PEMULIHAN GAGAL, pulihkan manual dari %s: %w", archive, rerr))
	}
	return fmt.Errorf("%w (v%s sudah dipulihkan)", err, u.Current)
}

func (u *Updater) rollback(ctx context.Context, archive string) error {
	if err := u.systemctl(ctx, "stop", stopUnits...); err != nil {
		return err
	}
	// A leftover WAL from the new version would be replayed into the restored database.
	for _, side := range []string{"-wal", "-shm"} {
		if err := os.Remove(u.DB + side); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if _, err := backup.Restore(ctx, archive, backup.RestoreOptions{
		Confirm: backup.RestoreConfirm, Allowed: append(slices.Clone(u.Paths), u.DB),
	}); err != nil {
		return err
	}
	if err := u.systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := u.systemctl(ctx, "start", startUnits...); err != nil {
		return err
	}
	return u.Healthy(ctx, u.Current)
}

// prune keeps the newest archives; names sort by time.
func (u *Updater) prune() {
	old, _ := filepath.Glob(filepath.Join(u.BackupDir, "yasuradns-backup-*.tar.gz"))
	slices.Sort(old)
	for len(old) > keepBackups {
		if err := os.Remove(old[0]); err != nil {
			u.Log("menghapus cadangan lama: %v", err)
		}
		old = old[1:]
	}
}

// WaitHealthy retries check until it passes or the time is up.
func WaitHealthy(ctx context.Context, limit time.Duration, check func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		err := check(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("panel tidak sehat: %w", err)
		case <-time.After(time.Second):
		}
	}
}
