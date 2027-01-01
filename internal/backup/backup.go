// Package backup writes and restores tar.gz snapshots of the files a migration
// or apply can change. It never deletes originals.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"yasuradns/internal/config"
)

const (
	DefaultDir = "/var/backups/yasuradns"
	// RestoreConfirm must be typed to restore.
	RestoreConfirm = "PULIHKAN"

	manifestName = "manifest.json"
	prefix       = "files"
	maxManifest  = 64 << 20

	typeFile    = "file"
	typeDir     = "dir"
	typeSymlink = "symlink"
)

// DefaultPaths covers the legacy panel, the live configuration, yasuradns's own
// state and every managed file an apply may overwrite.
func DefaultPaths() []string {
	return []string{
		"/var/www/manage", "/var/lib/trustng-auth", "/etc/unbound", "/var/lib/yasuradns", "/etc/yasuradns",
		"/etc/nginx/sites-available/yasuradns", "/etc/nginx/sites-available/trustng",
		"/etc/nginx/sites-enabled/yasuradns", "/etc/nginx/sites-enabled/trustng",
		"/etc/client_set", "/etc/client6_set", "/etc/tproxy.conf", "/etc/snmp/snmpd.conf", "/etc/yasuradns-smartdns.conf",
	}
}

type BackupItem struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Mode   uint32 `json:"mode"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Link   string `json:"link,omitempty"`
	SQLite bool   `json:"sqlite,omitempty"` // consistent snapshot, no sidecar files
}

type Manifest struct {
	CreatedAt time.Time    `json:"created_at"`
	Version   string       `json:"version"`
	Items     []BackupItem `json:"items"`
	Missing   []string     `json:"missing,omitempty"` // configured paths that did not exist
}

type CreateOptions struct {
	Paths []string // absolute files or directories
	Dir   string   // destination directory, outside Paths
	// SQLite lists live databases to snapshot with VACUUM INTO.
	SQLite []string
}

type RestoreOptions struct {
	Confirm string
	// Allowed limits where entries may be written; an archive cannot widen it.
	Allowed []string
	Skip    []string // exact paths to leave alone (e.g. an open database)
}

type RestoreResult struct {
	Restored int      `json:"restored"`
	Skipped  []string `json:"skipped,omitempty"`
}

func within(path, root string) bool {
	return path == root || strings.HasPrefix(path, strings.TrimSuffix(root, "/")+"/")
}

// expand adds the targets of configured paths that are symlinks to directories.
func expand(paths []string) []string {
	out := slices.Clone(paths)
	for _, p := range paths {
		if fi, err := os.Lstat(p); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			if fi, err := os.Stat(real); err == nil && fi.IsDir() {
				out = append(out, real)
			}
		}
	}
	return out
}

// Create writes a new archive atomically (0600) and returns its manifest.
func Create(ctx context.Context, opts CreateOptions) (Manifest, string, error) {
	m := Manifest{CreatedAt: time.Now().UTC(), Version: config.Version}
	if !filepath.IsAbs(opts.Dir) {
		return m, "", errors.New("direktori cadangan harus absolut")
	}
	opts.Dir = filepath.Clean(opts.Dir)
	// Never write into something being backed up (in particular the legacy panel).
	for _, p := range expand(opts.Paths) {
		if within(opts.Dir, filepath.Clean(p)) {
			return m, "", fmt.Errorf("direktori cadangan tidak boleh berada di dalam %s", p)
		}
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return m, "", err
	}
	if err := checkSpace(opts.Dir, expand(opts.Paths)); err != nil {
		return m, "", err
	}
	tmp, err := os.CreateTemp(opts.Dir, ".backup-*.tmp")
	if err != nil {
		return m, "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)

	seen := map[string]bool{}
	for _, root := range expand(opts.Paths) {
		if !filepath.IsAbs(root) {
			return m, "", fmt.Errorf("path cadangan harus absolut: %s", root)
		}
		root = filepath.Clean(root)
		if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
			m.Missing = append(m.Missing, root)
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			for _, db := range opts.SQLite {
				if p == db+"-wal" || p == db+"-shm" || p == db+"-journal" {
					return nil
				}
			}
			if seen[p] {
				return nil
			}
			seen[p] = true
			return add(ctx, tw, &m, p, slices.Contains(opts.SQLite, p), opts.Dir)
		})
		if err != nil {
			return m, "", fmt.Errorf("mencadangkan %s: %w", root, err)
		}
	}
	if len(m.Items) == 0 {
		return m, "", errors.New("tidak ada file untuk dicadangkan")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return m, "", err
	}
	if err := tw.WriteHeader(&tar.Header{Name: manifestName, Mode: 0o600, Size: int64(len(raw)), ModTime: m.CreatedAt}); err != nil {
		return m, "", err
	}
	if _, err := tw.Write(raw); err != nil {
		return m, "", err
	}
	for _, step := range []func() error{tw.Close, gz.Close, tmp.Sync, tmp.Close} {
		if err := step(); err != nil {
			return m, "", err
		}
	}
	path := filepath.Join(opts.Dir, "yasuradns-backup-"+m.CreatedAt.Format("20060102-150405.000000000")+".tar.gz")
	if err := os.Rename(tmp.Name(), path); err != nil {
		return m, "", err
	}
	return m, path, syncDir(opts.Dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func add(ctx context.Context, tw *tar.Writer, m *Manifest, path string, isDB bool, tmpDir string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	it := BackupItem{Path: path, Mode: uint32(fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky))}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		it.UID, it.GID = int(st.Uid), int(st.Gid)
	}
	hdr := &tar.Header{Name: prefix + path, Mode: int64(fi.Mode().Perm()), Uid: it.UID, Gid: it.GID, ModTime: fi.ModTime()}
	var src *os.File
	switch {
	case fi.IsDir():
		it.Type, hdr.Typeflag = typeDir, tar.TypeDir
	case fi.Mode()&fs.ModeSymlink != 0:
		if it.Link, err = os.Readlink(path); err != nil {
			return err
		}
		it.Type, hdr.Typeflag, hdr.Linkname = typeSymlink, tar.TypeSymlink, it.Link
	case fi.Mode().IsRegular():
		from := path
		if isDB {
			snap, err := os.MkdirTemp(tmpDir, ".sqlite-*")
			if err != nil {
				return err
			}
			defer os.RemoveAll(snap)
			from = filepath.Join(snap, "db")
			if err := vacuumInto(ctx, path, from); err != nil {
				return fmt.Errorf("snapshot database: %w", err)
			}
			it.SQLite = true
		}
		if src, err = os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0); err != nil {
			return err
		}
		defer src.Close()
		info, err := src.Stat()
		if err != nil {
			return err
		}
		it.Type, hdr.Typeflag, it.Size, hdr.Size = typeFile, tar.TypeReg, info.Size(), info.Size()
	default:
		return nil // sockets and devices hold no data
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if src != nil {
		h := sha256.New()
		if _, err := io.CopyN(io.MultiWriter(tw, h), src, it.Size); err != nil {
			return fmt.Errorf("%s berubah saat dibaca: %w", path, err)
		}
		it.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	m.Items = append(m.Items, it)
	return nil
}

func vacuumInto(ctx context.Context, src, dst string) error {
	db, err := sql.Open("sqlite", src+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, `VACUUM INTO ?`, dst)
	return err
}

// each calls fn for every tar entry.
func each(ctx context.Context, archive string, fn func(*tar.Header, io.Reader) error) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			// Reading to the end checks the gzip CRC.
			_, err = io.Copy(io.Discard, gz)
			return err
		}
		if err != nil {
			return err
		}
		if err := fn(h, tr); err != nil {
			return err
		}
	}
}

func safePath(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" }

var flags = map[string]byte{typeFile: tar.TypeReg, typeDir: tar.TypeDir, typeSymlink: tar.TypeSymlink}

// Verify checks that the archive holds exactly what its manifest lists, with
// matching checksums and safe names.
func Verify(ctx context.Context, archive string) error {
	_, err := verify(ctx, archive)
	return err
}

func verify(ctx context.Context, archive string) (Manifest, error) {
	var m Manifest
	type entry struct {
		flag      byte
		link, sum string
		size      int64
	}
	got := map[string]entry{}
	manifest := false
	err := each(ctx, archive, func(h *tar.Header, r io.Reader) error {
		if h.Name == manifestName && !manifest {
			manifest = true
			return json.NewDecoder(io.LimitReader(r, maxManifest)).Decode(&m)
		}
		path, ok := strings.CutPrefix(h.Name, prefix)
		if _, dup := got[path]; !ok || !safePath(path) || dup {
			return fmt.Errorf("entri arsip tidak aman atau ganda: %q", h.Name)
		}
		sum := sha256.New()
		n, err := io.Copy(sum, r)
		if err != nil {
			return err
		}
		e := entry{flag: h.Typeflag, link: h.Linkname, size: n}
		if h.Typeflag == tar.TypeReg {
			e.sum = hex.EncodeToString(sum.Sum(nil))
		}
		got[path] = e
		return nil
	})
	if err != nil {
		return m, fmt.Errorf("arsip rusak: %w", err)
	}
	if !manifest {
		return m, errors.New("arsip tanpa manifest")
	}
	links := map[string]bool{}
	for _, it := range m.Items {
		e, ok := got[it.Path]
		if !ok {
			return m, fmt.Errorf("item hilang dari arsip: %s", it.Path)
		}
		if e.flag != flags[it.Type] || e.link != it.Link || e.size != it.Size || e.sum != it.SHA256 {
			return m, fmt.Errorf("checksum atau jenis tidak cocok: %s", it.Path)
		}
		delete(got, it.Path)
		if it.Type == typeSymlink {
			links[it.Path] = true
		}
	}
	if len(got) > 0 {
		return m, errors.New("arsip berisi entri di luar manifest")
	}
	for _, it := range m.Items {
		for p := filepath.Dir(it.Path); p != "/"; p = filepath.Dir(p) {
			if links[p] {
				return m, fmt.Errorf("entri di bawah symlink: %s", it.Path)
			}
		}
	}
	return m, nil
}

// noSymlinkBelow refuses to write through a symlink at or below the allowed
// root; components above the root are the host's own layout.
func noSymlinkBelow(path, root string) error {
	for p := filepath.Dir(path); within(p, root); p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("menolak menulis melalui symlink: %s", p)
		}
		if p == root {
			break
		}
	}
	return nil
}

// Restore writes the archived files back after verifying the whole archive.
// Files that are not in the archive are left alone.
func Restore(ctx context.Context, archive string, opts RestoreOptions) (RestoreResult, error) {
	var res RestoreResult
	if opts.Confirm != RestoreConfirm {
		return res, fmt.Errorf("konfirmasi salah: ketik %s", RestoreConfirm)
	}
	m, err := verify(ctx, archive)
	if err != nil {
		return res, err
	}
	allowed := expand(opts.Allowed)
	rootOf := func(p string) string {
		for _, r := range allowed {
			if r = filepath.Clean(r); within(p, r) {
				return r
			}
		}
		return ""
	}
	items := map[string]BackupItem{}
	for _, it := range m.Items {
		root := rootOf(it.Path)
		if root == "" {
			return res, fmt.Errorf("arsip berisi path di luar daftar yang diizinkan: %s", it.Path)
		}
		if err := noSymlinkBelow(it.Path, root); err != nil {
			return res, err
		}
		items[it.Path] = it
	}
	err = each(ctx, archive, func(h *tar.Header, r io.Reader) error {
		it, ok := items[strings.TrimPrefix(h.Name, prefix)]
		if h.Name == manifestName || !ok {
			return nil
		}
		if slices.Contains(opts.Skip, it.Path) {
			res.Skipped = append(res.Skipped, it.Path)
			return nil
		}
		if it.Type == typeSymlink {
			target := it.Link
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(it.Path), target)
			}
			if rootOf(filepath.Clean(target)) == "" {
				res.Skipped = append(res.Skipped, it.Path+" (symlink ke luar daftar)")
				return nil
			}
		}
		if err := noSymlinkBelow(it.Path, rootOf(it.Path)); err != nil {
			return err
		}
		if err := write(it, r); err != nil {
			return fmt.Errorf("memulihkan %s: %w", it.Path, err)
		}
		res.Restored++
		return nil
	})
	return res, err
}

func own(path string, it BackupItem) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Lchown(path, it.UID, it.GID)
}

func mode(it BackupItem) fs.FileMode {
	return fs.FileMode(it.Mode) & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}

func write(it BackupItem, r io.Reader) error {
	dir := filepath.Dir(it.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if it.Type == typeDir {
		if err := os.Mkdir(it.Path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if fi, err := os.Lstat(it.Path); err != nil || !fi.IsDir() {
			return errors.New("bukan direktori")
		}
		if err := own(it.Path, it); err != nil {
			return err
		}
		return os.Chmod(it.Path, mode(it))
	}
	tmp, err := os.CreateTemp(dir, ".restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if it.Type == typeSymlink {
		if err := os.Remove(tmp.Name()); err != nil {
			return err
		}
		if err := os.Symlink(it.Link, tmp.Name()); err != nil {
			return err
		}
		if err := own(tmp.Name(), it); err != nil {
			return err
		}
	} else {
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(tmp, h), r); err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != it.SHA256 {
			return errors.New("checksum berubah saat ekstraksi")
		}
		if err := own(tmp.Name(), it); err != nil {
			return err
		}
		if err := tmp.Chmod(mode(it)); err != nil {
			return err
		}
		if err := tmp.Sync(); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp.Name(), it.Path); err != nil {
		return err
	}
	if it.SQLite {
		// A leftover WAL would be replayed over the restored database.
		for _, s := range []string{"-wal", "-shm", "-journal"} {
			if err := os.Remove(it.Path + s); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return syncDir(dir)
}

// freeReserve is left untouched so a backup never fills the disk Unbound and SQLite use.
var freeReserve uint64 = 256 << 20

// checkSpace refuses a backup unless the raw size of its inputs (an upper
// bound for the gzip output) plus freeReserve fits on the target filesystem.
func checkSpace(dir string, paths []string) error {
	var need uint64
	for _, root := range paths {
		_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if fi, err := d.Info(); err == nil {
					need += uint64(fi.Size())
				}
			}
			return nil
		})
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	if free := st.Bavail * uint64(st.Bsize); free < need+freeReserve {
		return fmt.Errorf("ruang disk di %s tidak cukup: perlu %d MiB, tersedia %d MiB", dir, (need+freeReserve)>>20, free>>20)
	}
	return nil
}
