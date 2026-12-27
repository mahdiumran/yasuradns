package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"yasuradns/internal/db"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"2.1.0", "2.0.9", true}, {"2.10.0", "2.9.0", true}, {"2.0.0", "2.0.0", false}, {"1.9.9", "2.0.0", false},
		{"2.1.0-rc1", "2.0.0", false}, {"9.9.9/../x", "2.0.0", false}, {"", "2.0.0", false}} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%q,%q) != %v", c.a, c.b, c.want)
		}
	}
}

// fakeGitHub serves release tag vVERSION; edit may tamper with the asset files.
func fakeGitHub(t *testing.T, version string, edit func(map[string][]byte)) Source {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	name := fmt.Sprintf("yasuradns-v%s-linux-%s.tar.gz", version, runtime.GOARCH)
	sum := sha256.Sum256([]byte("package"))
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	files := map[string][]byte{name: []byte("package"), sumsName: sums, sigName: ed25519.Sign(priv, sums)}
	if edit != nil {
		edit(files)
	}
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	release := func(w http.ResponseWriter, _ *http.Request) {
		var assets []map[string]string
		for n := range files {
			assets = append(assets, map[string]string{"name": n, "url": ts.URL + "/asset/" + n})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v" + version, "body": "catatan", "assets": assets})
	}
	mux.HandleFunc("/repos/o/r/releases/latest", release)
	mux.HandleFunc("/repos/o/r/releases/tags/v"+version, release)
	mux.HandleFunc("/asset/{name}", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(files[r.PathValue("name")]) })
	return Source{API: ts.URL, Repo: "o/r", Key: pub, HTTP: ts.Client()}
}

func TestDownloadOnlyAcceptsSignedFiles(t *testing.T) {
	ctx := context.Background()
	src := fakeGitHub(t, "2.1.0", nil)
	if r, err := src.Latest(ctx); err != nil || r.Version != "2.1.0" || r.Notes != "catatan" {
		t.Fatalf("%+v %v", r, err)
	}
	if p, err := src.Download(ctx, "2.1.0", t.TempDir()); err != nil {
		t.Fatal(p, err)
	}
	name := "yasuradns-v2.1.0-linux-" + runtime.GOARCH + ".tar.gz"
	for label, edit := range map[string]func(map[string][]byte){
		"package":   func(f map[string][]byte) { f[name] = []byte("evil") },
		"sums":      func(f map[string][]byte) { f[sumsName] = append(f[sumsName], ' ') },
		"signature": func(f map[string][]byte) { f[sigName] = []byte("x") },
		"missing":   func(f map[string][]byte) { delete(f, sigName) },
	} {
		dir := t.TempDir()
		if _, err := fakeGitHub(t, "2.1.0", edit).Download(ctx, "2.1.0", dir); err == nil {
			t.Errorf("%s: tampered release accepted", label)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: unverified file written", label)
		}
	}
}

func TestSignedOldReleaseCannotPoseAsNew(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sum := sha256.Sum256([]byte("package"))
	oldSums := []byte(hex.EncodeToString(sum[:]) + "  yasuradns-v1.0.0-linux-" + runtime.GOARCH + ".tar.gz\n")
	src := fakeGitHub(t, "2.1.0", func(f map[string][]byte) {
		f[sumsName], f[sigName] = oldSums, ed25519.Sign(priv, oldSums)
	})
	src.Key = pub
	if _, err := src.Download(context.Background(), "2.1.0", t.TempDir()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("err=%v", err)
	}
}

func newUpdater(t *testing.T) (*Updater, string, *[]string) {
	t.Helper()
	root := t.TempDir()
	bin, dbPath := filepath.Join(root, "sbin/yasuradns"), filepath.Join(root, "data/yasuradns.db")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := db.OpenAndMigrate(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	var ran []string
	u := &Updater{
		Source: fakeGitHub(t, "2.1.0", nil), Current: "2.0.0", DB: dbPath, Paths: []string{bin}, BackupDir: filepath.Join(root, "backup"),
		Idle:    func(context.Context) error { return nil },
		Healthy: func(context.Context, string) error { return nil },
		Log:     func(string, ...any) {},
	}
	u.Run = func(_ context.Context, name string, args ...string) error {
		ran = append(ran, name+" "+args[0])
		if name == "bash" { // install.sh: new binary, and the new version writes to the database
			if err := os.WriteFile(bin, []byte("new"), 0o755); err != nil {
				return err
			}
			d, err := db.Open(dbPath)
			if err != nil {
				return err
			}
			defer d.Close()
			_, err = d.Exec(`INSERT INTO events(ts,kind,severity,title,detail_json) VALUES('x','new-version','info','','{}')`)
			return err
		}
		return nil
	}
	return u, bin, &ran
}

func newVersionRows(t *testing.T, path string) (n int) {
	t.Helper()
	d, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.QueryRow(`SELECT count(*) FROM events WHERE kind='new-version'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUpdateInstallsAndRollsBack(t *testing.T) {
	u, bin, _ := newUpdater(t)
	if err := u.Update(context.Background(), "2.1.0"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "new" || newVersionRows(t, u.DB) != 1 {
		t.Fatal("new version not installed")
	}

	u, bin, _ = newUpdater(t)
	u.Healthy = func(_ context.Context, v string) error {
		if v == "2.1.0" {
			return errors.New("tidak menjawab")
		}
		return nil
	}
	err := u.Update(context.Background(), "2.1.0")
	if err == nil || !strings.Contains(err.Error(), "sudah dipulihkan") {
		t.Fatalf("err=%v", err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "old" || newVersionRows(t, u.DB) != 0 {
		t.Fatalf("binary %q or database not restored", b)
	}
}

func TestUpdateLeavesPanelRunningWhenItCannotStart(t *testing.T) {
	for label, breakIt := range map[string]func(*Updater){
		"busy":     func(u *Updater) { u.Idle = func(context.Context) error { return errors.New("job") } },
		"unsigned": func(u *Updater) { u.Source.Key = make([]byte, ed25519.PublicKeySize) },
		"older":    func(u *Updater) { u.Current = "3.0.0" },
	} {
		u, _, ran := newUpdater(t)
		breakIt(u)
		if err := u.Update(context.Background(), "2.1.0"); err == nil {
			t.Errorf("%s: accepted", label)
		}
		if strings.Contains(strings.Join(*ran, ","), "systemctl stop") {
			t.Errorf("%s: panel stopped", label)
		}
	}
	// A failed backup must bring the panel back up.
	u, _, ran := newUpdater(t)
	u.BackupDir = "relatif"
	if err := u.Update(context.Background(), "2.1.0"); err == nil {
		t.Fatal("accepted without backup")
	}
	if last := (*ran)[len(*ran)-1]; last != "systemctl start" {
		t.Fatalf("ran=%v", *ran)
	}
}

func TestStatusGoesStale(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	d, err := db.OpenAndMigrate(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if s, err := ReadStatus(ctx, d, now); err != nil || s.State != "" {
		t.Fatal(s, err)
	}
	if err := WriteStatus(ctx, d, now, Status{State: StateRunning, Version: "2.1.0"}); err != nil {
		t.Fatal(err)
	}
	if s, _ := ReadStatus(ctx, d, now); s.State != StateRunning {
		t.Fatal(s)
	}
	if s, _ := ReadStatus(ctx, d, now.Add(StaleAfter+time.Minute)); s.State != StateFailed {
		t.Fatal(s)
	}
}
