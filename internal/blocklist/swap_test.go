package blocklist

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"yasuradns/internal/cdb"
)

func makeCDB(t *testing.T, domains ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := cdb.NewWriter(&buf)
	for _, d := range domains {
		k, err := cdb.WireKey(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Add(k, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestValidateStagedRejectsBadTruncatedUnderMin(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.cdb")
	writeFile(t, good, makeCDB(t, "a.example", "b.example"))
	if err := ValidateStaged(context.Background(), good, 2, nil); err != nil {
		t.Fatal(err)
	}
	if err := ValidateStaged(context.Background(), good, 3, nil); err == nil {
		t.Fatal("expected under-min rejection")
	} else if se, ok := err.(*SwapError); !ok || se.Code != "invalid_cdb" {
		t.Fatalf("err=%v", err)
	}
	short := filepath.Join(dir, "short.cdb")
	writeFile(t, short, []byte("short"))
	if err := ValidateStaged(context.Background(), short, 0, nil); err == nil {
		t.Fatal("expected short rejection")
	}
	bad := filepath.Join(dir, "bad.cdb")
	data := makeCDB(t, "a.example")
	data[len(data)-1] ^= 0xff // corrupt hash table
	data[0] ^= 0xff
	writeFile(t, bad, data)
	if err := ValidateStaged(context.Background(), bad, 0, nil); err == nil {
		t.Fatal("expected corrupt rejection")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ValidateStaged(ctx, good, 0, nil); err == nil {
		t.Fatal("expected cancel")
	}
}

func TestSafeSwapSuccessSnapshotsPrevAndSetsOwnership(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "etc/unbound/db/blacklist.db")
	prev := target + ".prev"
	staged := filepath.Join(dir, "staging/blacklist.db.new")
	oldData := makeCDB(t, "old.example")
	newData := makeCDB(t, "new.example", "two.example")
	writeFile(t, target, oldData)
	writeFile(t, staged, newData)

	probeCalls := 0
	res, err := SafeSwap(context.Background(), SwapRequest{
		StagedCDB: staged, TargetPath: target, PrevPath: prev,
		Now: func() time.Time { return time.Unix(1, 0) },
		Probe: func(ctx context.Context) error {
			probeCalls++
			_, err := cdb.Open(target)
			return err
		},
	}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Swapped || res.RolledBack || res.TargetSHA == "" || res.PrevSHA == "" {
		t.Fatalf("res=%+v", res)
	}
	if probeCalls != 1 {
		t.Fatalf("probeCalls=%d", probeCalls)
	}
	gotNew, _ := os.ReadFile(target)
	if !bytes.Equal(gotNew, newData) {
		t.Fatal("target not swapped")
	}
	gotPrev, _ := os.ReadFile(prev)
	if !bytes.Equal(gotPrev, oldData) {
		t.Fatal(".prev not old active")
	}
	// ownership unbound:unbound and mode 0644
	u, err := user.Lookup("unbound")
	if err == nil {
		wantUID, _ := strconv.Atoi(u.Uid)
		wantGID, _ := strconv.Atoi(u.Gid)
		st, _ := os.Stat(target)
		sys := st.Sys().(*syscall.Stat_t)
		if int(sys.Uid) != wantUID || int(sys.Gid) != wantGID {
			t.Fatalf("owner=%d:%d want %d:%d", sys.Uid, sys.Gid, wantUID, wantGID)
		}
		if st.Mode().Perm() != 0644 {
			t.Fatalf("mode=%o", st.Mode().Perm())
		}
	}
	// second swap overwrites .prev with previous active
	staged2 := filepath.Join(dir, "staging/blacklist2.new")
	third := makeCDB(t, "third.example")
	writeFile(t, staged2, third)
	res2, err := SafeSwap(context.Background(), SwapRequest{StagedCDB: staged2, TargetPath: target, PrevPath: prev}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res2.Swapped {
		t.Fatalf("%+v", res2)
	}
	gotPrev, _ = os.ReadFile(prev)
	if !bytes.Equal(gotPrev, newData) {
		t.Fatal(".prev not updated to previous active")
	}
}

func TestSafeSwapProbeFailureRestoresPrevExactly(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "blacklist.db")
	prev := target + ".prev"
	staged := filepath.Join(dir, "new.cdb")
	oldData := makeCDB(t, "old.example", "keep.example")
	newData := makeCDB(t, "new.example")
	writeFile(t, target, oldData)
	writeFile(t, staged, newData)
	var probes []string
	res, err := SafeSwap(context.Background(), SwapRequest{
		StagedCDB: staged, TargetPath: target, PrevPath: prev,
		Probe: func(ctx context.Context) error {
			b, _ := os.ReadFile(target)
			if bytes.Equal(b, newData) {
				probes = append(probes, "fail")
				return errors.New("blocked probe mismatch")
			}
			probes = append(probes, "ok")
			return nil
		},
	}, nil)
	if err == nil {
		t.Fatal("expected probe error")
	}
	se, ok := err.(*SwapError)
	if !ok || se.Code != "probe_failed" {
		t.Fatalf("err=%v", err)
	}
	if !res.RolledBack || res.Swapped || res.Evidence == "" {
		t.Fatalf("res=%+v", res)
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, oldData) {
		t.Fatalf("target not restored byte-for-byte")
	}
	gotPrev, _ := os.ReadFile(prev)
	if !bytes.Equal(gotPrev, oldData) {
		t.Fatalf(".prev not retained")
	}
	if len(probes) != 2 || probes[0] != "fail" || probes[1] != "ok" {
		t.Fatalf("probes=%v", probes)
	}
}

func TestSafeSwapInvalidStagingLeavesActiveUntouched(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "blacklist.db")
	prev := target + ".prev"
	oldData := makeCDB(t, "old.example")
	writeFile(t, target, oldData)
	writeFile(t, prev, makeCDB(t, "older.example"))
	for _, staged := range []string{filepath.Join(dir, "missing.cdb"), filepath.Join(dir, "short.cdb")} {
		if staged != filepath.Join(dir, "missing.cdb") {
			writeFile(t, staged, []byte("broken"))
		}
		_, err := SafeSwap(context.Background(), SwapRequest{StagedCDB: staged, TargetPath: target, PrevPath: prev}, nil)
		if err == nil {
			t.Fatalf("expected error for %s", staged)
		}
		got, _ := os.ReadFile(target)
		if !bytes.Equal(got, oldData) {
			t.Fatal("active changed on invalid staging")
		}
		gotPrev, _ := os.ReadFile(prev)
		if !bytes.Equal(gotPrev, makeCDB(t, "older.example")) {
			t.Fatal(".prev changed on invalid staging")
		}
	}
	// invalid owner fails before touching active
	good := filepath.Join(dir, "good.cdb")
	writeFile(t, good, makeCDB(t, "n.example"))
	_, err := SafeSwap(context.Background(), SwapRequest{StagedCDB: good, TargetPath: target, PrevPath: prev, Owner: "tidak-ada-user-xyz"}, nil)
	if err == nil {
		t.Fatal("expected owner error")
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, oldData) {
		t.Fatal("active changed on owner failure")
	}
}

func TestSafeSwapNoActiveAndProbeFailureRemovesTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "blacklist.db")
	staged := filepath.Join(dir, "new.cdb")
	writeFile(t, staged, makeCDB(t, "x.example"))
	res, err := SafeSwap(context.Background(), SwapRequest{
		StagedCDB: staged, TargetPath: target, PrevPath: target + ".prev",
		Probe: func(ctx context.Context) error { return errors.New("no unbound") },
	}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
	if !res.RolledBack {
		t.Fatalf("%+v", res)
	}
	if _, serr := os.Stat(target); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("target still exists: %v", serr)
	}
}

func TestRollbackRestoresPrev(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "blacklist.db")
	prev := target + ".prev"
	writeFile(t, target, makeCDB(t, "bad.example"))
	prevData := makeCDB(t, "good.example")
	writeFile(t, prev, prevData)
	sha, err := Rollback(context.Background(), target, prev)
	if err != nil || sha == "" {
		t.Fatalf("sha=%q err=%v", sha, err)
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, prevData) {
		t.Fatal("rollback target mismatch")
	}
	if _, err := Rollback(context.Background(), target, filepath.Join(dir, "nope")); err == nil {
		t.Fatal("expected error missing prev")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Rollback(cancelled, target, prev); err == nil {
		t.Fatal("expected cancelled")
	}
}
