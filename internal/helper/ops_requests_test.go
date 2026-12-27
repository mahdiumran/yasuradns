package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"yasuradns/internal/render"
)

func tailSrv(t *testing.T) (*server, string) {
	root := t.TempDir()
	p := render.Paths{Root: root}
	if err := os.MkdirAll(filepath.Dir(p.QueryLog()), 0o755); err != nil {
		t.Fatal(err)
	}
	return &server{deps: Deps{Paths: p}}, p.QueryLog()
}

func appendFile(t *testing.T, p, s string) {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(s)
}

func TestRequestsTailIncrementalPartialRotationTruncation(t *testing.T) {
	s, p := tailSrv(t)
	if r, err := s.requestsTail(RequestsTailInput{Offset: -1}); err != nil || !r.Missing {
		t.Fatalf("missing: %+v %v", r, err)
	}
	appendFile(t, p, "a\nb\npart")
	r, _ := s.requestsTail(RequestsTailInput{Offset: -1})
	if strings.Join(r.Lines, ",") != "a,b" || r.Reset {
		t.Fatalf("prime %+v", r)
	}
	appendFile(t, p, "ial\nc\n")
	r2, _ := s.requestsTail(RequestsTailInput{Offset: r.Offset, Inode: r.Inode})
	if strings.Join(r2.Lines, ",") != "partial,c" {
		t.Fatalf("incremental %+v", r2)
	}
	// truncation (offset beyond size) resets and re-reads from the start
	if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r3, _ := s.requestsTail(RequestsTailInput{Offset: r2.Offset, Inode: r2.Inode})
	if !r3.Reset || strings.Join(r3.Lines, ",") != "x" {
		t.Fatalf("truncate %+v", r3)
	}
	// rotation: new file (new inode) even though it is larger than the old offset
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, p, "n1\nn2\nn3\nn4\nn5\n")
	r4, _ := s.requestsTail(RequestsTailInput{Offset: 0, Inode: r3.Inode})
	if !r4.Reset || len(r4.Lines) != 5 {
		t.Fatalf("rotate %+v", r4)
	}
}

func TestRequestsTailBounds(t *testing.T) {
	s, p := tailSrv(t)
	appendFile(t, p, strings.Repeat("x", 5000)+"\n")
	r, _ := s.requestsTail(RequestsTailInput{Offset: -1})
	if len(r.Lines) != 1 || len(r.Lines[0]) != tailMaxLine {
		t.Fatalf("line cap %d", len(r.Lines[0]))
	}
	// primed read only looks at the last tailPrime bytes
	appendFile(t, p, strings.Repeat("line\n", 40000)) // 200 KB
	r, _ = s.requestsTail(RequestsTailInput{Offset: -1})
	if len(r.Lines) > tailPrime/5+1 {
		t.Fatalf("prime unbounded: %d", len(r.Lines))
	}
	// disk cap: a log past maxQueryLogSize is truncated once fully consumed
	if err := os.Truncate(p, maxQueryLogSize+1); err != nil {
		t.Fatal(err)
	}
	appendFile(t, p, "\n")
	st, _ := os.Stat(p)
	r, err := s.requestsTail(RequestsTailInput{Offset: st.Size(), Inode: r.Inode})
	if err != nil || r.Offset != 0 {
		t.Fatalf("cap %+v %v", r, err)
	}
	if st, _ := os.Stat(p); st.Size() != 0 {
		t.Fatalf("not truncated: %d", st.Size())
	}
}

// With nobody tailing (or a tail far behind), the cap still holds.
func TestQueryLogCapWithoutReader(t *testing.T) {
	p := filepath.Join(t.TempDir(), "q.log")
	if err := os.WriteFile(p, []byte("x\n"), 0644); err != nil {
		t.Fatal(err)
	}
	trimQueryLog(p)
	if st, _ := os.Stat(p); st.Size() != 2 {
		t.Fatalf("small log trimmed: %d", st.Size())
	}
	if err := os.Truncate(p, maxQueryLogSize+1); err != nil {
		t.Fatal(err)
	}
	trimQueryLog(p)
	if st, _ := os.Stat(p); st.Size() != 0 {
		t.Fatalf("not trimmed: %d", st.Size())
	}
}
