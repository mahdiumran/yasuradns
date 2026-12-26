package diff

import (
	"strings"
	"testing"
)

func TestBetweenAddedRemovedChanged(t *testing.T) {
	oldSet := map[string][]byte{"/a": []byte("one\n"), "/b": []byte("two\n"), "/same": []byte("x")}
	newSet := map[string][]byte{"/a": []byte("one\ntwo\n"), "/c": []byte("three\n"), "/same": []byte("x")}
	got := Between(oldSet, newSet)
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	byPath := map[string]FileDiff{}
	for _, d := range got {
		byPath[d.Path] = d
	}
	if byPath["/a"].Status != "changed" || byPath["/b"].Status != "removed" || byPath["/c"].Status != "added" || byPath["/same"].Status != "unchanged" {
		t.Fatalf("%+v", got)
	}
	if !strings.Contains(byPath["/a"].Patch, "+two") {
		t.Fatal(byPath["/a"].Patch)
	}
}

func TestBetweenSortsPaths(t *testing.T) {
	got := Between(nil, map[string][]byte{"/z": []byte("z"), "/a": []byte("a")})
	if got[0].Path != "/a" || got[1].Path != "/z" {
		t.Fatalf("%+v", got)
	}
}

func TestBetweenCountsLines(t *testing.T) {
	got := Between(map[string][]byte{"/a": []byte("x\ny\n")}, map[string][]byte{"/a": []byte("x\nz\n")})
	if got[0].Added != 1 || got[0].Removed != 1 {
		t.Fatalf("%+v", got[0])
	}
}

func TestBetweenIgnoresUnchanged(t *testing.T) {
	got := Between(map[string][]byte{"/a": []byte("x")}, map[string][]byte{"/a": []byte("x")})
	if got[0].Added != 0 || got[0].Removed != 0 || got[0].Patch != "" {
		t.Fatalf("%+v", got[0])
	}
}
