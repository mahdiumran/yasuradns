package diff

import (
	"sort"
	"strings"

	"github.com/pmezard/go-difflib/difflib"
)

type FileDiff struct {
	Path    string `json:"path"`
	Status  string `json:"status"` // added|removed|changed|unchanged
	Patch   string `json:"patch,omitempty"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
}

func Between(oldSet, newSet map[string][]byte) []FileDiff {
	paths := map[string]bool{}
	for p := range oldSet {
		paths[p] = true
	}
	for p := range newSet {
		paths[p] = true
	}
	keys := make([]string, 0, len(paths))
	for p := range paths {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	var out []FileDiff
	for _, p := range keys {
		oldB, oldOK := oldSet[p]
		newB, newOK := newSet[p]
		if oldOK && newOK && string(oldB) == string(newB) {
			functionalityUnchanged := FileDiff{Path: p, Status: "unchanged"}
			out = append(out, functionalityUnchanged)
			continue
		}
		fd := FileDiff{Path: p}
		switch {
		case !oldOK && newOK:
			fd.Status = "added"
		case oldOK && !newOK:
			fd.Status = "removed"
		default:
			fd.Status = "changed"
		}
		ud := difflib.UnifiedDiff{
			A:        difflib.SplitLines(string(oldB)),
			B:        difflib.SplitLines(string(newB)),
			FromFile: "a" + p,
			ToFile:   "b" + p,
			Context:  3,
		}
		patch, _ := difflib.GetUnifiedDiffString(ud)
		fd.Patch = patch
		for _, line := range strings.Split(patch, "\n") {
			if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
				fd.Added++
			}
			if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
				fd.Removed++
			}
		}
		out = append(out, fd)
	}
	return out
}
