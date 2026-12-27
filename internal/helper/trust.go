package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"yasuradns/internal/render"
)

// approvedSnippets lists sha256 sums of raw Unbound snippets an import (run as
// root) produced. Unbound parses the snippet as root and it can hold any
// directive, so a snippet that only the web process vouches for is refused.
const approvedSnippets = "/etc/yasuradns/panel-custom.sha256"

func snippetSum(snippet string) string {
	sum := sha256.Sum256([]byte(snippet))
	return hex.EncodeToString(sum[:])
}

// ApproveSnippet records an imported snippet as allowed in later applies.
func ApproveSnippet(p render.Paths, snippet string) error {
	if snippet == "" || checkSnippet(p, snippet) == nil {
		return nil
	}
	path := p.Join(approvedSnippets)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(snippetSum(snippet) + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func checkSnippet(p render.Paths, snippet string) error {
	if snippet == "" {
		return nil
	}
	b, err := os.ReadFile(p.Join(approvedSnippets))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, l := range strings.Fields(string(b)) {
		if l == snippetSum(snippet) {
			return nil
		}
	}
	return &RemoteError{Code: "custom_conf_unapproved", Message: "panel-custom.conf tidak berasal dari impor di server ini; jalankan impor ulang"}
}

// rootOwned reports an error unless only root (or this process' user) can
// change path or swap any of its parent directories.
func rootOwned(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if real, err = filepath.Abs(real); err != nil {
		return err
	}
	for p := real; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 && int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("%s bukan milik root", p)
		}
		// A sticky directory (/tmp) does not let others replace root's entries.
		if fi.Mode().Perm()&0o022 != 0 && (p == real || fi.Mode()&fs.ModeSticky == 0) {
			return fmt.Errorf("%s dapat ditulis pengguna lain", p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
