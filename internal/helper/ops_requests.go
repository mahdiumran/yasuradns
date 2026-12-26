package helper

import (
	"bytes"
	"context"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	tailMaxRead     = 256 << 10 // bytes returned per call
	tailPrime       = 64 << 10  // initial/rotated start: last 64 KiB
	tailMaxLine     = 1024
	maxQueryLogSize = 32 << 20 // truncate the log past this (disk cap)
)

// RequestsTailInput: Offset<0 starts near the end of the file. Inode lets the
// helper notice rotation (a different file at the same path).
type RequestsTailInput struct {
	Offset int64  `json:"offset"`
	Inode  uint64 `json:"inode"`
}

type RequestsTailResult struct {
	Lines   []string `json:"lines"`
	Offset  int64    `json:"offset"`
	Inode   uint64   `json:"inode"`
	Reset   bool     `json:"reset"`   // rotated or truncated since the last call
	Missing bool     `json:"missing"` // log file does not exist yet
}

// requestsTail reads new complete lines from the fixed query log path. No
// shell, bounded read, bounded line length; truncates the file past a cap.
func (s *server) requestsTail(in RequestsTailInput) (RequestsTailResult, error) {
	path := s.deps.Paths.QueryLog()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return RequestsTailResult{Lines: []string{}, Missing: true}, nil
	}
	if err != nil {
		return RequestsTailResult{}, &RemoteError{Code: "query_log_unreadable", Message: err.Error()}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return RequestsTailResult{}, &RemoteError{Code: "query_log_unreadable", Message: err.Error()}
	}
	var ino uint64
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		ino = uint64(sys.Ino)
	}
	size, off := st.Size(), in.Offset
	res := RequestsTailResult{Lines: []string{}, Inode: ino}
	primed := false
	if off < 0 || off > size || (in.Inode != 0 && ino != 0 && in.Inode != ino) {
		res.Reset = in.Offset >= 0
		off, primed = max(size-tailPrime, 0), true
	}
	n := min(size-off, tailMaxRead)
	buf := make([]byte, n)
	if n > 0 {
		if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
			return RequestsTailResult{}, &RemoteError{Code: "query_log_unreadable", Message: err.Error()}
		}
	}
	if primed && off > 0 { // landed mid-line
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf, off = buf[i+1:], off+int64(i)+1
		}
	}
	end := bytes.LastIndexByte(buf, '\n') + 1
	if end == 0 && int64(len(buf)) >= tailMaxRead { // one giant line: skip it
		end = len(buf)
		buf = nil
	}
	for _, ln := range bytes.Split(buf[:min(end, len(buf))], []byte{'\n'}) {
		if len(ln) == 0 {
			continue
		}
		if len(ln) > tailMaxLine {
			ln = ln[:tailMaxLine]
		}
		res.Lines = append(res.Lines, string(ln))
	}
	res.Offset = off + int64(end)
	// Past the cap, drop the rest: a live tail loses nothing that matters, the disk does.
	if size > maxQueryLogSize {
		if os.Truncate(path, 0) == nil {
			res.Offset = 0
		}
	}
	return res, nil
}

// trimQueryLog enforces the disk cap when nobody is tailing the log. Unbound
// opens it in append mode, so truncating in place is safe.
func trimQueryLog(path string) {
	if st, err := os.Stat(path); err == nil && st.Size() > maxQueryLogSize {
		_ = os.Truncate(path, 0)
	}
}

func trimQueryLogLoop(ctx context.Context, path string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			trimQueryLog(path)
		}
	}
}
