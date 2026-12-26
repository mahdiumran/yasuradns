package metrics

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// LocalResources reads host gauges from /proc, statfs and the thermal sysfs.
// Every field degrades independently: an unreadable source leaves it zero/nil.
type LocalResources struct {
	// DiskPath is the filesystem to report (the DB directory); default "/".
	DiskPath string
	Proc     string // default /proc
	Thermal  string // default /sys/class/thermal/thermal_zone0/temp
}

func (l LocalResources) Resources(_ context.Context) (Resources, error) {
	proc, thermal, disk := l.Proc, l.Thermal, l.DiskPath
	if proc == "" {
		proc = "/proc"
	}
	if thermal == "" {
		thermal = "/sys/class/thermal/thermal_zone0/temp"
	}
	if disk == "" {
		disk = "/"
	}
	var r Resources
	if b, err := os.ReadFile(filepath.Join(proc, "stat")); err == nil {
		r.CPUBusy, r.CPUTotal = parseCPU(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(proc, "loadavg")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			r.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	r.RSSBytes = unboundRSS(proc)
	var st syscall.Statfs_t
	if err := syscall.Statfs(disk, &st); err == nil {
		r.DiskTotal = int64(st.Blocks) * int64(st.Bsize)
		r.DiskUsed = r.DiskTotal - int64(st.Bfree)*int64(st.Bsize)
	}
	if b, err := os.ReadFile(thermal); err == nil {
		if m, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil {
			t := m / 1000
			r.TempC = &t
		}
	}
	return r, nil
}

// parseCPU returns busy and total jiffies from the aggregate `cpu ` line.
func parseCPU(stat string) (busy, total uint64) {
	for _, ln := range strings.Split(stat, "\n") {
		f := strings.Fields(ln)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var idle uint64
		for i, v := range f[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			if i > 7 { // guest columns are already counted in user/nice
				break
			}
			total += n
			if i == 3 || i == 4 { // idle, iowait
				idle += n
			}
		}
		return total - idle, total
	}
	return 0, 0
}

// unboundRSS sums VmRSS of processes whose comm is "unbound" (0 if none).
func unboundRSS(proc string) int64 {
	ents, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "comm"))
	var sum int64
	for _, c := range ents {
		if b, err := os.ReadFile(c); err != nil || strings.TrimSpace(string(b)) != "unbound" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(filepath.Dir(c), "status"))
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(b), "\n") {
			if rest, ok := strings.CutPrefix(ln, "VmRSS:"); ok {
				if f := strings.Fields(rest); len(f) > 0 {
					kb, _ := strconv.ParseInt(f[0], 10, 64)
					sum += kb * 1024
				}
			}
		}
	}
	return sum
}
