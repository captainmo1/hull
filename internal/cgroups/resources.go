// Package cgroups puts a container in its own cgroup v2 and applies
// resource limits to it. Start with docs/WALKTHROUGH.md, chapter 3.
//
// cgroup v2 is a filesystem, usually mounted at /sys/fs/cgroup. Every
// directory is a cgroup, every process belongs to exactly one, and you
// control it by writing plain text into files: "268435456" into
// memory.max is a 256 MiB memory limit. There's no special API.
package cgroups

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// cpuPeriod is the scheduling period for cpu.max, in microseconds.
// 100ms is the kernel's default and what Docker uses.
const cpuPeriod = 100_000

// minMemory keeps users from setting a limit so low that hull's own init
// process (a Go program, which runs inside the cgroup until it execs
// the user's command) is OOM-killed before the container even starts.
// Docker's minimum is 6 MiB for the same kind of reason.
const minMemory = 6 << 20

// minPids exists for the same reason: pids.max counts threads, not just
// processes, and the Go runtime in hull's init starts several threads.
const minPids = 16

// Resources are the limits for one container. Zero means "no limit".
type Resources struct {
	MemoryBytes int64   `json:"memory_bytes,omitempty"`
	CPUs        float64 `json:"cpus,omitempty"`
	PidsMax     int64   `json:"pids_max,omitempty"`
}

// IsZero reports whether no limit is set.
func (r Resources) IsZero() bool {
	return r.MemoryBytes == 0 && r.CPUs == 0 && r.PidsMax == 0
}

// Controllers returns the cgroup controllers these limits need, sorted.
func (r Resources) Controllers() []string {
	var c []string
	if r.CPUs > 0 {
		c = append(c, "cpu")
	}
	if r.MemoryBytes > 0 {
		c = append(c, "memory")
	}
	if r.PidsMax > 0 {
		c = append(c, "pids")
	}
	return c
}

// Files maps cgroup v2 interface files to the values that apply r.
//
//	memory.max       hard memory limit in bytes. Going over it triggers
//	                 reclaim, then the OOM killer, inside this cgroup only.
//	memory.swap.max  0: no swapping, so memory.max is the real limit and
//	                 the container can't slow the host down by thrashing.
//	cpu.max          "QUOTA PERIOD": at most QUOTA µs of CPU time every
//	                 PERIOD µs. 1.5 CPUs = "150000 100000".
//	pids.max         most tasks (processes and threads) at once. This is
//	                 what stops a fork bomb.
func (r Resources) Files() map[string]string {
	f := map[string]string{}
	if r.MemoryBytes > 0 {
		f["memory.max"] = strconv.FormatInt(r.MemoryBytes, 10)
		f["memory.swap.max"] = "0"
	}
	if r.CPUs > 0 {
		quota := int64(math.Round(r.CPUs * cpuPeriod))
		f["cpu.max"] = fmt.Sprintf("%d %d", quota, cpuPeriod)
	}
	if r.PidsMax > 0 {
		f["pids.max"] = strconv.FormatInt(r.PidsMax, 10)
	}
	return f
}

// sortedKeys returns the keys of m in order, so files are always
// written in the same order and errors are reproducible.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ParseMemory parses sizes like "512k", "256m", "1g" or "1048576" (bytes).
// Units are binary: 1k = 1024 bytes, as in Docker.
func ParseMemory(s string) (int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, errors.New("memory: empty value")
	}
	units := map[string]int64{
		"": 1, "b": 1,
		"k": 1 << 10, "kb": 1 << 10,
		"m": 1 << 20, "mb": 1 << 20,
		"g": 1 << 30, "gb": 1 << 30,
	}
	digits, unit := s, ""
	if i := strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		digits, unit = s[:i], s[i:]
	}
	mult, ok := units[unit]
	n, err := strconv.ParseInt(digits, 10, 64)
	if !ok || err != nil || n <= 0 {
		return 0, fmt.Errorf("memory: %q is not a size like 256m or 1g", s)
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("memory: %q is too large", s)
	}
	bytes := n * mult
	if bytes < minMemory {
		return 0, fmt.Errorf("memory: %q is below the minimum of 6m", s)
	}
	return bytes, nil
}

// ParseCPUs parses a CPU count like "0.5" or "2". It can't exceed the
// number of CPUs this machine has: a limit you can never reach is
// almost always a typo.
func ParseCPUs(s string) (float64, error) {
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("cpus: %q is not a number like 0.5 or 2", s)
	}
	if n < 0.01 {
		return 0, fmt.Errorf("cpus: %q is below the minimum of 0.01", s)
	}
	if max := runtime.NumCPU(); n > float64(max) {
		return 0, fmt.Errorf("cpus: %q is more than the %d CPUs this machine has", s, max)
	}
	return n, nil
}

// ValidatePids checks a --pids value.
func ValidatePids(n int64) error {
	if n != 0 && n < minPids {
		return fmt.Errorf("pids: %d is below the minimum of %d (hull's init needs a few threads before it execs your command)", n, minPids)
	}
	return nil
}

// FormatBytes renders a byte count for humans: 268435456 -> "256.0MiB".
func FormatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
