package cgroups

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// DefaultRoot is where cgroup v2 is mounted on every modern distribution.
const DefaultRoot = "/sys/fs/cgroup"

// parentName is the cgroup all hull containers live under:
// /sys/fs/cgroup/hull/<container name>.
const parentName = "hull"

// cgroup2Magic is the filesystem type statfs(2) reports for cgroup v2.
const cgroup2Magic = 0x63677270

// IsV2 reports whether root is a cgroup v2 ("unified") mount. Machines
// still on cgroup v1 have a tmpfs there instead, with one directory per
// controller.
func IsV2(root string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err != nil {
		return false
	}
	return int64(st.Type) == cgroup2Magic
}

// Cgroup is one container's cgroup directory.
type Cgroup struct {
	Path string
}

// Create makes root/hull/<name>, enables the controllers that r (plus
// any extra ones) needs, and writes the limits. The container's process
// isn't in it yet: the caller starts it there with CLONE_INTO_CGROUP.
func Create(root, name string, r Resources, extra ...string) (*Cgroup, error) {
	need := dedupe(append(r.Controllers(), extra...))

	// 1. Which controllers does this kernel offer? cgroup.controllers in
	// the root lists them, e.g. "cpuset cpu io memory hugetlb pids".
	avail, err := readControllers(filepath.Join(root, "cgroup.controllers"))
	if err != nil {
		return nil, err
	}
	for _, c := range need {
		if !avail[c] {
			return nil, fmt.Errorf("cgroup controller %q is not available on this machine", c)
		}
	}

	// 2. A controller only works in a cgroup if its *parent* enabled it
	// for its children, through cgroup.subtree_control. So we enable them
	// in the root for hull/, and in hull/ for each container. hull/ itself
	// never holds a process: cgroup v2's "no internal processes" rule says
	// a cgroup that hands controllers to children can't have members.
	parent := filepath.Join(root, parentName)
	if err := enableControllers(root, need); err != nil {
		return nil, err
	}
	if err := os.Mkdir(parent, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create %s: %w", parent, err)
	}
	if err := enableControllers(parent, need); err != nil {
		return nil, err
	}

	// 3. The container's own cgroup. mkdir in cgroupfs creates a cgroup,
	// complete with its interface files.
	cg := &Cgroup{Path: filepath.Join(parent, name)}
	if err := os.Mkdir(cg.Path, 0o755); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("a container named %q is already running (or its cgroup %s was left behind)", name, cg.Path)
		}
		return nil, fmt.Errorf("create %s: %w", cg.Path, err)
	}

	// 4. The limits. Writing a file *is* the API.
	files := r.Files()
	for _, file := range sortedKeys(files) {
		err := os.WriteFile(filepath.Join(cg.Path, file), []byte(files[file]), 0o644)
		// memory.swap.max doesn't exist when the kernel has no swap
		// accounting. Without swap there's nothing to limit, so skip it.
		if err != nil && !(file == "memory.swap.max" && errors.Is(err, fs.ErrNotExist)) {
			_ = os.Remove(cg.Path)
			return nil, fmt.Errorf("set %s=%s: %w", file, files[file], err)
		}
	}
	return cg, nil
}

// dedupe returns the controllers sorted, each once.
func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range in {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func readControllers(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s (is this cgroup v2?): %w", path, err)
	}
	m := map[string]bool{}
	for _, c := range strings.Fields(string(b)) {
		m[c] = true
	}
	return m, nil
}

// enableControllers writes "+cpu +memory ..." to dir/cgroup.subtree_control.
// Enabling one that's already on is a no-op, so this is safe to repeat.
func enableControllers(dir string, controllers []string) error {
	if len(controllers) == 0 {
		return nil
	}
	var b strings.Builder
	for i, c := range controllers {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("+" + c)
	}
	path := filepath.Join(dir, "cgroup.subtree_control")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("enable %s in %s: %w", b.String(), path, err)
	}
	return nil
}

// Open returns a directory file descriptor for the cgroup, for
// SysProcAttr.CgroupFD. The caller closes it once the process started.
func (c *Cgroup) Open() (*os.File, error) {
	f, err := os.OpenFile(c.Path, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("open cgroup %s: %w", c.Path, err)
	}
	return f, nil
}

// Stats is what the container used, read when it exits.
type Stats struct {
	CPUUsage   time.Duration // total CPU time, all CPUs (cpu.stat usage_usec)
	MemoryPeak int64         // highest memory use in bytes (memory.peak), 0 if unknown
	OOMKills   int64         // processes the OOM killer stopped (memory.events oom_kill)
}

// Stats reads the cgroup's counters. Files a controller didn't create
// read as zero, so this works with or without limits.
func (c *Cgroup) Stats() (Stats, error) {
	var s Stats
	cpu, err := readKeyed(filepath.Join(c.Path, "cpu.stat"))
	if err != nil {
		return s, err
	}
	s.CPUUsage = time.Duration(cpu["usage_usec"]) * time.Microsecond

	if events, err := readKeyed(filepath.Join(c.Path, "memory.events")); err == nil {
		s.OOMKills = events["oom_kill"]
	}
	// memory.peak needs Linux 5.19 or newer.
	if b, err := os.ReadFile(filepath.Join(c.Path, "memory.peak")); err == nil {
		s.MemoryPeak, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	return s, nil
}

// readKeyed parses "flat keyed" cgroup files: one "key value" per line.
func readKeyed(path string) (map[string]int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]int64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
			m[fields[0]] = v
		}
	}
	return m, sc.Err()
}

// Destroy kills anything still in the cgroup and removes it.
//
// When a PID namespace's init exits, the kernel kills every other process
// in that namespace, so usually nothing is left. cgroup.kill (Linux 5.14+)
// makes sure, and also catches processes that escaped the PID namespace
// but not the cgroup. rmdir fails with EBUSY until the last process is
// gone, so we retry for a moment.
func (c *Cgroup) Destroy() error {
	if err := os.WriteFile(filepath.Join(c.Path, "cgroup.kill"), []byte("1"), 0o644); err != nil &&
		!errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("kill cgroup %s: %w", c.Path, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Rmdir(c.Path)
		if err == nil || errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if !errors.Is(err, syscall.EBUSY) || time.Now().After(deadline) {
			return fmt.Errorf("remove cgroup %s: %w", c.Path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
