package cgroups

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestResourcesFiles(t *testing.T) {
	r := Resources{MemoryBytes: 256 << 20, CPUs: 1.5, PidsMax: 100}
	want := map[string]string{
		"memory.max":      "268435456",
		"memory.swap.max": "0",
		"cpu.max":         "150000 100000",
		"pids.max":        "100",
	}
	if got := r.Files(); !reflect.DeepEqual(got, want) {
		t.Errorf("Files() = %v, want %v", got, want)
	}
	if got := r.Controllers(); !reflect.DeepEqual(got, []string{"cpu", "memory", "pids"}) {
		t.Errorf("Controllers() = %v", got)
	}
	if len((Resources{}).Files()) != 0 || !(Resources{}).IsZero() {
		t.Error("zero Resources should set nothing")
	}
}

func TestCPUQuotaRounding(t *testing.T) {
	// 0.333 CPUs must become a whole number of microseconds.
	if got := (Resources{CPUs: 0.333}).Files()["cpu.max"]; got != "33300 100000" {
		t.Errorf("cpu.max = %q", got)
	}
}

func TestParseMemory(t *testing.T) {
	good := map[string]int64{
		"256m": 256 << 20, "256M": 256 << 20, "256mb": 256 << 20,
		"1g": 1 << 30, "8192k": 8 << 20, "10485760": 10 << 20, " 64m ": 64 << 20,
	}
	for in, want := range good {
		got, err := ParseMemory(in)
		if err != nil || got != want {
			t.Errorf("ParseMemory(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	bad := []string{"", "m", "-5m", "1.5g", "10x", "1m", "1024", "99999999999999999g"}
	for _, in := range bad {
		if _, err := ParseMemory(in); err == nil {
			t.Errorf("ParseMemory(%q) succeeded, want an error", in)
		}
	}
}

func TestParseCPUs(t *testing.T) {
	if got, err := ParseCPUs("0.5"); err != nil || got != 0.5 {
		t.Errorf("ParseCPUs(0.5) = %v, %v", got, err)
	}
	tooMany := strings.Repeat("9", 4) // more CPUs than any CI runner has
	for _, in := range []string{"", "abc", "0", "0.001", "-1", "NaN", "Inf", tooMany} {
		if _, err := ParseCPUs(in); err == nil {
			t.Errorf("ParseCPUs(%q) succeeded, want an error", in)
		}
	}
	if _, err := ParseCPUs(strconv.Itoa(runtime.NumCPU())); err != nil {
		t.Errorf("all of this machine's CPUs should be allowed: %v", err)
	}
}

func TestValidatePids(t *testing.T) {
	for n, ok := range map[int64]bool{0: true, 16: true, 1000: true, 15: false, 1: false} {
		if err := ValidatePids(n); (err == nil) != ok {
			t.Errorf("ValidatePids(%d) = %v, want ok=%v", n, err, ok)
		}
	}
}

func TestFormatBytes(t *testing.T) {
	for n, want := range map[int64]string{512: "512B", 2048: "2.0KiB", 256 << 20: "256.0MiB", 3 << 30: "3.0GiB"} {
		if got := FormatBytes(n); got != want {
			t.Errorf("FormatBytes(%d) = %q, want %q", n, got, want)
		}
	}
}

// fakeRoot builds a directory that looks enough like /sys/fs/cgroup for
// Create to run against it without root or a real cgroup v2 mount.
func fakeRoot(t *testing.T, controllers string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte(controllers+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCreate(t *testing.T) {
	root := fakeRoot(t, "cpuset cpu io memory hugetlb pids")
	cg, err := Create(root, "web", Resources{MemoryBytes: 64 << 20, PidsMax: 50}, "memory")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, "hull", "web"); cg.Path != want {
		t.Errorf("path = %q, want %q", cg.Path, want)
	}
	// Controllers are enabled one level up, for the children: in the root
	// for hull/, and in hull/ for the container. "memory" asked for twice
	// is enabled once.
	for _, dir := range []string{root, filepath.Join(root, "hull")} {
		if got := readFile(t, filepath.Join(dir, "cgroup.subtree_control")); got != "+memory +pids" {
			t.Errorf("%s/cgroup.subtree_control = %q", dir, got)
		}
	}
	if got := readFile(t, filepath.Join(cg.Path, "memory.max")); got != "67108864" {
		t.Errorf("memory.max = %q", got)
	}
	if got := readFile(t, filepath.Join(cg.Path, "pids.max")); got != "50" {
		t.Errorf("pids.max = %q", got)
	}
	if _, err := os.Stat(filepath.Join(cg.Path, "cpu.max")); err == nil {
		t.Error("cpu.max written without a CPU limit")
	}

	// A second container with the same name must not reuse the cgroup.
	if _, err := Create(root, "web", Resources{}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("duplicate name: err = %v", err)
	}
}

func TestCreateMissingController(t *testing.T) {
	root := fakeRoot(t, "cpu memory") // no pids
	_, err := Create(root, "web", Resources{PidsMax: 50})
	if err == nil || !strings.Contains(err.Error(), `"pids" is not available`) {
		t.Errorf("err = %v", err)
	}
}

func TestStats(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"cpu.stat":      "usage_usec 1500000\nuser_usec 1000000\nsystem_usec 500000\n",
		"memory.events": "low 0\nhigh 0\nmax 12\noom 1\noom_kill 1\n",
		"memory.peak":   "33554432\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s, err := (&Cgroup{Path: dir}).Stats()
	if err != nil {
		t.Fatal(err)
	}
	want := Stats{CPUUsage: 1500 * time.Millisecond, MemoryPeak: 32 << 20, OOMKills: 1}
	if s != want {
		t.Errorf("Stats() = %+v, want %+v", s, want)
	}

	// Without the memory controller, only cpu.stat exists.
	os.Remove(filepath.Join(dir, "memory.events"))
	os.Remove(filepath.Join(dir, "memory.peak"))
	if s, err := (&Cgroup{Path: dir}).Stats(); err != nil || s.OOMKills != 0 || s.MemoryPeak != 0 {
		t.Errorf("Stats() without memory files = %+v, %v", s, err)
	}
}

func TestIsV2(t *testing.T) {
	if IsV2(t.TempDir()) {
		t.Error("a temp dir is not a cgroup v2 mount")
	}
}
