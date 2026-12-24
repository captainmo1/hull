//go:build integration

package container_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/captainmo1/hull/internal/cgroups"
)

// hullRunArgs runs hull with the given arguments and returns stdout,
// stderr and the exit code.
func hullRunArgs(t *testing.T, bin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run hull: %v", err)
	}
	return strings.TrimSpace(out.String()), errb.String(), code
}

func TestCgroups(t *testing.T) {
	rootfs := testRootfs(t)
	if !cgroups.IsV2(cgroups.DefaultRoot) {
		t.Skip("cgroup tests need cgroup v2")
	}
	bin := hullBinary(t)

	t.Run("limits are written and the cgroup is removed", func(t *testing.T) {
		name := "hull-it-limits"
		dir := filepath.Join(cgroups.DefaultRoot, "hull", name)
		cmd := exec.Command(bin, "run", "--name", name, "--memory", "32m", "--cpus", "0.5", "--pids", "64",
			rootfs, "/bin/sleep", "2")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}

		// Wait for the cgroup to appear while the container sleeps.
		var procs string
		for i := 0; i < 100; i++ {
			if b, err := os.ReadFile(filepath.Join(dir, "cgroup.procs")); err == nil && len(b) > 0 {
				procs = string(b)
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if procs == "" {
			t.Fatalf("no process showed up in %s", dir)
		}
		want := map[string]string{"memory.max": "33554432", "cpu.max": "50000 100000", "pids.max": "64"}
		for file, value := range want {
			b, err := os.ReadFile(filepath.Join(dir, file))
			if err != nil {
				t.Errorf("read %s: %v", file, err)
				continue
			}
			if got := strings.TrimSpace(string(b)); got != value {
				t.Errorf("%s = %q, want %q", file, got, value)
			}
		}
		// hull itself must stay outside: only the container belongs here.
		if strings.Contains(procs, strconv.Itoa(cmd.Process.Pid)+"\n") {
			t.Errorf("hull's own PID %d is in the container's cgroup", cmd.Process.Pid)
		}

		if err := cmd.Wait(); err != nil {
			t.Fatalf("container failed: %v", err)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("cgroup %s still exists after the container exited", dir)
		}
	})

	t.Run("going over --memory gets the OOM killer", func(t *testing.T) {
		// tail must hold its whole input in memory to find the "last
		// lines" of a stream with no newlines: 64 MiB against a 32 MiB limit.
		_, stderr, code := hullRunArgs(t, bin, "run", "--memory", "32m", rootfs,
			"/bin/sh", "-c", "head -c 64m /dev/zero | tail > /dev/null")
		t.Logf("exit %d, stderr: %s", code, stderr)
		if code != 128+9 {
			t.Errorf("exit code = %d, want %d (SIGKILL)", code, 128+9)
		}
		if !strings.Contains(stderr, "OOM killer stopped") {
			t.Errorf("stderr = %q, want hull's OOM message", stderr)
		}
	})

	t.Run("--pids stops a fork bomb", func(t *testing.T) {
		// Try to start 30 background sleeps under a limit of 16 tasks.
		// The shell's fork(2) fails with EAGAIN once the cgroup is full.
		_, stderr, code := hullRunArgs(t, bin, "run", "--pids", "16", rootfs, "/bin/sh", "-c",
			"i=0; while [ $i -lt 30 ]; do sleep 5 & i=$((i+1)); done; echo all started")
		t.Logf("exit %d, stderr: %s", code, stderr)
		if code == 0 || !strings.Contains(strings.ToLower(stderr), "fork") {
			t.Errorf("exit %d, stderr %q: want a failed fork", code, stderr)
		}
	})

	t.Run("--cpus throttles", func(t *testing.T) {
		// Spin for 2 seconds of wall time with half a CPU: the cgroup
		// should record about 1 second of CPU time, not 2.
		_, stderr, _ := hullRunArgs(t, bin, "run", "--cpus", "0.5", "--stats", rootfs, "/bin/sh", "-c",
			"timeout 2 sh -c 'while :; do :; done'; true")
		m := regexp.MustCompile(`cpu ([0-9.]+)s`).FindStringSubmatch(stderr)
		if m == nil {
			t.Fatalf("no stats line in stderr %q", stderr)
		}
		t.Logf("stderr: %s", stderr)
		used, _ := strconv.ParseFloat(m[1], 64)
		if used < 0.5 || used > 1.5 {
			t.Errorf("used %.2fs of CPU in 2s with --cpus 0.5, want about 1s", used)
		}
	})

	t.Run("--stats works without limits", func(t *testing.T) {
		_, stderr, code := hullRunArgs(t, bin, "run", "--stats", rootfs, "/bin/true")
		if code != 0 || !regexp.MustCompile(`hull: stats: cpu [0-9.]+s, memory peak [0-9.]+[KMG]iB, oom kills 0`).MatchString(stderr) {
			t.Errorf("exit %d, stderr %q", code, stderr)
		}
	})

	t.Run("two containers can't share a name", func(t *testing.T) {
		name := "hull-it-dup"
		first := exec.Command(bin, "run", "--name", name, "--stats", rootfs, "/bin/sleep", "2")
		if err := first.Start(); err != nil {
			t.Fatal(err)
		}
		defer first.Wait()
		dir := filepath.Join(cgroups.DefaultRoot, "hull", name)
		for i := 0; i < 100; i++ {
			if _, err := os.Stat(dir); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		_, stderr, code := hullRunArgs(t, bin, "run", "--name", name, "--stats", rootfs, "/bin/true")
		if code == 0 || !strings.Contains(stderr, "already running") {
			t.Errorf("exit %d, stderr %q: want a name clash", code, stderr)
		}
	})
}
