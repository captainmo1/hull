//go:build integration

// Integration tests start real containers, so they need root and a rootfs
// with /bin/sh. Run them with:
//
//	make rootfs integration
package container_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hullBinary returns the hull binary to test: $HULL_BINARY if set (that's
// how `make integration` and CI run it, so the Go toolchain never needs
// root), otherwise a fresh build.
func hullBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("HULL_BINARY"); bin != "" {
		return bin
	}
	bin := filepath.Join(t.TempDir(), "hull")
	out, err := exec.Command("go", "build", "-o", bin, "../../cmd/hull").CombinedOutput()
	if err != nil {
		t.Fatalf("build hull: %v\n%s", err, out)
	}
	return bin
}

func testRootfs(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("integration tests need root")
	}
	rootfs := os.Getenv("HULL_TEST_ROOTFS")
	if rootfs == "" {
		t.Skip("set HULL_TEST_ROOTFS to a rootfs directory with /bin/sh (see `make rootfs`)")
	}
	return rootfs
}

// hullRun runs `hull run --hostname box <rootfs> /bin/sh -c <script>` and
// returns trimmed stdout and the exit code.
func hullRun(t *testing.T, bin, rootfs, script string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, "run", "--hostname", "box", rootfs, "/bin/sh", "-c", script)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run hull: %v", err)
	}
	if stderr.Len() > 0 {
		t.Logf("stderr: %s", stderr.String())
	}
	return strings.TrimSpace(string(out)), code
}

func TestContainer(t *testing.T) {
	rootfs := testRootfs(t)
	bin := hullBinary(t)
	hostHostname, _ := os.Hostname()

	t.Run("own hostname", func(t *testing.T) {
		got, _ := hullRun(t, bin, rootfs, "hostname")
		if got != "box" {
			t.Errorf("hostname in container = %q, want %q", got, "box")
		}
		if now, _ := os.Hostname(); now != hostHostname {
			t.Errorf("host hostname changed from %q to %q", hostHostname, now)
		}
	})

	t.Run("is PID 1", func(t *testing.T) {
		got, _ := hullRun(t, bin, rootfs, "echo $$")
		if got != "1" {
			t.Errorf("shell PID = %q, want 1", got)
		}
	})

	t.Run("sees only its own processes", func(t *testing.T) {
		// Every numeric entry in /proc is a process. A shell glob and
		// builtins start no new processes, so with our own PID namespace and
		// procfs the shell itself should be the only process there is.
		got, _ := hullRun(t, bin, rootfs, "set -- /proc/[0-9]*; echo $# $1")
		if got != "1 /proc/1" {
			t.Errorf("container sees %q, want only /proc/1", got)
		}
	})

	t.Run("root is the rootfs", func(t *testing.T) {
		marker := filepath.Join(rootfs, "hull-marker")
		if err := os.WriteFile(marker, []byte("inside"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(marker) })
		got, _ := hullRun(t, bin, rootfs, "cat /hull-marker")
		if got != "inside" {
			t.Errorf("cat /hull-marker = %q, want %q", got, "inside")
		}
	})

	t.Run("old root is gone", func(t *testing.T) {
		// After pivot_root and the unmount, the mount table should hold
		// only "/" and "/proc".
		got, _ := hullRun(t, bin, rootfs, "cut -d' ' -f5 /proc/self/mountinfo | sort | tr '\\n' ' '")
		if got != "/ /proc" {
			t.Errorf("mount points = %q, want %q", got, "/ /proc")
		}
	})

	t.Run("exit code is passed through", func(t *testing.T) {
		if _, code := hullRun(t, bin, rootfs, "exit 7"); code != 7 {
			t.Errorf("exit code = %d, want 7", code)
		}
	})

	t.Run("PID 1 ignores signals it has no handler for", func(t *testing.T) {
		// The kernel protects a namespace's init: a signal sent from inside
		// the namespace is dropped unless PID 1 installed a handler for it.
		// That even covers SIGKILL, and a process signalling itself. This is
		// why `docker stop` on a container running a bare shell has to time
		// out and fall back to SIGKILL from outside.
		got, _ := hullRun(t, bin, rootfs, "kill -TERM $$; kill -KILL $$; echo survived")
		if got != "survived" {
			t.Errorf("output = %q, want %q", got, "survived")
		}
	})
}
