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
		// After pivot_root and the unmount, every mount in the container
		// must be one hull made: "/", /proc (and the masked and read-only
		// paths in it), /sys, /dev with its parts, and the /etc files.
		// Nothing from the host's mount table may be left.
		got, _ := hullRun(t, bin, rootfs, "cut -d' ' -f5 /proc/self/mountinfo | sort -u | tr '\\n' ' '")
		var stray []string
		for _, m := range strings.Fields(got) {
			ok := m == "/" || m == "/etc/hostname" || m == "/etc/hosts"
			for _, prefix := range []string{"/proc", "/sys", "/dev"} {
				ok = ok || m == prefix || strings.HasPrefix(m, prefix+"/")
			}
			if !ok {
				stray = append(stray, m)
			}
		}
		if len(stray) > 0 || !strings.Contains(got, "/proc/sys") || !strings.Contains(got, "/dev/pts") {
			t.Errorf("mount points = %q; unexpected: %v", got, stray)
		}
	})

	t.Run("/dev holds only the minimal set", func(t *testing.T) {
		// No host disks, no /dev/mem, no GPUs: only the devices and
		// links from dev_linux.go.
		got, _ := hullRun(t, bin, rootfs, "ls /dev | tr '\\n' ' '")
		want := "fd full mqueue null ptmx pts random shm stderr stdin stdout tty urandom zero"
		if got != want && got != strings.Replace(want, " tty", "", 1) {
			t.Errorf("ls /dev = %q, want %q", got, want)
		}
	})

	t.Run("device nodes work", func(t *testing.T) {
		got, _ := hullRun(t, bin, rootfs,
			"echo discarded > /dev/null && head -c 4 /dev/zero | od -An -tx1 | tr -d ' \\n'")
		if got != "00000000" {
			t.Errorf("/dev/zero gave %q, want four zero bytes", got)
		}
		// /dev/full exists to test what programs do when a disk fills up.
		got, _ = hullRun(t, bin, rootfs, "echo x 2>/dev/null > /dev/full; echo $?")
		if got != "1" {
			t.Errorf("writing to /dev/full exited %q, want 1", got)
		}
	})

	t.Run("own pseudo-terminal instance", func(t *testing.T) {
		// devpts with "newinstance" starts empty: the host's terminals
		// (/dev/pts/0, /dev/pts/1...) aren't visible.
		got, _ := hullRun(t, bin, rootfs, "ls /dev/pts")
		if got != "ptmx" {
			t.Errorf("ls /dev/pts = %q, want only ptmx", got)
		}
	})

	t.Run("/dev/shm is the container's own tmpfs", func(t *testing.T) {
		got, _ := hullRun(t, bin, rootfs, "echo ok > /dev/shm/hull-probe && cat /dev/shm/hull-probe && stat -f -c %T /dev/shm")
		if got != "ok\ntmpfs" {
			t.Errorf("got %q, want %q", got, "ok\ntmpfs")
		}
		hostShm := "/dev/shm/hull-probe"
		if _, err := os.Stat(hostShm); err == nil {
			t.Errorf("%s appeared on the host", hostShm)
		}
	})

	t.Run("nothing leaks into the rootfs on disk", func(t *testing.T) {
		// /dev is a tmpfs, so the files we created there must not show
		// up in the rootfs directory on the host.
		if _, err := os.Stat(filepath.Join(rootfs, "dev", "null")); err == nil {
			t.Errorf("rootfs/dev/null exists on disk after the container exited")
		}
	})

	t.Run("a real distribution runs", func(t *testing.T) {
		// Only with the Alpine rootfs (make rootfs-alpine): its package
		// manager is a dynamically linked program, so this also checks
		// that the musl loader and libraries resolve inside the new root.
		if _, err := os.Stat(filepath.Join(rootfs, "sbin", "apk")); err != nil {
			t.Skip("not an Alpine rootfs")
		}
		got, code := hullRun(t, bin, rootfs, "apk --version")
		if code != 0 || !strings.HasPrefix(got, "apk-tools") {
			t.Errorf("apk --version = %q (exit %d), want apk-tools ...", got, code)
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
