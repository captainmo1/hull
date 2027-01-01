//go:build integration

package container_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurity(t *testing.T) {
	rootfs := testRootfs(t)
	bin := hullBinary(t)

	status := func(t *testing.T, args ...string) map[string]string {
		t.Helper()
		args = append(append([]string{"run"}, args...), rootfs, "/bin/cat", "/proc/self/status")
		out, stderr, code := hullRunArgs(t, bin, args...)
		if code != 0 {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		m := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				m[k] = strings.Join(strings.Fields(v), " ")
			}
		}
		return m
	}

	t.Run("default: capabilities, no_new_privs, seccomp", func(t *testing.T) {
		s := status(t)
		want := map[string]string{
			"CapEff": "00000000a00425fb", "CapPrm": "00000000a00425fb", "CapBnd": "00000000a00425fb",
			"CapAmb": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2", "Uid": "0 0 0 0",
		}
		for k, v := range want {
			if s[k] != v {
				t.Errorf("%s = %q, want %q", k, s[k], v)
			}
		}
	})

	t.Run("privileged operations are refused", func(t *testing.T) {
		for name, script := range map[string]string{
			"mount":             "mkdir -p /mnt && mount -t tmpfs none /mnt",
			"unshare":           "unshare -n true",
			"mknod (chapter 2)": "mknod /tmp/sda b 8 0",
			"set the clock":     "date -s 2000-01-01",
			"write a sysctl":    "echo 1 > /proc/sys/vm/drop_caches",
			"write to /sys":     "touch /sys/kernel/x",
		} {
			// Some busybox tools (date -s) print the error but exit 0, so
			// an error message counts as refused too.
			_, stderr, code := hullRunArgs(t, bin, "run", rootfs, "/bin/sh", "-c", script)
			if code == 0 && stderr == "" {
				t.Errorf("%s succeeded", name)
			}
		}
		// What root in the container *can* still do.
		out, stderr, code := hullRunArgs(t, bin, "run", rootfs, "/bin/sh", "-c",
			"chown 1234 /tmp && ping -c 1 -W 2 127.0.0.1 > /dev/null && echo allowed")
		if code != 0 || out != "allowed" {
			t.Errorf("chown and ping should work: exit %d, %q %q", code, out, stderr)
		}
	})

	t.Run("host information is masked", func(t *testing.T) {
		out, _, _ := hullRunArgs(t, bin, "run", rootfs, "/bin/sh", "-c",
			"for f in /proc/kcore /proc/keys /proc/timer_list; do [ -e $f ] && wc -c < $f; done; "+
				"for d in /proc/acpi /sys/firmware; do [ -d $d ] && ls -A $d | wc -l; done")
		for _, n := range strings.Fields(out) {
			if n != "0" {
				t.Errorf("masked paths show content: %q", out)
				break
			}
		}
	})

	t.Run("--cap-add and --seccomp unconfined open it up again", func(t *testing.T) {
		out, stderr, code := hullRunArgs(t, bin, "run", "--cap-add", "SYS_ADMIN", "--seccomp", "unconfined", rootfs, "/bin/sh", "-c",
			"mkdir -p /mnt && mount -t tmpfs none /mnt && echo mounted")
		if code != 0 || out != "mounted" {
			t.Errorf("exit %d, %q %q", code, out, stderr)
		}
		// With the capability but the filter on, seccomp still says no.
		if _, _, code := hullRunArgs(t, bin, "run", "--cap-add", "SYS_ADMIN", rootfs, "/bin/sh", "-c",
			"mkdir -p /mnt && mount -t tmpfs none /mnt"); code == 0 {
			t.Error("mount worked with the seccomp filter on")
		}
	})

	t.Run("--cap-drop ALL", func(t *testing.T) {
		if s := status(t, "--cap-drop", "ALL"); s["CapEff"] != "0000000000000000" || s["CapBnd"] != "0000000000000000" {
			t.Errorf("CapEff %q CapBnd %q", s["CapEff"], s["CapBnd"])
		}
	})

	t.Run("-u runs as another user, without capabilities", func(t *testing.T) {
		s := status(t, "-u", "1000:2000")
		if s["Uid"] != "1000 1000 1000 1000" || s["Gid"] != "2000 2000 2000 2000" || s["CapEff"] != "0000000000000000" {
			t.Errorf("Uid %q Gid %q CapEff %q", s["Uid"], s["Gid"], s["CapEff"])
		}
		out, _, _ := hullRunArgs(t, bin, "run", "-u", "1000", rootfs, "/bin/sh", "-c", "echo $HOME; touch /etc/x 2>/dev/null || echo denied")
		if out != "/\ndenied" {
			t.Errorf("HOME and file access as uid 1000: %q", out)
		}
	})

	// No commas in this name: t.TempDir puts it in a path, and overlayfs
	// can't take paths with commas (see mountOverlay).
	t.Run("a named user from the image passwd file", func(t *testing.T) {
		store := t.TempDir()
		work := t.TempDir()
		base := filepath.Join(work, "rootfs.tar.gz")
		tarDir(t, rootfs, base)
		// A layer on top with an "app" user and a "staff" group it belongs to.
		etc := filepath.Join(work, "etc-layer")
		os.MkdirAll(filepath.Join(etc, "etc"), 0o755)
		os.MkdirAll(filepath.Join(etc, "home", "app"), 0o755)
		os.WriteFile(filepath.Join(etc, "etc", "passwd"), []byte("root:x:0:0:root:/root:/bin/sh\napp:x:1234:1234::/home/app:/bin/sh\n"), 0o644)
		os.WriteFile(filepath.Join(etc, "etc", "group"), []byte("root:x:0:\napp:x:1234:\nstaff:x:50:app\n"), 0o644)
		layer := filepath.Join(work, "etc.tar.gz")
		tarDir(t, etc, layer)
		if out, stderr, code := hullEnv(t, store, bin, "import", "users:test", base, layer); code != 0 {
			t.Fatalf("import: %s %s", out, stderr)
		}
		out, stderr, code := hullEnv(t, store, bin, "run", "-u", "app", "users:test", "/bin/sh", "-c", "id -u; id -g; id -G; echo $HOME")
		if code != 0 || out != "1234\n1234\n1234 50\n/home/app" {
			t.Errorf("exit %d, %q, stderr %q", code, out, stderr)
		}
	})
}
