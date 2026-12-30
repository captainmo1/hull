//go:build integration

package container_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPull pulls real images from public registries. It needs the
// internet, and it counts against Docker Hub's anonymous pull limit, so
// it only runs when HULL_TEST_PULL is set (CI sets it on one job).
func TestPull(t *testing.T) {
	if os.Getenv("HULL_TEST_PULL") == "" {
		t.Skip("set HULL_TEST_PULL=1 to pull real images")
	}
	testRootfs(t) // for the root check; pulled images don't need a rootfs
	bin := hullBinary(t)
	store := t.TempDir()

	t.Run("pull alpine from Docker Hub", func(t *testing.T) {
		out, stderr, code := hullEnv(t, store, bin, "pull", "alpine")
		t.Logf("%s%s", out, stderr)
		if code != 0 || !strings.Contains(out, "pulled alpine:latest (manifest sha256:") {
			t.Fatalf("exit %d", code)
		}
		if !strings.Contains(out, "index: picked linux/amd64") {
			t.Errorf("Docker Hub serves alpine as a multi-platform index; expected a platform pick")
		}
	})

	t.Run("run it with its own command and environment", func(t *testing.T) {
		out, stderr, code := hullEnv(t, store, bin, "run", "alpine", "cat", "/etc/os-release")
		if code != 0 || !strings.Contains(out, "Alpine Linux") {
			t.Errorf("exit %d, out %q, stderr %q", code, out, stderr)
		}
		// No command: the image's Cmd (/bin/sh) runs, reads empty stdin, exits.
		if _, stderr, code := hullEnv(t, store, bin, "run", "alpine"); code != 0 {
			t.Errorf("default command: exit %d, stderr %q", code, stderr)
		}
		out, _, _ = hullEnv(t, store, bin, "run", "-e", "X=1", "-w", "/srv", "alpine", "/bin/sh", "-c", "echo $X $(pwd) $PATH")
		if out != "1 /srv /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" {
			t.Errorf("env and workdir: %q", out)
		}
	})

	t.Run("pulling again reuses the layers", func(t *testing.T) {
		out, _, code := hullEnv(t, store, bin, "pull", "docker.io/library/alpine:latest")
		if code != 0 || !strings.Contains(out, "already exists") {
			t.Errorf("exit %d, out %q", code, out)
		}
	})

	t.Run("another registry: Amazon ECR Public", func(t *testing.T) {
		ref := "public.ecr.aws/docker/library/busybox:latest"
		out, stderr, code := hullEnv(t, store, bin, "pull", ref)
		t.Logf("%s%s", out, stderr)
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
		out, _, code = hullEnv(t, store, bin, "run", ref, "echo", "hello from ECR")
		if code != 0 || out != "hello from ECR" {
			t.Errorf("exit %d, out %q", code, out)
		}
	})

	t.Run("rmi removes the image and its layers", func(t *testing.T) {
		before, _ := os.ReadDir(filepath.Join(store, "layers", "sha256"))
		out, _, code := hullEnv(t, store, bin, "rmi", "alpine")
		if code != 0 || !strings.Contains(out, "deleted layer sha256:") {
			t.Errorf("exit %d, out %q", code, out)
		}
		after, _ := os.ReadDir(filepath.Join(store, "layers", "sha256"))
		if len(after) >= len(before) {
			t.Errorf("layers: %d before, %d after", len(before), len(after))
		}
		if out, _, _ := hullEnv(t, store, bin, "images"); strings.Contains(out, "alpine") && !strings.Contains(out, "busybox") {
			t.Errorf("images after rmi:\n%s", out)
		}
	})
}
