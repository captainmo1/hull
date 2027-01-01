package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeMountTarget(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	// Missing file and directory: created inside the rootfs.
	got, err := safeMountTarget(root, "/etc/hosts")
	must(err)
	if got != filepath.Join(root, "etc", "hosts") {
		t.Errorf("target = %q", got)
	}
	if fi, err := os.Stat(got); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("etc/hosts was not created as a regular file: %v", err)
	}

	// An existing regular file is used as it is.
	must(os.WriteFile(filepath.Join(root, "etc", "hostname"), []byte("old\n"), 0o644))
	if _, err := safeMountTarget(root, "/etc/hostname"); err != nil {
		t.Errorf("existing file: %v", err)
	}

	// A symlink as the file: refused, wherever it points.
	must(os.Symlink("/etc/shadow", filepath.Join(root, "etc", "resolv.conf")))
	if _, err := safeMountTarget(root, "/etc/resolv.conf"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked file: err = %v", err)
	}

	// A symlink as a directory on the way: refused too.
	evil := t.TempDir()
	must(os.Symlink("/", filepath.Join(evil, "etc")))
	if _, err := safeMountTarget(evil, "/etc/hosts"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked directory: err = %v", err)
	}

	// A directory where a file should be.
	must(os.Mkdir(filepath.Join(root, "etc", "dir-not-file"), 0o755))
	if _, err := safeMountTarget(root, "/etc/dir-not-file"); err == nil {
		t.Error("a directory was accepted as a file mount target")
	}
}

func TestMountOverlayRejectsSeparators(t *testing.T) {
	for _, bad := range []string{"/var/lib/hull,x/layer", "/var/lib/hull:x/layer"} {
		err := mountOverlay(&Overlay{Lower: []string{bad}, Upper: "/u", Work: "/w"}, t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "can't use a path") {
			t.Errorf("lower %q: err = %v", bad, err)
		}
	}
}
