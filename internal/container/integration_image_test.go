//go:build integration

package container_test

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// tarDir writes the directory tree at src into a gzipped tarball, the way
// `tar -C src -czf dst .` would: the test rootfs becomes an image layer.
func tarDir(t *testing.T, src, dst string) {
	t.Helper()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	zw := gzip.NewWriter(out)
	tw := tar.NewWriter(zw)
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if rel == "." {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		link := ""
		if fi.Mode()&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(p); err != nil {
				return err
			}
		} else if !fi.Mode().IsRegular() && !fi.IsDir() {
			return nil // sockets, devices: not in a layer
		}
		hdr, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if fi.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(tw, f)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

// writeLayer writes a small uncompressed layer with the given entries:
// names ending in "/" are directories, everything else an empty file.
func writeLayer(t *testing.T, dst string, names ...string) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	for _, n := range names {
		hdr := &tar.Header{Name: n, Mode: 0o644, Typeflag: tar.TypeReg}
		if strings.HasSuffix(n, "/") {
			hdr.Mode, hdr.Typeflag = 0o755, tar.TypeDir
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

// hullEnv runs hull with HULL_ROOT pointing at a private image store.
func hullEnv(t *testing.T, root, bin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "HULL_ROOT="+root)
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

func TestImages(t *testing.T) {
	rootfs := testRootfs(t)
	bin := hullBinary(t)
	store := t.TempDir()
	work := t.TempDir()

	base := filepath.Join(work, "rootfs.tar.gz")
	tarDir(t, rootfs, base)
	if out, stderr, code := hullEnv(t, store, bin, "import", "base:test", base); code != 0 {
		t.Fatalf("import: exit %d, %s %s", code, out, stderr)
	}

	t.Run("images lists it", func(t *testing.T) {
		out, _, _ := hullEnv(t, store, bin, "images")
		if !strings.Contains(out, "base:test") {
			t.Errorf("hull images:\n%s", out)
		}
	})

	t.Run("the root is an overlay", func(t *testing.T) {
		out, stderr, code := hullEnv(t, store, bin, "run", "base:test", "/bin/sh", "-c",
			`grep " / / " /proc/self/mountinfo | cut -d" " -f9`)
		if code != 0 || out != "overlay" {
			t.Errorf("filesystem type of / = %q (exit %d, %s)", out, code, stderr)
		}
	})

	t.Run("writes stay in the container", func(t *testing.T) {
		// The first container writes a file and deletes one from the image.
		out, _, code := hullEnv(t, store, bin, "run", "base:test", "/bin/sh", "-c",
			"echo note > /note && rm /bin/ls && cat /note && ls /bin/ls 2>/dev/null; true")
		if code != 0 || out != "note" {
			t.Errorf("first container: %q, exit %d", out, code)
		}
		// The second container sees the image as it was.
		out, _, _ = hullEnv(t, store, bin, "run", "base:test", "/bin/sh", "-c",
			"test -e /note && echo note-leaked; test -e /bin/ls && echo ls-present")
		if out != "ls-present" {
			t.Errorf("second container: %q, want the untouched image", out)
		}
		// So does the layer on disk, and no container directory is left.
		leftovers, _ := filepath.Glob(filepath.Join(store, "layers", "sha256", "*", "note"))
		if len(leftovers) > 0 {
			t.Errorf("a container write reached the layer: %v", leftovers)
		}
		if entries, _ := os.ReadDir(filepath.Join(store, "containers")); len(entries) != 0 {
			t.Errorf("container directories left behind: %v", entries)
		}
	})

	t.Run("whiteouts across layers", func(t *testing.T) {
		// layer 2 adds files; layer 3 deletes one of them (.wh.) and
		// replaces a whole directory (.wh..wh..opq).
		l2 := filepath.Join(work, "l2.tar")
		l3 := filepath.Join(work, "l3.tar")
		writeLayer(t, l2, "srv/", "srv/keep", "srv/remove", "data/", "data/old1", "data/old2")
		writeLayer(t, l3, "srv/.wh.remove", "data/", "data/.wh..wh..opq", "data/new")
		if out, stderr, code := hullEnv(t, store, bin, "import", "layered:test", base, l2, l3); code != 0 {
			t.Fatalf("import: exit %d, %s %s", code, out, stderr)
		}
		out, stderr, code := hullEnv(t, store, bin, "run", "layered:test", "/bin/sh", "-c",
			"echo srv: $(ls /srv); echo data: $(ls /data)")
		if code != 0 || out != "srv: keep\ndata: new" {
			t.Errorf("got %q (exit %d, %s), want srv: keep / data: new", out, code, stderr)
		}
	})

	t.Run("layers are shared, not copied", func(t *testing.T) {
		// base:test and layered:test both use the rootfs layer: it must be
		// stored once (3 distinct layers in total, not 4).
		entries, _ := os.ReadDir(filepath.Join(store, "layers", "sha256"))
		if len(entries) != 3 {
			t.Errorf("%d layers stored, want 3", len(entries))
		}
	})

	t.Run("unknown image", func(t *testing.T) {
		_, stderr, code := hullEnv(t, store, bin, "run", "nosuch:image", "/bin/true")
		if code != 2 || !strings.Contains(stderr, "no image nosuch:image") {
			t.Errorf("exit %d, stderr %q", code, stderr)
		}
	})
}
