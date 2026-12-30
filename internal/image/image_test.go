package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type entry struct {
	name string
	typ  byte
	body string
	link string
	mode int64
}

func file(name, body string) entry {
	return entry{name: name, typ: tar.TypeReg, body: body, mode: 0o644}
}
func dir(name string) entry          { return entry{name: name, typ: tar.TypeDir, mode: 0o755} }
func symlink(name, to string) entry  { return entry{name: name, typ: tar.TypeSymlink, link: to} }
func hardlink(name, to string) entry { return entry{name: name, typ: tar.TypeLink, link: to} }

// makeTar builds a layer in memory, optionally gzip-compressed.
func makeTar(t *testing.T, gz bool, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w = &buf
	var zw *gzip.Writer
	tw := tar.NewWriter(w)
	if gz {
		zw = gzip.NewWriter(w)
		tw = tar.NewWriter(zw)
	}
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: e.mode,
			Size: int64(len(e.body)), ModTime: time.Unix(1700000000, 0)}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if zw != nil {
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestUnpack(t *testing.T) {
	for _, gz := range []bool{false, true} {
		layer := makeTar(t, gz,
			dir("./"),
			dir("bin/"),
			entry{name: "bin/busybox", typ: tar.TypeReg, body: "#!binary", mode: 0o4755},
			symlink("bin/sh", "/bin/busybox"), // absolute: resolved inside the container later
			hardlink("bin/ash", "bin/busybox"),
			file("/etc/motd", "hello\n"), // leading slash: still inside the layer
		)
		dst := t.TempDir()
		if _, err := Unpack(bytes.NewReader(layer), dst); err != nil {
			t.Fatalf("gzip=%v: %v", gz, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "etc/motd")); string(b) != "hello\n" {
			t.Errorf("gzip=%v: etc/motd = %q", gz, b)
		}
		fi, err := os.Stat(filepath.Join(dst, "bin/busybox"))
		if err != nil || fi.Mode()&os.ModeSetuid == 0 || fi.Mode().Perm() != 0o755 {
			t.Errorf("gzip=%v: bin/busybox mode = %v, %v; want setuid 0755", gz, fi.Mode(), err)
		}
		if to, _ := os.Readlink(filepath.Join(dst, "bin/sh")); to != "/bin/busybox" {
			t.Errorf("gzip=%v: bin/sh -> %q", gz, to)
		}
		a, _ := os.Stat(filepath.Join(dst, "bin/ash"))
		if !os.SameFile(a, fi) {
			t.Errorf("gzip=%v: bin/ash is not a hard link to bin/busybox", gz)
		}
	}
}

func TestUnpackRefusesEscapes(t *testing.T) {
	tests := map[string][]entry{
		"dot-dot":                 {file("../escaped", "x")},
		"dot-dot inside a path":   {file("a/../../escaped", "x")},
		"write through a symlink": {symlink("etc", "/tmp/hull-unpack-victim"), file("etc/passwd", "x")},
		"hard link outside":       {hardlink("pw", "../../../../etc/passwd")},
		"hard link via symlink":   {symlink("d", "/etc"), hardlink("pw", "d/passwd")},
	}
	for name, entries := range tests {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dst := filepath.Join(parent, "layer")
			if err := os.Mkdir(dst, 0o755); err != nil {
				t.Fatal(err)
			}
			_, err := Unpack(bytes.NewReader(makeTar(t, false, entries...)), dst)
			if err == nil {
				t.Fatal("Unpack succeeded, want it to refuse")
			}
			t.Logf("refused: %v", err)
			if _, err := os.Stat(filepath.Join(parent, "escaped")); err == nil {
				t.Error("a file was written outside the layer")
			}
			if _, err := os.Stat("/tmp/hull-unpack-victim/passwd"); err == nil {
				t.Error("a file was written through the symlink")
			}
		})
	}
}

func TestUnpackLaterEntryWins(t *testing.T) {
	dst := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A symlink to a file outside, then a regular file with the same name:
	// the file must replace the link, not write through it.
	layer := makeTar(t, false, symlink("x", victim), file("x", "new"), file("y", "old"), file("y", "newer"))
	if _, err := Unpack(bytes.NewReader(layer), dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "original" {
		t.Errorf("the file outside was overwritten: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "x")); string(b) != "new" {
		t.Errorf("x = %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "y")); string(b) != "newer" {
		t.Errorf("y = %q", b)
	}
}

func TestUnpackWhiteouts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("whiteouts need root (mknod, trusted.* xattrs)")
	}
	dst := t.TempDir()
	layer := makeTar(t, false, file(".wh.removed", ""), dir("cache/"), file("cache/.wh..wh..opq", ""), file("cache/fresh", "1"))
	if _, err := Unpack(bytes.NewReader(layer), dst); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(dst, "removed"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFCHR || st.Rdev != 0 {
		t.Errorf("removed: mode %o rdev %d, want a 0/0 character device", st.Mode, st.Rdev)
	}
	if _, err := os.Stat(filepath.Join(dst, ".wh.removed")); err == nil {
		t.Error("the .wh. marker itself was extracted")
	}
	buf := make([]byte, 8)
	n, err := syscall.Getxattr(filepath.Join(dst, "cache"), "trusted.overlay.opaque", buf)
	if err != nil || string(buf[:n]) != "y" {
		t.Errorf("cache opaque xattr = %q, %v", buf[:n], err)
	}
}

func TestCleanName(t *testing.T) {
	ok := map[string]string{"./": "", "a/b": "a/b", "/etc/x": "etc/x", "a//b/./c": "a/b/c", "a/../b": "b"}
	for in, want := range ok {
		if got, err := cleanName(in); err != nil || got != want {
			t.Errorf("cleanName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"..", "../x", "a/../../x"} {
		if _, err := cleanName(in); err == nil {
			t.Errorf("cleanName(%q) succeeded", in)
		}
	}
}

func TestParseRef(t *testing.T) {
	ok := map[string][2]string{
		"alpine":            {"alpine", "latest"},
		"alpine:3.25":       {"alpine", "3.25"},
		"library/busybox:x": {"library/busybox", "x"},
		"my-app_2.0:v1-rc":  {"my-app_2.0", "v1-rc"},
		"ghcr.io/o/app:v2":  {"ghcr.io/o/app", "v2"},
		"127.0.0.1:5000/x":  {"127.0.0.1:5000/x", "latest"},
	}
	for in, want := range ok {
		name, tag, err := ParseRef(in)
		if err != nil || name != want[0] || tag != want[1] {
			t.Errorf("ParseRef(%q) = %q, %q, %v", in, name, tag, err)
		}
	}
	for _, in := range []string{"", "Alpine", "../etc", "a//b", "alpine:", "alpine:-x", "a:b:c", "/abs", "../x/y", ".hidden/x", "host:port/x"} {
		if _, _, err := ParseRef(in); err == nil {
			t.Errorf("ParseRef(%q) succeeded", in)
		}
	}
}

func TestStore(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	layer := makeTar(t, true, dir("etc/"), file("etc/os-release", "NAME=test\n"))

	d1, err := s.ImportLayer(bytes.NewReader(layer))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(layer)
	if want := "sha256:" + hex.EncodeToString(sum[:]); d1 != want {
		t.Errorf("digest = %s, want the SHA-256 of the blob, %s", d1, want)
	}
	// The same layer twice is stored once.
	d2, err := s.ImportLayer(bytes.NewReader(layer))
	if err != nil || d2 != d1 {
		t.Errorf("second import = %s, %v", d2, err)
	}
	entries, _ := os.ReadDir(filepath.Join(s.Root, "layers", "sha256"))
	if len(entries) != 1 {
		t.Errorf("layers dir has %d entries, want 1 (and no tmp- leftovers)", len(entries))
	}

	img := Image{Name: "test/os", Tag: "v1", Layers: []string{d1}, Created: time.Now()}
	if err := s.Save(img); err != nil {
		t.Fatal(err)
	}
	got, err := s.Lookup("test/os:v1")
	if err != nil || got.Ref() != "test/os:v1" || len(got.Layers) != 1 {
		t.Fatalf("Lookup = %+v, %v", got, err)
	}
	if dirs := s.LayerDirs(got); len(dirs) != 1 {
		t.Errorf("LayerDirs = %v", dirs)
	} else if b, _ := os.ReadFile(filepath.Join(dirs[0], "etc/os-release")); string(b) != "NAME=test\n" {
		t.Errorf("layer content = %q", b)
	}
	if _, err := s.Lookup("test/os:v2"); err == nil || !strings.Contains(err.Error(), "no image") {
		t.Errorf("missing image: err = %v", err)
	}
	list, err := s.List()
	if err != nil || len(list) != 1 || list[0].Ref() != "test/os:v1" {
		t.Errorf("List = %v, %v", list, err)
	}

	// A record whose layer disappeared is reported, not run.
	os.RemoveAll(s.LayerDir(d1))
	if _, err := s.Lookup("test/os:v1"); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("missing layer: err = %v", err)
	}
}

func TestImportLayerFailureLeavesNothing(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	if _, err := s.ImportLayer(bytes.NewReader(makeTar(t, false, file("../evil", "x")))); err == nil {
		t.Fatal("import of a malicious layer succeeded")
	}
	entries, _ := os.ReadDir(filepath.Join(s.Root, "layers", "sha256"))
	if len(entries) != 0 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestUnpackDiffID(t *testing.T) {
	plain := makeTar(t, false, file("a", "1"))
	sum := sha256.Sum256(plain)
	want := "sha256:" + hex.EncodeToString(sum[:])

	// The diff ID is the hash of the uncompressed tar, so a plain layer and
	// the same layer gzipped have the same diff ID (but different digests).
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(plain)
	zw.Close()
	for name, blob := range map[string][]byte{"plain": plain, "gzip": gz.Bytes()} {
		got, err := Unpack(bytes.NewReader(blob), t.TempDir())
		if err != nil || got != want {
			t.Errorf("%s: diff ID = %s, %v; want %s", name, got, err, want)
		}
	}
}

func TestImportLayerVerified(t *testing.T) {
	layer := makeTar(t, true, file("a", "1"))
	sum := sha256.Sum256(layer)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	bogus := "sha256:" + strings.Repeat("0", 64)

	for name, want := range map[string][2]string{
		"wrong digest":  {bogus, ""},
		"wrong diff ID": {digest, bogus},
	} {
		t.Run(name, func(t *testing.T) {
			s := &Store{Root: t.TempDir()}
			_, err := s.ImportLayerVerified(bytes.NewReader(layer), want[0], want[1])
			if err == nil || !strings.Contains(err.Error(), "expected") {
				t.Fatalf("err = %v, want a mismatch error", err)
			}
			entries, _ := os.ReadDir(filepath.Join(s.Root, "layers", "sha256"))
			if len(entries) != 0 {
				t.Errorf("a rejected layer was kept: %v", entries)
			}
		})
	}

	s := &Store{Root: t.TempDir()}
	if got, err := s.ImportLayerVerified(bytes.NewReader(layer), digest, ""); err != nil || got != digest || !s.HasLayer(digest) {
		t.Errorf("matching digest: %s, %v", got, err)
	}
}

func TestRemoveImage(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	base, _ := s.ImportLayer(bytes.NewReader(makeTar(t, false, file("base", "1"))))
	app, _ := s.ImportLayer(bytes.NewReader(makeTar(t, false, file("app", "1"))))
	tool, _ := s.ImportLayer(bytes.NewReader(makeTar(t, false, file("tool", "1"))))
	for _, img := range []Image{
		{Name: "app", Tag: "v1", Layers: []string{base, app}},
		{Name: "tool", Tag: "v1", Layers: []string{base, tool}},
	} {
		if err := s.Save(img); err != nil {
			t.Fatal(err)
		}
	}

	// A running container still uses the tool layer.
	ctr := filepath.Join(s.Root, "containers", "busy")
	os.MkdirAll(ctr, 0o755)
	os.WriteFile(filepath.Join(ctr, LowerDirsFile), []byte(s.LayerDir(base)+"\n"+s.LayerDir(tool)+"\n"), 0o644)

	removed, err := s.RemoveImage("app:v1")
	if err != nil || len(removed) != 1 || removed[0] != app {
		t.Errorf("remove app: removed %v, %v; want only the app layer (base is shared)", removed, err)
	}
	removed, err = s.RemoveImage("tool:v1")
	if err != nil || len(removed) != 0 {
		t.Errorf("remove tool: removed %v, %v; want nothing while a container uses its layers", removed, err)
	}
	if !s.HasLayer(base) || !s.HasLayer(tool) || s.HasLayer(app) {
		t.Error("wrong layers left on disk")
	}
	if _, err := s.RemoveImage("tool:v1"); err == nil {
		t.Error("removing a removed image succeeded")
	}

	// Once the container is gone, nothing protects the layers.
	os.RemoveAll(ctr)
	s.Save(Image{Name: "tool", Tag: "v1", Layers: []string{base, tool}})
	if removed, _ := s.RemoveImage("tool:v1"); len(removed) != 2 {
		t.Errorf("removed %v, want both remaining layers", removed)
	}
}
