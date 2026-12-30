package image

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Unpack extracts one image layer, a tar archive (gzip-compressed or
// not), into dir, and turns OCI whiteouts into overlayfs whiteouts.
//
// A layer is untrusted input: anyone can publish an image. So Unpack
// refuses three classic attacks, each of which has been a real CVE in
// some container tool:
//
//   - entries named "../something", which would land outside dir
//   - entries that go *through* a symlink created by an earlier entry
//     ("etc" -> "/etc", then "etc/passwd"), which would write on the host
//   - hard links to a path outside dir
//
// Symlinks themselves are fine, even absolute ones: they're created as
// they are and only followed later, inside the container, after
// pivot_root, where "/" means the container's root.
//
// It returns the layer's diff ID: the SHA-256 of the uncompressed tar.
// An image config lists the diff IDs of its layers, so a puller can check
// the unpacked content too, not just the compressed download.
func Unpack(r io.Reader, dir string) (diffID string, err error) {
	br := bufio.NewReader(r)
	var raw io.Reader = br
	// gzip streams start with the bytes 1f 8b. Registries serve layers
	// compressed; `docker save` and plain `tar cf` produce them raw.
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return "", fmt.Errorf("gzip: %w", err)
		}
		defer gz.Close()
		raw = gz
	}
	h := sha256.New()
	tee := io.TeeReader(raw, h)
	if err := unpackTar(tar.NewReader(tee), dir); err != nil {
		return "", err
	}
	// The tar reader stops at the end-of-archive marker; hash the zero
	// padding after it too, since the diff ID covers the whole stream.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func unpackTar(tr *tar.Reader, dir string) error {

	type dirTime struct {
		path  string
		mtime time.Time
	}
	var dirs []dirTime
	asRoot := os.Geteuid() == 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read layer: %w", err)
		}
		name, err := cleanName(hdr.Name)
		if err != nil {
			return err
		}
		if name == "" {
			continue // the archive's own "./" entry
		}
		if err := checkParents(dir, name, true); err != nil {
			return err
		}
		target := filepath.Join(dir, name)
		base := path.Base(name)

		// Whiteouts: how a layer says "delete this from the layers below".
		// OCI layers use marker files; overlayfs wants its own markers, so
		// we translate. See walkthrough chapter 5.
		if base == ".wh..wh..opq" {
			// Opaque directory: hide everything below it in lower layers.
			if err := syscall.Setxattr(filepath.Dir(target), "trusted.overlay.opaque", []byte("y"), 0); err != nil {
				return fmt.Errorf("mark %s opaque: %w", path.Dir(name), err)
			}
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			// ".wh.foo" deletes foo. For overlayfs, that's a character
			// device with device number 0/0 called foo.
			victim := filepath.Join(filepath.Dir(target), strings.TrimPrefix(base, ".wh."))
			if err := os.RemoveAll(victim); err != nil {
				return err
			}
			if err := syscall.Mknod(victim, syscall.S_IFCHR, 0); err != nil {
				return fmt.Errorf("whiteout %s: %w", strings.TrimPrefix(victim, dir), err)
			}
			continue
		}

		// A later entry replaces an earlier one with the same name, except
		// that a directory over a directory just updates it. RemoveAll on
		// a symlink removes the link, not what it points to.
		if fi, err := os.Lstat(target); err == nil && !(fi.IsDir() && hdr.Typeflag == tar.TypeDir) {
			if err := os.RemoveAll(target); err != nil {
				return err
			}
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(target, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			dirs = append(dirs, dirTime{target, hdr.ModTime})

		case tar.TypeReg:
			// O_EXCL: if something appeared at target, never follow it.
			f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return fmt.Errorf("write %s: %w", name, err)
			}

		case tar.TypeSymlink:
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}

		case tar.TypeLink:
			// Hard links name another entry of the same layer.
			old, err := cleanName(hdr.Linkname)
			if err != nil {
				return fmt.Errorf("hard link %s: %w", name, err)
			}
			if err := checkParents(dir, old, false); err != nil {
				return err
			}
			if err := os.Link(filepath.Join(dir, old), target); err != nil {
				return fmt.Errorf("hard link %s -> %s: %w", name, old, err)
			}

		case tar.TypeFifo:
			if err := syscall.Mkfifo(target, uint32(hdr.Mode&0o777)); err != nil {
				return err
			}

		case tar.TypeChar, tar.TypeBlock:
			// Device nodes in an image are almost always a mistake, and
			// hull builds /dev itself (chapter 2). Skip them.
			continue

		default:
			continue // pax global headers and the like
		}

		// A hard link shares its inode with the entry it points to, so it
		// has no metadata of its own: changing it would change the original.
		if hdr.Typeflag == tar.TypeLink {
			continue
		}

		// Ownership, then mode: chown clears setuid/setgid bits, so the
		// order matters. Only root can give files away to other users.
		if asRoot {
			if err := os.Lchown(target, hdr.Uid, hdr.Gid); err != nil {
				return fmt.Errorf("chown %s: %w", name, err)
			}
		}
		if hdr.Typeflag != tar.TypeSymlink {
			if err := os.Chmod(target, fileMode(hdr.Mode)); err != nil {
				return err
			}
			if hdr.Typeflag != tar.TypeDir {
				_ = os.Chtimes(target, hdr.ModTime, hdr.ModTime)
			}
		}
	}

	// Directory times last, deepest first: creating files inside a
	// directory updates its mtime.
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i].path) > len(dirs[j].path) })
	for _, d := range dirs {
		_ = os.Chtimes(d.path, d.mtime, d.mtime)
	}
	return nil
}

// fileMode converts tar's Unix mode bits to an os.FileMode.
func fileMode(m int64) os.FileMode {
	mode := os.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		mode |= os.ModeSetuid
	}
	if m&0o2000 != 0 {
		mode |= os.ModeSetgid
	}
	if m&0o1000 != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

// cleanName turns a tar entry name into a clean path relative to the
// layer root. Leading slashes are dropped ("/etc" means the layer's etc),
// and any ".." that survives cleaning is refused.
func cleanName(name string) (string, error) {
	clean := path.Clean(strings.TrimLeft(name, "/"))
	if clean == "." {
		return "", nil
	}
	for _, part := range strings.Split(clean, "/") {
		if part == ".." {
			return "", fmt.Errorf("layer entry %q points outside the layer", name)
		}
	}
	return clean, nil
}

// checkParents walks the directories leading to rel inside root and
// refuses any that is a symlink: writing through it could write anywhere
// on the host. With create, missing directories are made (0755).
func checkParents(root, rel string, create bool) error {
	cur := root
	dirs := strings.Split(path.Dir(rel), "/")
	if path.Dir(rel) == "." {
		dirs = nil
	}
	for _, part := range dirs {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist) && create:
			if err := os.Mkdir(cur, 0o755); err != nil {
				return err
			}
		case err != nil:
			return err
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("layer entry %q goes through the symlink %q: refusing to follow it", rel, strings.TrimPrefix(cur, root+"/"))
		case !fi.IsDir():
			return fmt.Errorf("layer entry %q: %q is not a directory", rel, strings.TrimPrefix(cur, root+"/"))
		}
	}
	return nil
}
