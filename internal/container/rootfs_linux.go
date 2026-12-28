package container

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// setupRootfs makes cfg.Rootfs the container's "/" (an overlay of image
// layers, or a plain directory), builds /dev, bind-mounts the generated
// /etc files and mounts /proc. It must run inside a new
// mount namespace (CLONE_NEWNS); otherwise it would rearrange the host's
// mounts.
func setupRootfs(cfg *Config) error {
	rootfs := cfg.Rootfs
	// 1. Stop mount events from propagating back to the host.
	//
	// A new mount namespace starts as a copy of the parent's, and on
	// systemd machines "/" is a *shared* mount: mounts and unmounts under
	// it propagate between namespaces. Without this line, unmounting the
	// old root in pivotRoot could propagate to the host. MS_REC applies
	// it to every mount below "/" too.
	if err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}

	// 1b. For an image, stack its layers with overlayfs. After step 1, so
	// the mount stays in our namespace.
	if cfg.Overlay != nil {
		if err := mountOverlay(cfg.Overlay, rootfs); err != nil {
			return err
		}
	}

	// 2. pivot_root(2) needs the new root to be a mount point. A plain
	// directory isn't one, so bind-mount the rootfs onto itself.
	if err := syscall.Mount(rootfs, rootfs, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind mount rootfs: %w", err)
	}

	// 3. Build a minimal /dev while the host's /dev is still reachable.
	// See dev_linux.go.
	if err := setupDev(rootfs); err != nil {
		return err
	}

	// 4. Bind-mount the generated /etc files, also before pivot_root:
	// the parent wrote them on the host, in /run/hull/<name>.
	if err := bindEtcFiles(rootfs, cfg.EtcFiles); err != nil {
		return err
	}

	// 5. Swap roots. See pivotRoot below.
	if err := pivotRoot(rootfs); err != nil {
		return err
	}

	// 6. Mount a fresh procfs. procfs shows the processes of the PID
	// namespace it was mounted from, which is now ours, so `ps` inside the
	// container only sees the container's processes, starting at PID 1.
	if err := os.MkdirAll("/proc", 0o555); err != nil {
		return fmt.Errorf("create /proc: %w", err)
	}
	flags := uintptr(syscall.MS_NOSUID | syscall.MS_NOEXEC | syscall.MS_NODEV)
	if err := syscall.Mount("proc", "/proc", "proc", flags, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	return nil
}

// pivotRoot makes rootfs the root of the current mount namespace and
// detaches the old root completely.
//
// Why not chroot(2)? chroot only changes how *this process* resolves "/".
// The old root stays mounted and reachable, and a root process can escape
// a chroot with a second chroot and some "..". pivot_root changes the
// root mount of the whole mount namespace, and once we unmount the old
// root there is nothing left to escape to.
//
// This uses the pivot_root(".", ".") trick from the pivot_root(2) man page
// (runc does the same): it stacks the old root on top of the new one, so
// no temporary "put_old" directory is needed inside the rootfs.
func pivotRoot(rootfs string) error {
	// Keep a handle on the old root so we can be sure we unmount *it*.
	oldRoot, err := syscall.Open("/", syscall.O_DIRECTORY|syscall.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open old root: %w", err)
	}
	defer syscall.Close(oldRoot)

	if err := syscall.Chdir(rootfs); err != nil {
		return fmt.Errorf("chdir to rootfs: %w", err)
	}
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}

	// Now the old root is mounted on top of "/". Step into it and lazily
	// detach it: MNT_DETACH removes it from the mount tree right away,
	// even if something still has files open in it.
	if err := syscall.Fchdir(oldRoot); err != nil {
		return fmt.Errorf("fchdir to old root: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("unmount old root: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return fmt.Errorf("chdir to new root: %w", err)
	}
	return nil
}

// bindEtcFiles bind-mounts each host file over its path in the rootfs,
// in a fixed order.
func bindEtcFiles(rootfs string, files map[string]string) error {
	targets := make([]string, 0, len(files))
	for t := range files {
		targets = append(targets, t)
	}
	sort.Strings(targets)
	for _, target := range targets {
		dst, err := safeMountTarget(rootfs, target)
		if err != nil {
			return err
		}
		if err := syscall.Mount(files[target], dst, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s: %w", target, err)
		}
	}
	return nil
}

// safeMountTarget returns the path of target inside rootfs, creating the
// file (and its directories) if missing, and refuses any symlink on the
// way.
//
// Why so careful: this runs before pivot_root, so a symlink is resolved
// against the *host's* filesystem. A malicious image with
// /etc/resolv.conf -> /etc/shadow would make us mount over the host's
// /etc/shadow. Real runtimes have shipped exactly this kind of bug;
// runc resolves such paths with its securejoin library, which follows
// symlinks but never lets them leave the rootfs. hull is stricter and
// just refuses.
func safeMountTarget(rootfs, target string) (string, error) {
	parts := strings.Split(strings.Trim(filepath.Clean(target), "/"), "/")
	cur := rootfs
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		last := i == len(parts)-1
		fi, err := os.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist) && !last:
			if err := os.Mkdir(cur, 0o755); err != nil {
				return "", err
			}
		case errors.Is(err, fs.ErrNotExist) && last:
			f, err := os.OpenFile(cur, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return "", err
			}
			f.Close()
		case err != nil:
			return "", err
		case fi.Mode()&fs.ModeSymlink != 0:
			return "", fmt.Errorf("refusing to mount over %s: it is a symlink in the rootfs, and could point outside it", strings.TrimPrefix(cur, rootfs))
		case last && !fi.Mode().IsRegular():
			return "", fmt.Errorf("refusing to mount over %s: not a regular file", target)
		case !last && !fi.IsDir():
			return "", fmt.Errorf("%s in the rootfs is not a directory", strings.TrimPrefix(cur, rootfs))
		}
	}
	return cur, nil
}

// maxMountData is how much option text mount(2) accepts: one page.
const maxMountData = 4096

// mountOverlay stacks the image layers (read-only, "lower") under the
// container's own writable layer ("upper") at target.
//
// lowerdir lists the layers top first, the opposite of image order: the
// leftmost layer wins when two layers have the same file. Every write,
// and every deletion, lands in upper, so the layers are never modified
// and any number of containers can share them.
func mountOverlay(ov *Overlay, target string) error {
	lower := make([]string, len(ov.Lower))
	for i, l := range ov.Lower {
		lower[len(ov.Lower)-1-i] = l
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", strings.Join(lower, ":"), ov.Upper, ov.Work)
	if len(opts) >= maxMountData {
		// Docker's overlay2 driver gets around this with short symlinks
		// (/var/lib/docker/overlay2/l/ABCDEF...) to each layer.
		return fmt.Errorf("overlay options are %d bytes, over the kernel's %d: too many layers", len(opts), maxMountData)
	}
	if err := syscall.Mount("overlay", target, "overlay", 0, opts); err != nil {
		return fmt.Errorf("mount overlay: %w", err)
	}
	return nil
}
