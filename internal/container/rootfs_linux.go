package container

import (
	"fmt"
	"os"
	"syscall"
)

// setupRootfs makes rootfs the container's "/" and mounts /proc. It must
// run inside a new mount namespace (CLONE_NEWNS); otherwise it would
// rearrange the host's mounts.
func setupRootfs(rootfs string) error {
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

	// 4. Swap roots. See pivotRoot below.
	if err := pivotRoot(rootfs); err != nil {
		return err
	}

	// 5. Mount a fresh procfs. procfs shows the processes of the PID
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
