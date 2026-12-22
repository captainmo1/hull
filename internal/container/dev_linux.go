package container

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// devices are the only device nodes a container gets. Everything else
// on the host (disks, GPUs, /dev/mem, /dev/kmsg...) simply doesn't exist
// inside it. This is the same list runc and Docker give every container.
var devices = []string{"null", "zero", "full", "random", "urandom", "tty"}

// devSymlinks are the conventional links programs expect in /dev. Their
// targets are resolved inside the container at the time they're used,
// so "/proc/self/fd" means the container's /proc, mounted later.
var devSymlinks = map[string]string{
	"fd":     "/proc/self/fd",
	"stdin":  "/proc/self/fd/0",
	"stdout": "/proc/self/fd/1",
	"stderr": "/proc/self/fd/2",
	"ptmx":   "pts/ptmx",
}

// setupDev builds a minimal /dev inside rootfs. It runs before
// pivot_root, while the host's /dev is still reachable, because we copy
// device nodes from it.
//
// Without this, /dev in the container is whatever directory the rootfs
// happens to ship: often empty, so `echo hi > /dev/null` fails. Bind
// mounting the host's whole /dev would be far worse: the container could
// open the host's disks.
func setupDev(rootfs string) error {
	dev := filepath.Join(rootfs, "dev")
	if err := os.MkdirAll(dev, 0o755); err != nil {
		return fmt.Errorf("create /dev: %w", err)
	}

	// 1. A fresh tmpfs, so nothing the rootfs shipped in /dev survives,
	// and nothing we create here ends up in the rootfs on disk.
	// MS_NOSUID: no setuid binaries here. We can't use MS_NODEV, because
	// device nodes are the whole point of /dev.
	if err := syscall.Mount("tmpfs", dev, "tmpfs", syscall.MS_NOSUID|syscall.MS_STRICTATIME, "mode=755,size=65536k"); err != nil {
		return fmt.Errorf("mount tmpfs on /dev: %w", err)
	}

	// 2. Device nodes. We bind-mount each one from the host instead of
	// calling mknod(2). mknod needs CAP_MKNOD and doesn't work at all
	// inside a user namespace, which we'll want for rootless mode in
	// chapter 6. A bind mount of /dev/null is the very same device.
	// (runc uses mknod when it can, and falls back to bind mounts.)
	for _, name := range devices {
		host := "/dev/" + name
		target := filepath.Join(dev, name)
		if _, err := os.Stat(host); err != nil {
			// /dev/tty can be missing when there's no controlling
			// terminal on some CI systems. The rest must exist.
			if name == "tty" {
				continue
			}
			return fmt.Errorf("host %s: %w", host, err)
		}
		// A bind mount needs an existing target of the same kind: an
		// empty regular file is fine for a device node.
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o666)
		if err != nil {
			return fmt.Errorf("create %s: %w", target, err)
		}
		f.Close()
		if err := syscall.Mount(host, target, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s: %w", host, err)
		}
	}

	// 3. devpts for pseudo-terminals. "newinstance" gives the container
	// its own set of ptys: it can't see or open the host's /dev/pts/N,
	// which would let it type into the host's terminals. ptmxmode makes
	// /dev/pts/ptmx usable, and /dev/ptmx (a symlink, below) points to it.
	pts := filepath.Join(dev, "pts")
	if err := os.MkdirAll(pts, 0o755); err != nil {
		return fmt.Errorf("create /dev/pts: %w", err)
	}
	if err := syscall.Mount("devpts", pts, "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err != nil {
		return fmt.Errorf("mount devpts: %w", err)
	}

	// 4. /dev/shm: POSIX shared memory (shm_open) lives here. Its own
	// tmpfs, so the container can't fill the host's /dev/shm.
	shm := filepath.Join(dev, "shm")
	if err := os.MkdirAll(shm, 0o1777); err != nil {
		return fmt.Errorf("create /dev/shm: %w", err)
	}
	if err := syscall.Mount("shm", shm, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "mode=1777,size=65536k"); err != nil {
		return fmt.Errorf("mount /dev/shm: %w", err)
	}

	// 5. /dev/mqueue: POSIX message queues. mqueue shows the queues of
	// the IPC namespace it's mounted from, which is now the container's
	// own (CLONE_NEWIPC), so this is where the IPC namespace becomes
	// visible.
	mq := filepath.Join(dev, "mqueue")
	if err := os.MkdirAll(mq, 0o755); err != nil {
		return fmt.Errorf("create /dev/mqueue: %w", err)
	}
	if err := syscall.Mount("mqueue", mq, "mqueue", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /dev/mqueue: %w", err)
	}

	for name, target := range devSymlinks {
		if err := os.Symlink(target, filepath.Join(dev, name)); err != nil {
			return fmt.Errorf("symlink /dev/%s: %w", name, err)
		}
	}
	return nil
}
