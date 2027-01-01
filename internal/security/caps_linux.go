// Package security takes privileges away from a container's process
// just before it execs the user's command: capabilities, no_new_privs,
// a seccomp filter, and the user ID. Start with docs/WALKTHROUGH.md,
// chapter 7.
//
// Everything here works on the calling OS thread only: capabilities,
// the seccomp filter and (with raw syscalls) the user IDs are per-thread
// in Linux. That's exactly what we want, because the next thing this
// thread does is execve(2), and the new program starts with this
// thread's credentials while every other thread is thrown away. The
// caller must have called runtime.LockOSThread.
package security

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Capability numbers from <linux/capability.h>.
var capNames = []string{
	"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID",
	"SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW",
	"IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT",
	"SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD",
	"LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG",
	"WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE",
}

// DefaultCaps is what a container keeps: Docker's default set, minus
// MKNOD. Docker keeps MKNOD and relies on the device cgroup to stop the
// container from *opening* the device nodes it creates. hull doesn't
// have that filter yet (chapter 8), so it doesn't hand out MKNOD.
//
// What's missing matters more than what's there. Without SYS_ADMIN
// there's no mount, no namespaces and hundreds of other operations;
// without SYS_MODULE no kernel modules; without SYS_PTRACE no attaching
// to other processes; without NET_ADMIN no firewall or route changes.
var DefaultCaps = []string{
	"CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "NET_RAW", "SETGID", "SETUID",
	"SETFCAP", "SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL", "AUDIT_WRITE",
}

// CapNumber turns "NET_ADMIN" or "CAP_NET_ADMIN" (any case) into 12.
func CapNumber(name string) (int, error) {
	n := strings.TrimPrefix(strings.ToUpper(name), "CAP_")
	for i, c := range capNames {
		if c == n {
			return i, nil
		}
	}
	return 0, fmt.Errorf("unknown capability %q", name)
}

// CapSet computes the capabilities to keep: the defaults, plus add,
// minus drop. "ALL" works in both lists, as in Docker.
func CapSet(add, drop []string) ([]string, error) {
	keep := map[string]bool{}
	for _, c := range DefaultCaps {
		keep[c] = true
	}
	for _, list := range []struct {
		names []string
		value bool
	}{{add, true}, {drop, false}} {
		for _, name := range list.names {
			if strings.EqualFold(name, "ALL") {
				for _, c := range capNames {
					keep[c] = list.value
				}
				continue
			}
			n, err := CapNumber(name)
			if err != nil {
				return nil, err
			}
			keep[capNames[n]] = list.value
		}
	}
	var out []string
	for c, ok := range keep {
		if ok {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Mask turns capability names into the bit mask /proc/PID/status shows
// (CapEff, CapBnd...).
func Mask(names []string) (uint64, error) {
	var m uint64
	for _, name := range names {
		n, err := CapNumber(name)
		if err != nil {
			return 0, err
		}
		m |= 1 << n
	}
	return m, nil
}

// prctl options from <linux/prctl.h>.
const (
	prCapbsetDrop           = 24
	prCapAmbient            = 47
	prCapAmbientClearAll    = 4
	prSetNoNewPrivs         = 38
	linuxCapabilityVersion3 = 0x20080522
)

func prctl(option, arg2, arg3, arg4, arg5 uintptr) error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, option, arg2, arg3, arg4, arg5, 0); errno != 0 {
		return errno
	}
	return nil
}

// lastCap is the highest capability this kernel knows, which can be
// higher than what's in capNames on a newer kernel.
func lastCap() int {
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return len(capNames) - 1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return len(capNames) - 1
	}
	return n
}

// DropBoundingSet removes every capability not in keep from the bounding
// set, and clears the ambient set. The bounding set is the ceiling: no
// execve, not even of a setuid-root binary, can ever get a capability
// back once it's gone from here. This needs CAP_SETPCAP, so it has to
// happen before the other sets are reduced.
func DropBoundingSet(keep uint64) error {
	for c := 0; c <= lastCap(); c++ {
		if keep&(1<<c) != 0 {
			continue
		}
		if err := prctl(prCapbsetDrop, uintptr(c), 0, 0, 0); err != nil {
			return fmt.Errorf("drop capability %d from the bounding set: %w", c, err)
		}
	}
	if err := prctl(prCapAmbient, prCapAmbientClearAll, 0, 0, 0); err != nil && err != syscall.EINVAL {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	return nil
}

// SetCapabilities sets the effective, permitted and inheritable sets to
// keep with capset(2). For root, execve then grants exactly this set
// (root's "file capabilities" are everything, masked by the bounding
// set). For another user, pass 0: setuid has already cleared them.
func SetCapabilities(keep uint64) error {
	hdr := struct {
		version uint32
		pid     int32
	}{linuxCapabilityVersion3, 0}
	// Version 3 uses two 32-bit words per set, for capabilities 0-63.
	data := [2]struct{ effective, permitted, inheritable uint32 }{
		{uint32(keep), uint32(keep), uint32(keep)},
		{uint32(keep >> 32), uint32(keep >> 32), uint32(keep >> 32)},
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return fmt.Errorf("capset: %w", errno)
	}
	return nil
}

// SetNoNewPrivs makes execve unable to grant privileges: setuid and
// setgid bits and file capabilities are ignored from now on, for this
// process and everything it starts. `sudo` and `su` stop working, and
// that's the point. It's also what lets an unprivileged process install
// a seccomp filter.
func SetNoNewPrivs() error {
	if err := prctl(prSetNoNewPrivs, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	return nil
}

// SwitchUser sets the supplementary groups, then the group, then the
// user ID, on this thread only (raw syscalls: Go's syscall.Setuid would
// change every thread, which we don't need since we're about to exec).
// The order matters: once the UID isn't 0, we can't change groups.
func SwitchUser(uid, gid int, groups []int) error {
	gs := make([]uint32, len(groups))
	for i, g := range groups {
		gs[i] = uint32(g)
	}
	var p uintptr
	if len(gs) > 0 {
		p = uintptr(unsafe.Pointer(&gs[0]))
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SETGROUPS, uintptr(len(gs)), p, 0); errno != 0 {
		return fmt.Errorf("setgroups: %w", errno)
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SETRESGID, uintptr(gid), uintptr(gid), uintptr(gid)); errno != 0 {
		return fmt.Errorf("setgid %d: %w", gid, errno)
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SETRESUID, uintptr(uid), uintptr(uid), uintptr(uid)); errno != 0 {
		return fmt.Errorf("setuid %d: %w", uid, errno)
	}
	return nil
}
