package security

import (
	"errors"
	"fmt"
	"sort"
	"syscall"
	"unsafe"
)

// seccomp return actions and constants from <linux/seccomp.h>.
const (
	retKillProcess = 0x80000000
	retErrno       = 0x00050000 // low 16 bits: the errno to return
	retAllow       = 0x7fff0000

	prSetSeccomp      = 22
	seccompModeFilter = 2

	// Offsets into struct seccomp_data, which the filter reads.
	offNr    = 0  // int nr: the syscall number
	offArch  = 4  // u32 arch: AUDIT_ARCH_*
	offArgs0 = 16 // u64 args[0]; its low 32 bits on little-endian machines
)

// Namespace flags for clone(2). A container may start processes and
// threads, but not new namespaces: that's how escapes start.
const cloneNamespaceFlags = syscall.CLONE_NEWNS | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC |
	syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | 0x02000000 /* CLONE_NEWCGROUP */

// blocked are the system calls the default profile refuses with EPERM.
// It's a deny list of the calls Docker's default profile also keeps from
// unprivileged containers: changing the kernel, the clock, mounts,
// namespaces, keyrings, and several calls with a history of exploits.
// The numbers differ per architecture (seccomp_amd64.go, seccomp_arm64.go).
//
// Docker's real profile is an allow list of about 350 calls, which is
// stricter but much longer. A deny list is easy to read and learn from,
// and dropped capabilities already stop most of these calls: seccomp is
// the second wall, for kernel bugs where a capability check is missing.
var blocked = []string{
	"kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module", // the kernel itself
	"reboot", "swapon", "swapoff", "acct", // the machine
	"settimeofday", "clock_settime", "clock_adjtime", "adjtimex", // the clock
	"mount", "umount2", "pivot_root", "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr",
	"unshare", "setns", // namespaces: the way out of a container
	"open_by_handle_at", "name_to_handle_at", // the 2014 "Shocker" escape read host files through these
	"bpf", "perf_event_open", "userfaultfd", // big kernel attack surfaces
	"keyctl", "add_key", "request_key", // kernel keyrings aren't namespaced
	"io_uring_setup", "io_uring_enter", "io_uring_register", // many recent kernel CVEs
	"syslog", "quotactl", "lookup_dcookie", "nfsservctl", "uselib",
	"mbind", "set_mempolicy", "get_mempolicy", "move_pages",
}

// Filter builds the default profile as a classic BPF program.
//
//	ld  [arch]              wrong architecture? kill: a 32-bit syscall has
//	jeq AUDIT_ARCH, 1, 0    different numbers, and would slip past the list
//	ret KILL_PROCESS
//	ld  [nr]
//	(amd64) jge 0x40000000  x32 ABI calls (same numbers + a high bit): deny
//	jeq clone3 -> ENOSYS    can't inspect its flags (they're in memory), so
//	                        pretend it doesn't exist: libc falls back to clone
//	jeq clone, 0, 2
//	ld  [args[0]]           clone's flags
//	jset NS_FLAGS -> EPERM, else ALLOW
//	jeq kexec_load -> EPERM
//	...                     one jeq per blocked call
//	ret ALLOW
//	ret ERRNO(EPERM)
//	ret ERRNO(ENOSYS)
func Filter() ([]syscall.SockFilter, error) {
	if auditArch == 0 {
		return nil, errors.New("seccomp: this architecture has no syscall table in hull")
	}
	var nrs []uint32
	for _, name := range blocked {
		nr, ok := syscallNumbers[name]
		if !ok {
			return nil, fmt.Errorf("seccomp: no syscall number for %s", name)
		}
		nrs = append(nrs, nr)
	}
	sort.Slice(nrs, func(i, j int) bool { return nrs[i] < nrs[j] })

	stmt := func(code uint16, k uint32) syscall.SockFilter { return syscall.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, jt, jf uint8) syscall.SockFilter {
		return syscall.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}
	const (
		ldAbs = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
		jeq   = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
		jge   = syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K
		jset  = syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K
		ret   = syscall.BPF_RET | syscall.BPF_K
	)

	// The checks, with jumps to the three returns at the end filled in
	// afterwards, once we know where the end is.
	type fixup struct {
		at     int
		target string // "allow", "eperm" or "enosys"
		onTrue bool
	}
	var prog []syscall.SockFilter
	var fixups []fixup
	to := func(target string, onTrue bool) { fixups = append(fixups, fixup{len(prog) - 1, target, onTrue}) }

	prog = append(prog,
		stmt(ldAbs, offArch),
		jump(jeq, auditArch, 1, 0),
		stmt(ret, retKillProcess),
		stmt(ldAbs, offNr),
	)
	if x32Bit != 0 {
		prog = append(prog, jump(jge, x32Bit, 0, 0))
		to("eperm", true)
	}
	prog = append(prog, jump(jeq, syscallNumbers["clone3"], 0, 0))
	to("enosys", true)
	prog = append(prog,
		jump(jeq, syscallNumbers["clone"], 0, 2), // not clone: skip the next two
		stmt(ldAbs, offArgs0),
		jump(jset, cloneNamespaceFlags, 0, 0),
	)
	to("eperm", true)
	to("allow", false)
	for _, nr := range nrs {
		prog = append(prog, jump(jeq, nr, 0, 0))
		to("eperm", true)
	}
	targets := map[string]int{"allow": len(prog), "eperm": len(prog) + 1, "enosys": len(prog) + 2}
	prog = append(prog,
		stmt(ret, retAllow),
		stmt(ret, retErrno|uint32(syscall.EPERM)),
		stmt(ret, retErrno|uint32(syscall.ENOSYS)),
	)

	// Classic BPF jumps are relative and only 8 bits wide: at most 255
	// instructions forward, which is one reason real profiles are built
	// by compilers like libseccomp.
	for _, f := range fixups {
		off := targets[f.target] - f.at - 1
		if off < 0 || off > 255 {
			return nil, fmt.Errorf("seccomp: jump of %d instructions is out of range", off)
		}
		if f.onTrue {
			prog[f.at].Jt = uint8(off)
		} else {
			prog[f.at].Jf = uint8(off)
		}
	}
	return prog, nil
}

// InstallFilter loads the default profile for this thread and everything
// it execs. It needs no_new_privs (or CAP_SYS_ADMIN), and it can never be
// removed again: filters can only be added.
func InstallFilter() error {
	prog, err := Filter()
	if err != nil {
		return err
	}
	fprog := syscall.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := prctl(prSetSeccomp, seccompModeFilter, uintptr(unsafe.Pointer(&fprog)), 0, 0); err != nil {
		return fmt.Errorf("install seccomp filter: %w", err)
	}
	return nil
}
