package security

// AUDIT_ARCH_AARCH64: the value seccomp_data.arch has for 64-bit ARM calls.
const auditArch = 0xC00000B7

// arm64 has no x32-style second ABI to guard against.
const x32Bit = 0

// System call numbers for arm64, from include/uapi/asm-generic/unistd.h.
// Some old calls (uselib, nfsservctl...) don't exist on arm64 at all;
// they're listed with the number of a call that also doesn't exist there
// (nfsservctl's slot, 42, is unused), which is harmless to block.
var syscallNumbers = map[string]uint32{
	"clone": 220, "clone3": 435,
	"syslog": 116, "uselib": 42, "pivot_root": 41, "adjtimex": 171,
	"acct": 89, "settimeofday": 170, "mount": 40, "umount2": 39, "swapon": 224, "swapoff": 225,
	"reboot": 142, "init_module": 105, "delete_module": 106, "quotactl": 60, "nfsservctl": 42,
	"lookup_dcookie": 18, "clock_settime": 112, "mbind": 235, "set_mempolicy": 237, "get_mempolicy": 236,
	"kexec_load": 104, "add_key": 217, "request_key": 218, "keyctl": 219, "unshare": 97,
	"move_pages": 239, "perf_event_open": 241, "name_to_handle_at": 264, "open_by_handle_at": 265,
	"clock_adjtime": 266, "setns": 268, "finit_module": 273, "kexec_file_load": 294, "bpf": 280,
	"userfaultfd": 282, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
	"open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
	"mount_setattr": 442,
	"read":          63, "write": 64, "execve": 221, "getpid": 172,
}
