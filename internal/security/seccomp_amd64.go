package security

// AUDIT_ARCH_X86_64: the value seccomp_data.arch has for 64-bit x86 calls.
const auditArch = 0xC000003E

// __X32_SYSCALL_BIT: x32 ABI calls reuse the x86_64 numbers with this bit
// set. Without a check, every rule in the list could be bypassed by
// setting it.
const x32Bit = 0x40000000

// System call numbers for x86_64, from arch/x86/entry/syscalls/syscall_64.tbl.
var syscallNumbers = map[string]uint32{
	"clone": 56, "clone3": 435,
	"syslog": 103, "uselib": 134, "pivot_root": 155, "adjtimex": 159,
	"acct": 163, "settimeofday": 164, "mount": 165, "umount2": 166, "swapon": 167, "swapoff": 168,
	"reboot": 169, "init_module": 175, "delete_module": 176, "quotactl": 179, "nfsservctl": 180,
	"lookup_dcookie": 212, "clock_settime": 227, "mbind": 237, "set_mempolicy": 238, "get_mempolicy": 239,
	"kexec_load": 246, "add_key": 248, "request_key": 249, "keyctl": 250, "unshare": 272,
	"move_pages": 279, "perf_event_open": 298, "name_to_handle_at": 303, "open_by_handle_at": 304,
	"clock_adjtime": 305, "setns": 308, "finit_module": 313, "kexec_file_load": 320, "bpf": 321,
	"userfaultfd": 323, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
	"open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
	"mount_setattr": 442,
	// Not blocked, but the tests use them as examples of allowed calls.
	"read": 0, "write": 1, "execve": 59, "getpid": 39,
}
