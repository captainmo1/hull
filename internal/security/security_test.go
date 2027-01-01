package security

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// TestMain doubles as a helper process: with HULL_SECURITY_HELPER set,
// the test binary applies the real restrictions to itself and reports
// what the kernel says, so the real test process is never restricted.
func TestMain(m *testing.M) {
	if mode := os.Getenv("HULL_SECURITY_HELPER"); mode != "" {
		runtime.LockOSThread()
		if err := helper(mode); err != nil {
			fmt.Println("helper error:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func helper(mode string) error {
	switch mode {
	case "seccomp":
		if err := SetNoNewPrivs(); err != nil {
			return err
		}
		if err := InstallFilter(); err != nil {
			return err
		}
		try := func(name string, nr, a1 uintptr) {
			_, _, errno := syscall.RawSyscall(nr, a1, 0, 0)
			fmt.Printf("%s=%d\n", name, errno)
		}
		try("getpid", syscall.SYS_GETPID, 0)
		try("unshare", uintptr(syscallNumbers["unshare"]), syscall.CLONE_NEWNS)
		try("mount", uintptr(syscallNumbers["mount"]), 0)
		try("clone3", uintptr(syscallNumbers["clone3"]), 0)
		try("keyctl", uintptr(syscallNumbers["keyctl"]), 0)
	case "caps":
		keep, _ := Mask(DefaultCaps)
		if err := DropBoundingSet(keep); err != nil {
			return err
		}
		if err := SetCapabilities(keep); err != nil {
			return err
		}
		if err := SwitchUser(0, 0, nil); err != nil { // still root: caps stay
			return err
		}
		printStatus("CapEff", "CapBnd", "CapInh", "CapAmb")
	case "user":
		if err := DropBoundingSet(0); err != nil {
			return err
		}
		if err := SwitchUser(1234, 5678, []int{42}); err != nil {
			return err
		}
		if err := SetCapabilities(0); err != nil {
			return err
		}
		printStatus("Uid", "Gid", "Groups", "CapEff")
	}
	return nil
}

// printStatus prints lines of /proc/thread-self/status: this thread's
// credentials, which are what the helper changed.
func printStatus(keys ...string) {
	b, _ := os.ReadFile("/proc/thread-self/status")
	for _, line := range strings.Split(string(b), "\n") {
		for _, k := range keys {
			if strings.HasPrefix(line, k+":") {
				fmt.Println(strings.Join(strings.Fields(line), " "))
			}
		}
	}
}

func runHelper(t *testing.T, mode string) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "HULL_SECURITY_HELPER="+mode)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper %s: %v\n%s", mode, err, out)
	}
	return string(out)
}

func TestCapSet(t *testing.T) {
	mask := func(add, drop []string) uint64 {
		t.Helper()
		names, err := CapSet(add, drop)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Mask(names)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Docker's famous default CapEff is a80425fb; hull's is the same
	// without MKNOD (bit 27).
	if got := mask(nil, nil); got != 0xa00425fb {
		t.Errorf("default mask = %x, want a00425fb", got)
	}
	if got := mask([]string{"mknod"}, nil); got != 0xa80425fb {
		t.Errorf("default + MKNOD = %x, want Docker's a80425fb", got)
	}
	if got := mask([]string{"CAP_SYS_ADMIN"}, []string{"NET_RAW"}); got != (0xa00425fb|1<<21)&^(1<<13) {
		t.Errorf("+SYS_ADMIN -NET_RAW = %x", got)
	}
	if got := mask(nil, []string{"all"}); got != 0 {
		t.Errorf("drop ALL = %x", got)
	}
	if got := mask([]string{"ALL"}, nil); got != 1<<len(capNames)-1 {
		t.Errorf("add ALL = %x", got)
	}
	if _, err := CapSet([]string{"FLY"}, nil); err == nil {
		t.Error("an unknown capability was accepted")
	}
}

func TestCapabilitiesForReal(t *testing.T) {
	out := runHelper(t, "caps")
	for _, want := range []string{"CapEff: 00000000a00425fb", "CapBnd: 00000000a00425fb", "CapInh: 00000000a00425fb", "CapAmb: 0000000000000000"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestSwitchUserForReal(t *testing.T) {
	out := runHelper(t, "user")
	for _, want := range []string{"Uid: 1234 1234 1234 1234", "Gid: 5678 5678 5678 5678", "Groups: 42", "CapEff: 0000000000000000"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// bpfRun is a tiny classic BPF interpreter: just the instructions the
// filter uses. It lets the tests check every rule without the kernel.
func bpfRun(t *testing.T, prog []syscall.SockFilter, nr, arch uint32, arg0 uint64) uint32 {
	t.Helper()
	data := make([]byte, 64) // struct seccomp_data
	binary.LittleEndian.PutUint32(data[offNr:], nr)
	binary.LittleEndian.PutUint32(data[offArch:], arch)
	binary.LittleEndian.PutUint64(data[offArgs0:], arg0)
	var a uint32
	for pc, steps := 0, 0; steps < len(prog)+1; steps++ {
		if pc >= len(prog) {
			t.Fatalf("ran off the end of the program")
		}
		in := prog[pc]
		next := func(cond bool) {
			if cond {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		}
		switch in.Code {
		case syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS:
			a = binary.LittleEndian.Uint32(data[in.K:])
			pc++
		case syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K:
			next(a == in.K)
		case syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K:
			next(a >= in.K)
		case syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K:
			next(a&in.K != 0)
		case syscall.BPF_RET | syscall.BPF_K:
			return in.K
		default:
			t.Fatalf("unexpected instruction %#x at %d", in.Code, pc)
		}
	}
	t.Fatalf("the program didn't return")
	return 0
}

func TestFilterRules(t *testing.T) {
	prog, err := Filter()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d instructions", len(prog))
	eperm, enosys := uint32(retErrno|uint32(syscall.EPERM)), uint32(retErrno|uint32(syscall.ENOSYS))
	nr := func(name string) uint32 { return syscallNumbers[name] }

	// The flags Go's runtime and glibc's pthread_create pass to clone.
	threadFlags := uint64(syscall.CLONE_VM | syscall.CLONE_FS | syscall.CLONE_FILES | syscall.CLONE_SIGHAND | syscall.CLONE_THREAD)

	tests := []struct {
		name string
		nr   uint32
		arch uint32
		arg0 uint64
		want uint32
	}{
		{"read is allowed", nr("read"), auditArch, 0, retAllow},
		{"execve is allowed", nr("execve"), auditArch, 0, retAllow},
		{"a new thread is allowed", nr("clone"), auditArch, threadFlags, retAllow},
		{"fork is allowed", nr("clone"), auditArch, uint64(syscall.SIGCHLD), retAllow},
		{"clone into a new user namespace", nr("clone"), auditArch, syscall.CLONE_NEWUSER | uint64(syscall.SIGCHLD), eperm},
		{"clone into a new mount namespace", nr("clone"), auditArch, syscall.CLONE_NEWNS, eperm},
		{"clone3 pretends not to exist", nr("clone3"), auditArch, 0, enosys},
		{"mount", nr("mount"), auditArch, 0, eperm},
		{"unshare", nr("unshare"), auditArch, 0, eperm},
		{"open_by_handle_at (Shocker)", nr("open_by_handle_at"), auditArch, 0, eperm},
		{"another architecture gets killed", nr("getpid"), 0x40000003 /* AUDIT_ARCH_I386 */, 0, retKillProcess},
	}
	if x32Bit != 0 {
		tests = append(tests, struct {
			name string
			nr   uint32
			arch uint32
			arg0 uint64
			want uint32
		}{"x32 read is denied", x32Bit | nr("read"), auditArch, 0, eperm})
	}
	for _, tt := range tests {
		if got := bpfRun(t, prog, tt.nr, tt.arch, tt.arg0); got != tt.want {
			t.Errorf("%s: got %#x, want %#x", tt.name, got, tt.want)
		}
	}
	for _, name := range blocked {
		if got := bpfRun(t, prog, nr(name), auditArch, 0); got != eperm {
			t.Errorf("%s: got %#x, want EPERM", name, got)
		}
	}
}

func TestFilterForReal(t *testing.T) {
	out := runHelper(t, "seccomp")
	want := fmt.Sprintf("getpid=0\nunshare=%d\nmount=%d\nclone3=%d\nkeyctl=%d\n",
		syscall.EPERM, syscall.EPERM, syscall.ENOSYS, syscall.EPERM)
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

func TestResolveUser(t *testing.T) {
	dir := t.TempDir()
	passwd := filepath.Join(dir, "passwd")
	group := filepath.Join(dir, "group")
	os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\n# comment\n"), 0o644)
	os.WriteFile(group, []byte("root:x:0:\napp:x:1000:\nstaff:x:50:app,bob\naudio:x:29:bob\n"), 0o644)

	tests := map[string]User{
		"":          {UID: 0, GID: 0, Home: "/root"},
		"root":      {UID: 0, GID: 0, Home: "/root"},
		"app":       {UID: 1000, GID: 1000, Groups: []int{50}, Home: "/home/app"},
		"1000":      {UID: 1000, GID: 1000, Groups: []int{50}, Home: "/home/app"},
		"app:staff": {UID: 1000, GID: 50, Home: "/home/app"},
		"4242":      {UID: 4242, GID: 4242},
		"4242:77":   {UID: 4242, GID: 77},
	}
	for spec, want := range tests {
		got, err := ResolveUser(spec, passwd, group)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("ResolveUser(%q) = %+v, %v; want %+v", spec, got, err, want)
		}
	}
	for _, spec := range []string{"nobody", "app:wheel", "-5"} {
		if _, err := ResolveUser(spec, passwd, group); err == nil {
			t.Errorf("ResolveUser(%q) succeeded", spec)
		}
	}
	if u, err := ResolveUser("1000:1000", "/nonexistent", "/nonexistent"); err != nil || u.UID != 1000 || u.GID != 1000 {
		t.Errorf("numeric IDs without passwd: %+v, %v", u, err)
	}
}
