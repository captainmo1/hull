package network

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestHostVethName(t *testing.T) {
	a, b := HostVethName("web"), HostVethName("db")
	if len(a) > 15 {
		t.Errorf("%q is longer than the kernel's 15-character limit", a)
	}
	if a == b || a != HostVethName("web") {
		t.Errorf("names must be stable and differ per container: %q %q", a, b)
	}
}

func testIPAM(t *testing.T, cidr, gw string) *IPAM {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	return &IPAM{Dir: filepath.Join(t.TempDir(), "ipam"), Subnet: n, Gateway: net.ParseIP(gw).To4()}
}

func TestIPAMAllocate(t *testing.T) {
	a := NewIPAM(filepath.Join(t.TempDir(), "ipam"))

	first, err := a.Allocate("one", nil)
	if err != nil || first.String() != "10.77.0.2/24" {
		t.Fatalf("first = %v, %v; want 10.77.0.2/24 (.0 is the network, .1 the gateway)", first, err)
	}
	second, _ := a.Allocate("two", nil)
	if second.IP.String() != "10.77.0.3" {
		t.Errorf("second = %v, want 10.77.0.3", second)
	}

	want := net.ParseIP("10.77.0.50")
	if got, err := a.Allocate("web", want); err != nil || !got.IP.Equal(want) {
		t.Errorf("Allocate(10.77.0.50) = %v, %v", got, err)
	}
	if _, err := a.Allocate("other", want); err == nil || !strings.Contains(err.Error(), "already in use by container web") {
		t.Errorf("taking a used address: err = %v", err)
	}

	// Released addresses are handed out again, lowest first.
	if err := a.Release(first.IP); err != nil {
		t.Fatal(err)
	}
	if again, _ := a.Allocate("three", nil); !again.IP.Equal(first.IP) {
		t.Errorf("after release got %v, want %v back", again, first.IP)
	}
	if err := a.Release(net.ParseIP("10.77.0.99")); err != nil {
		t.Errorf("releasing an unused address should be a no-op: %v", err)
	}
}

func TestIPAMRejectsReservedAddresses(t *testing.T) {
	a := NewIPAM(filepath.Join(t.TempDir(), "ipam"))
	for ip, why := range map[string]string{
		"10.77.0.0":   "network address",
		"10.77.0.1":   "gateway",
		"10.77.0.255": "broadcast",
		"10.78.0.5":   "not in",
	} {
		if _, err := a.Allocate("x", net.ParseIP(ip)); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("Allocate(%s) = %v, want an error about the %s", ip, err, why)
		}
	}
}

func TestIPAMExhaustion(t *testing.T) {
	a := testIPAM(t, "10.0.0.0/29", "10.0.0.1") // .2 to .6 are usable
	for i := 0; i < 5; i++ {
		if _, err := a.Allocate("c", nil); err != nil {
			t.Fatalf("allocation %d: %v", i+1, err)
		}
	}
	if _, err := a.Allocate("c", nil); err == nil || !strings.Contains(err.Error(), "no free addresses") {
		t.Errorf("sixth allocation: err = %v", err)
	}
}

func TestIPAMConcurrent(t *testing.T) {
	// Twenty containers starting at once must get twenty different
	// addresses. O_EXCL makes that the kernel's problem, not ours.
	a := NewIPAM(filepath.Join(t.TempDir(), "ipam"))
	var mu sync.Mutex
	seen := map[string]bool{}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ip, err := a.Allocate("c", nil)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if seen[ip.String()] {
				t.Errorf("%s handed out twice", ip)
			}
			seen[ip.String()] = true
		}()
	}
	wg.Wait()
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolvConf(t *testing.T) {
	stub := writeTemp(t, "# systemd-resolved stub\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch corp.example\n")
	upstream := writeTemp(t, "nameserver 168.63.129.16\nsearch corp.example\n")
	direct := writeTemp(t, "nameserver 1.1.1.1\nnameserver 127.0.0.1\n")

	tests := []struct {
		name, host, resolved, want string
	}{
		{"host file is usable", direct, upstream, "nameserver 1.1.1.1\n"},
		{"stub: use systemd-resolved's upstreams", stub, upstream, "nameserver 168.63.129.16\nsearch corp.example\n"},
		{"nothing usable: public fallback", stub, "/nonexistent", "nameserver 8.8.8.8\nnameserver 8.8.4.4\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolvConf(tt.host, tt.resolved)
			if err != nil || string(got) != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestEtcFiles(t *testing.T) {
	dir := t.TempDir()
	mounts, err := EtcFiles(dir, "box", net.ParseIP("10.77.0.7"), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mounts["/etc/resolv.conf"]; ok {
		t.Error("resolv.conf written without DNS")
	}
	hosts, _ := os.ReadFile(mounts["/etc/hosts"])
	if !strings.Contains(string(hosts), "10.77.0.7\tbox\n") || !strings.Contains(string(hosts), "127.0.0.1\tlocalhost") {
		t.Errorf("/etc/hosts = %q", hosts)
	}
	name, _ := os.ReadFile(mounts["/etc/hostname"])
	if string(name) != "box\n" {
		t.Errorf("/etc/hostname = %q", name)
	}

	noNet, _ := EtcFiles(t.TempDir(), "box", nil, false)
	hosts, _ = os.ReadFile(noNet["/etc/hosts"])
	if !strings.Contains(string(hosts), "127.0.1.1\tbox") {
		t.Errorf("without an address, the hostname should map to 127.0.1.1: %q", hosts)
	}
}

func TestEnsureBridge(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		t.Skip("needs iptables")
	}
	// Run in a throwaway network namespace: the bridge, the sysctl and the
	// iptables rules all belong to it, and vanish with it. Commands started
	// from this locked thread inherit its namespace.
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			t.Errorf("unshare: %v", err)
			return
		}
		for i := 0; i < 2; i++ { // twice: it must be idempotent
			if err := EnsureBridge(); err != nil {
				t.Errorf("EnsureBridge (run %d): %v", i+1, err)
				return
			}
		}
		br, err := net.InterfaceByName(BridgeName)
		if err != nil {
			t.Error(err)
			return
		}
		addrs, _ := br.Addrs()
		if len(addrs) != 1 || addrs[0].String() != "10.77.0.1/24" || br.Flags&net.FlagUp == 0 {
			t.Errorf("bridge: flags %v, addrs %v", br.Flags, addrs)
		}
		if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "1" {
			t.Errorf("ip_forward = %q", b)
		}
		out, _ := exec.Command("iptables", "-w", "-t", "nat", "-S", "POSTROUTING").Output()
		if n := strings.Count(string(out), "MASQUERADE"); n != 1 {
			t.Errorf("want exactly one MASQUERADE rule after two runs, got %d:\n%s", n, out)
		}
	}()
	<-done
}
