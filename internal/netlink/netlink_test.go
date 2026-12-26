package netlink

import (
	"bytes"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestAttrEncode(t *testing.T) {
	// "eth0\0" is 5 bytes: header 4 + 5 = length 9, padded to 12.
	got := String(iflaIfname, "eth0").Encode()
	want := []byte{9, 0, 3, 0, 'e', 't', 'h', '0', 0, 0, 0, 0}
	if !isLittleEndian() {
		want[0], want[1], want[2], want[3] = 0, 9, 0, 3
	}
	if !bytes.Equal(got, want) {
		t.Errorf("String attr = %v, want %v", got, want)
	}

	// A nested attribute's length covers its children, padding included.
	nested := Attr{Type: iflaLinkinfo, Nested: []Attr{String(iflaInfoKind, "veth")}}.Encode()
	if len(nested) != 4+12 {
		t.Errorf("nested attr is %d bytes, want 16", len(nested))
	}
	if l := nativeUint16(nested[0:2]); l != 16 {
		t.Errorf("nested length field = %d, want 16", l)
	}
}

func TestAlign(t *testing.T) {
	for in, want := range map[int]int{0: 0, 1: 4, 4: 4, 5: 8, 9: 12} {
		if got := align(in); got != want {
			t.Errorf("align(%d) = %d, want %d", in, got, want)
		}
	}
}

func isLittleEndian() bool {
	b := Uint32(0, 1).Data
	return b[0] == 1
}

func nativeUint16(b []byte) uint16 {
	if isLittleEndian() {
		return uint16(b[0]) | uint16(b[1])<<8
	}
	return uint16(b[1]) | uint16(b[0])<<8
}

// inNewNetns runs fn on an OS thread that has its own, empty network
// namespace, so the test can create bridges and routes without touching
// the machine's real network. The thread is never unlocked: when the
// goroutine ends, Go throws the thread away, and the namespace with it.
func inNewNetns(t *testing.T, fn func()) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			t.Errorf("unshare(CLONE_NEWNET): %v", err)
			return
		}
		fn()
	}()
	<-done
}

func TestBridgeVethAddrRoute(t *testing.T) {
	inNewNetns(t, func() {
		c, err := Dial()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()

		must := func(what string, err error) bool {
			if err != nil {
				t.Errorf("%s: %v", what, err)
				return false
			}
			return true
		}

		if !must("add bridge", c.AddBridge("br-test")) {
			return
		}
		if err := c.AddBridge("br-test"); !errors.Is(err, syscall.EEXIST) {
			t.Errorf("second AddBridge = %v, want EEXIST", err)
		}

		// Both ends in this namespace: our own thread ID works as the
		// "process" whose network namespace the peer is created in.
		if !must("add veth", c.AddVethPair("veth-host", "veth-peer", syscall.Gettid())) {
			return
		}
		_, bridgeNet, _ := net.ParseCIDR("10.99.0.1/24")
		bridgeNet.IP = net.ParseIP("10.99.0.1")
		_, peerNet, _ := net.ParseCIDR("10.99.0.2/24")
		peerNet.IP = net.ParseIP("10.99.0.2")

		ok := must("set master", c.SetMaster("veth-host", "br-test")) &&
			must("bridge up", c.SetUp("br-test")) &&
			must("veth up", c.SetUp("veth-host")) &&
			must("peer up", c.SetUp("veth-peer")) &&
			must("bridge addr", c.AddAddr("br-test", bridgeNet)) &&
			must("peer addr", c.AddAddr("veth-peer", peerNet)) &&
			must("default route", c.AddDefaultRoute("veth-peer", net.ParseIP("10.99.0.1")))
		if !ok {
			return
		}

		br, err := net.InterfaceByName("br-test")
		if err != nil {
			t.Error(err)
			return
		}
		if br.Flags&net.FlagUp == 0 {
			t.Error("bridge is not up")
		}
		addrs, _ := br.Addrs()
		if len(addrs) != 1 || addrs[0].String() != "10.99.0.1/24" {
			t.Errorf("bridge addresses = %v, want [10.99.0.1/24]", addrs)
		}

		// /proc/thread-self/net/route shows this thread's namespace. The
		// default route has destination 00000000, and the gateway is
		// printed as a little-endian hex number: 10.99.0.1 is 0100630A.
		routes, err := os.ReadFile("/proc/thread-self/net/route")
		if err != nil {
			t.Error(err)
			return
		}
		if !strings.Contains(string(routes), "veth-peer\t00000000\t0100630A") {
			t.Errorf("no default route via 10.99.0.1 in:\n%s", routes)
		}

		// Deleting one end of a veth pair deletes both.
		if !must("delete veth", c.DeleteLink("veth-host")) {
			return
		}
		if _, err := net.InterfaceByName("veth-peer"); err == nil {
			t.Error("veth-peer still exists after deleting veth-host")
		}
	})
}
