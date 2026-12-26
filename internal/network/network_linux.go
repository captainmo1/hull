// Package network connects containers to each other and to the outside
// world, the way Docker's default bridge network does. Start with
// docs/WALKTHROUGH.md, chapter 4.
//
//	container A          container B          host
//	  eth0 10.77.0.2       eth0 10.77.0.3
//	   │ veth pair          │ veth pair
//	  hv…(host end)        hv…(host end)
//	   └────────── hull0 bridge 10.77.0.1 ──── routing + NAT ──── eth0 ──── internet
package network

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/captainmo1/hull/internal/netlink"
)

// The default network. Docker uses 172.17.0.0/16 and Podman 10.88.0.0/16;
// hull picks a range that clashes with neither.
const (
	BridgeName = "hull0"
	subnetCIDR = "10.77.0.0/24"
	gatewayIP  = "10.77.0.1"
)

// Subnet returns the bridge network, and Gateway the bridge's own address,
// which is every container's default route.
func Subnet() *net.IPNet {
	_, n, _ := net.ParseCIDR(subnetCIDR)
	return n
}

// Gateway returns the bridge's address.
func Gateway() net.IP { return net.ParseIP(gatewayIP).To4() }

// HostVethName is the host end of a container's veth pair. Interface
// names can be at most 15 characters, so it's "hv" plus a hash of the
// container name rather than the name itself.
func HostVethName(container string) string {
	h := fnv.New32a()
	h.Write([]byte(container))
	return fmt.Sprintf("hv%08x", h.Sum32())
}

// EnsureBridge sets up everything containers on the bridge share. It's
// safe to run before every container: each step checks first.
//
//  1. the hull0 bridge, with 10.77.0.1/24, up
//  2. IP forwarding, so the host routes packets between hull0 and its
//     real interfaces
//  3. iptables rules: masquerade (source NAT) traffic from the subnet
//     going anywhere but hull0, and let it through the FORWARD chain
func EnsureBridge() error {
	c, err := netlink.Dial()
	if err != nil {
		return err
	}
	defer c.Close()

	if err := c.AddBridge(BridgeName); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("create bridge %s: %w", BridgeName, err)
	}
	gw := &net.IPNet{IP: Gateway(), Mask: Subnet().Mask}
	if err := c.AddAddr(BridgeName, gw); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("address %s on %s: %w", gw, BridgeName, err)
	}
	if err := c.SetUp(BridgeName); err != nil {
		return fmt.Errorf("bring %s up: %w", BridgeName, err)
	}

	// This changes a host-wide setting until the next reboot, exactly as
	// Docker does. Without it, the host drops packets that aren't for it.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		return fmt.Errorf("enable IP forwarding: %w", err)
	}

	for _, r := range natRules() {
		if err := ensureRule(r); err != nil {
			return err
		}
	}
	return nil
}

// rule is one iptables rule.
type rule struct {
	table, chain string
	insert       bool // put it first in the chain instead of last
	args         []string
}

func natRules() []rule {
	return []rule{
		// Source NAT: packets from containers leave with the host's
		// address, so replies come back to the host, and conntrack maps
		// them back to the right container.
		{"nat", "POSTROUTING", false, []string{"-s", subnetCIDR, "!", "-o", BridgeName, "-j", "MASQUERADE"}},
		// Forwarding: Docker sets the FORWARD chain's policy to DROP. On
		// a machine with Docker installed (like GitHub's runners), our
		// packets would be dropped without these, so they go first.
		{"filter", "FORWARD", true, []string{"-i", BridgeName, "-j", "ACCEPT"}},
		{"filter", "FORWARD", true, []string{"-o", BridgeName, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}},
	}
}

// ensureRule adds r unless `iptables -C` says it's already there. hull
// shells out to the iptables command, as Docker does.
func ensureRule(r rule) error {
	check := append([]string{"-w", "-t", r.table, "-C", r.chain}, r.args...)
	if exec.Command("iptables", check...).Run() == nil {
		return nil
	}
	op := []string{"-A", r.chain}
	if r.insert {
		op = []string{"-I", r.chain, "1"}
	}
	add := append(append([]string{"-w", "-t", r.table}, op...), r.args...)
	if out, err := exec.Command("iptables", add...).CombinedOutput(); err != nil {
		return fmt.Errorf("iptables %s: %v: %s", strings.Join(add, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// AttachVeth creates the container's veth pair: the host end goes on the
// bridge, and the other end is created as "eth0" directly inside the
// network namespace of the container's init process (pid).
func AttachVeth(container string, pid int) error {
	c, err := netlink.Dial()
	if err != nil {
		return err
	}
	defer c.Close()

	host := HostVethName(container)
	if err := c.AddVethPair(host, "eth0", pid); err != nil {
		return fmt.Errorf("create veth pair %s/eth0: %w", host, err)
	}
	if err := c.SetMaster(host, BridgeName); err != nil {
		_ = c.DeleteLink(host)
		return fmt.Errorf("attach %s to %s: %w", host, BridgeName, err)
	}
	if err := c.SetUp(host); err != nil {
		_ = c.DeleteLink(host)
		return fmt.Errorf("bring %s up: %w", host, err)
	}
	return nil
}

// DetachVeth deletes the host end of the container's veth pair. Usually
// it's already gone: when the container's network namespace is destroyed,
// its end of the pair is destroyed, and the pair goes with it.
func DetachVeth(container string) error {
	name := HostVethName(container)
	if _, err := net.InterfaceByName(name); err != nil {
		return nil // already gone
	}
	c, err := netlink.Dial()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.DeleteLink(name); err != nil && !errors.Is(err, syscall.ENODEV) {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

// ConfigureContainer runs inside the container's network namespace (in
// init) and finishes the inside: loopback up, and for bridge mode the
// address on eth0, eth0 up, and the default route via the bridge.
func ConfigureContainer(addr *net.IPNet, gateway net.IP) error {
	c, err := netlink.Dial()
	if err != nil {
		return err
	}
	defer c.Close()

	// A new network namespace has a loopback device, but it starts out
	// down, so even `ping 127.0.0.1` fails until we bring it up.
	if err := c.SetUp("lo"); err != nil {
		return fmt.Errorf("bring lo up: %w", err)
	}
	if addr == nil {
		return nil // --net none: loopback only
	}
	if err := c.AddAddr("eth0", addr); err != nil {
		return fmt.Errorf("address %s on eth0: %w", addr, err)
	}
	if err := c.SetUp("eth0"); err != nil {
		return fmt.Errorf("bring eth0 up: %w", err)
	}
	if err := c.AddDefaultRoute("eth0", gateway); err != nil {
		return fmt.Errorf("default route via %s: %w", gateway, err)
	}
	return nil
}
