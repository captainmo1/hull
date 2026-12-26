package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
)

// DefaultIPAMDir holds one file per address in use. /run is a tmpfs, so
// allocations disappear on reboot along with the containers that held them.
const DefaultIPAMDir = "/run/hull/ipam"

// IPAM hands out addresses in a subnet ("IP address management").
//
// Each allocated address is a file named after it, created with O_EXCL.
// The kernel guarantees only one process can create a given file, so two
// containers starting at the same moment can never get the same address,
// with no lock and no daemon. The CNI "host-local" IPAM plugin that many
// Kubernetes clusters use works exactly like this.
type IPAM struct {
	Dir     string
	Subnet  *net.IPNet
	Gateway net.IP
}

// NewIPAM returns the allocator for hull's default network.
func NewIPAM(dir string) *IPAM {
	return &IPAM{Dir: dir, Subnet: Subnet(), Gateway: Gateway()}
}

func ipToUint(ip net.IP) uint32       { return binary.BigEndian.Uint32(ip.To4()) }
func uintToIP(n uint32) net.IP        { b := make(net.IP, 4); binary.BigEndian.PutUint32(b, n); return b }
func (a *IPAM) path(ip net.IP) string { return filepath.Join(a.Dir, ip.String()) }

// usable reports whether ip can go to a container: inside the subnet, and
// not the network address, the broadcast address or the gateway.
func (a *IPAM) usable(ip net.IP) error {
	ip4 := ip.To4()
	if ip4 == nil || !a.Subnet.Contains(ip4) {
		return fmt.Errorf("%s is not in %s", ip, a.Subnet)
	}
	ones, bits := a.Subnet.Mask.Size()
	first := ipToUint(a.Subnet.IP)
	last := first | (1<<(bits-ones) - 1)
	switch n := ipToUint(ip4); {
	case n == first:
		return fmt.Errorf("%s is the network address", ip)
	case n == last:
		return fmt.Errorf("%s is the broadcast address", ip)
	case ip4.Equal(a.Gateway):
		return fmt.Errorf("%s is the gateway (the bridge itself)", ip)
	}
	return nil
}

// Allocate reserves an address for owner: want if given, otherwise the
// lowest free one. It returns the address with the subnet's mask.
func (a *IPAM) Allocate(owner string, want net.IP) (*net.IPNet, error) {
	if err := os.MkdirAll(a.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("IPAM directory: %w", err)
	}
	try := func(ip net.IP) (bool, error) {
		f, err := os.OpenFile(a.path(ip), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		defer f.Close()
		_, err = f.WriteString(owner + "\n")
		return true, err
	}

	if want != nil {
		if err := a.usable(want); err != nil {
			return nil, err
		}
		ok, err := try(want)
		if err != nil {
			return nil, err
		}
		if !ok {
			holder, _ := os.ReadFile(a.path(want))
			return nil, fmt.Errorf("%s is already in use by container %s", want, string(holder[:max(0, len(holder)-1)]))
		}
		return &net.IPNet{IP: want.To4(), Mask: a.Subnet.Mask}, nil
	}

	ones, bits := a.Subnet.Mask.Size()
	first := ipToUint(a.Subnet.IP)
	for n := first + 1; n < first+(1<<(bits-ones))-1; n++ {
		ip := uintToIP(n)
		if a.usable(ip) != nil {
			continue
		}
		ok, err := try(ip)
		if err != nil {
			return nil, err
		}
		if ok {
			return &net.IPNet{IP: ip, Mask: a.Subnet.Mask}, nil
		}
	}
	return nil, fmt.Errorf("no free addresses left in %s", a.Subnet)
}

// Release gives an address back.
func (a *IPAM) Release(ip net.IP) error {
	if err := os.Remove(a.path(ip)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
