// Package netlink is a tiny rtnetlink client: just enough to create a
// bridge and a veth pair, give them addresses, bring them up and add a
// default route. It's what `ip link`, `ip addr` and `ip route` do under
// the hood. Start with docs/WALKTHROUGH.md, chapter 4.
//
// Netlink is a socket family (AF_NETLINK) for talking to the kernel.
// You send it messages, and it answers with an ACK or an error number.
// Every message is a 16-byte header, a fixed struct (which one depends
// on the message type), then a list of attributes: type-length-value
// records, 4-byte aligned, which can nest. That's the whole format.
//
// Production runtimes use github.com/vishvananda/netlink, which covers
// every corner of the API. hull needs eight operations, so it speaks the
// protocol directly and has no dependencies.
package netlink

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// Attribute and message constants from <linux/if_link.h>,
// <linux/veth.h>, <linux/rtnetlink.h>. The syscall package doesn't have
// all of them, so they're spelled out here.
const (
	iflaIfname   = 3  // IFLA_IFNAME: interface name
	iflaMaster   = 10 // IFLA_MASTER: index of the bridge to attach to
	iflaLinkinfo = 18 // IFLA_LINKINFO: nested, says what kind of link
	iflaNetNsPid = 19 // IFLA_NET_NS_PID: create the link in this process's network namespace

	iflaInfoKind = 1 // IFLA_INFO_KIND: "bridge", "veth", ...
	iflaInfoData = 2 // IFLA_INFO_DATA: kind-specific settings

	vethInfoPeer = 1 // VETH_INFO_PEER: the other end of a veth pair

	ifaLocal   = 2 // IFA_LOCAL: the interface's own address
	ifaAddress = 1 // IFA_ADDRESS: for broadcast links, the same as IFA_LOCAL

	rtaGateway = 5 // RTA_GATEWAY
	rtaOif     = 4 // RTA_OIF: output interface index
)

// Attr is one netlink attribute. Either Data or Nested is set.
type Attr struct {
	Type   uint16
	Data   []byte
	Nested []Attr
}

// align rounds n up to netlink's 4-byte alignment.
func align(n int) int { return (n + 3) &^ 3 }

// Encode serializes the attribute: a 2-byte length (header plus payload,
// without padding), a 2-byte type, the payload, then zero padding to a
// multiple of 4.
func (a Attr) Encode() []byte {
	payload := a.Data
	if a.Nested != nil {
		payload = nil
		for _, n := range a.Nested {
			payload = append(payload, n.Encode()...)
		}
	}
	b := make([]byte, align(4+len(payload)))
	binary.NativeEndian.PutUint16(b[0:2], uint16(4+len(payload)))
	binary.NativeEndian.PutUint16(b[2:4], a.Type)
	copy(b[4:], payload)
	return b
}

// String makes a NUL-terminated string attribute, the way the kernel
// expects interface names and link kinds.
func String(typ uint16, s string) Attr { return Attr{Type: typ, Data: append([]byte(s), 0)} }

// Uint32 makes a 4-byte integer attribute in host byte order.
func Uint32(typ uint16, v uint32) Attr {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return Attr{Type: typ, Data: b}
}

// ifInfomsg is struct ifinfomsg, the fixed part of every link message.
func ifInfomsg(index int32, flags, change uint32) []byte {
	b := make([]byte, syscall.SizeofIfInfomsg) // 16 bytes
	b[0] = syscall.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:8], uint32(index))
	binary.NativeEndian.PutUint32(b[8:12], flags)
	binary.NativeEndian.PutUint32(b[12:16], change)
	return b
}

// Conn is a NETLINK_ROUTE socket. A netlink socket belongs to the network
// namespace of the thread that created it, so open it in the namespace
// you want to change.
type Conn struct {
	fd  int
	seq uint32
}

// Dial opens a routing netlink socket.
func Dial() (*Conn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	return &Conn{fd: fd}, nil
}

// Close closes the socket.
func (c *Conn) Close() error { return syscall.Close(c.fd) }

// request sends one message and waits for the kernel's ACK. With
// NLM_F_ACK set, the kernel always answers with an NLMSG_ERROR message,
// whose first 4 bytes are 0 for success or a negative errno.
func (c *Conn) request(typ, flags uint16, body []byte, attrs ...Attr) error {
	c.seq++
	for _, a := range attrs {
		body = append(body, a.Encode()...)
	}
	msg := make([]byte, syscall.NLMSG_HDRLEN, syscall.NLMSG_HDRLEN+len(body))
	binary.NativeEndian.PutUint32(msg[0:4], uint32(syscall.NLMSG_HDRLEN+len(body)))
	binary.NativeEndian.PutUint16(msg[4:6], typ)
	binary.NativeEndian.PutUint16(msg[6:8], flags|syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:12], c.seq)
	msg = append(msg, body...)

	if err := syscall.Sendto(c.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink send: %w", err)
	}

	buf := make([]byte, 8192)
	for {
		n, _, err := syscall.Recvfrom(c.fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("netlink receive: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return fmt.Errorf("netlink parse: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Seq != c.seq || m.Header.Type != syscall.NLMSG_ERROR {
				continue
			}
			if len(m.Data) < 4 {
				return errors.New("netlink: short error message")
			}
			if errno := int32(binary.NativeEndian.Uint32(m.Data[0:4])); errno != 0 {
				return syscall.Errno(-errno)
			}
			return nil
		}
	}
}

// index looks an interface up by name in the namespace this process is in.
func index(name string) (int32, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("interface %s: %w", name, err)
	}
	return int32(ifc.Index), nil
}

const create = syscall.NLM_F_CREATE | syscall.NLM_F_EXCL

// AddBridge creates a bridge, like `ip link add NAME type bridge`.
// It returns syscall.EEXIST if a link with that name exists.
func (c *Conn) AddBridge(name string) error {
	return c.request(syscall.RTM_NEWLINK, create, ifInfomsg(0, 0, 0),
		String(iflaIfname, name),
		Attr{Type: iflaLinkinfo, Nested: []Attr{String(iflaInfoKind, "bridge")}},
	)
}

// AddVethPair creates a veth pair. The end called name stays here; the
// end called peer is created directly inside the network namespace of
// process peerPid. That's `ip link add NAME type veth peer name PEER
// netns PID` in one message: no separate "move" step needed.
func (c *Conn) AddVethPair(name, peer string, peerPid int) error {
	// VETH_INFO_PEER holds a whole ifinfomsg of its own, followed by the
	// peer's attributes. It's the one place where an attribute's payload
	// starts with a struct.
	peerData := ifInfomsg(0, 0, 0)
	peerData = append(peerData, String(iflaIfname, peer).Encode()...)
	peerData = append(peerData, Uint32(iflaNetNsPid, uint32(peerPid)).Encode()...)

	return c.request(syscall.RTM_NEWLINK, create, ifInfomsg(0, 0, 0),
		String(iflaIfname, name),
		Attr{Type: iflaLinkinfo, Nested: []Attr{
			String(iflaInfoKind, "veth"),
			{Type: iflaInfoData, Nested: []Attr{{Type: vethInfoPeer, Data: peerData}}},
		}},
	)
}

// SetMaster attaches a link to a bridge, like `ip link set NAME master BRIDGE`.
func (c *Conn) SetMaster(name, bridge string) error {
	idx, err := index(name)
	if err != nil {
		return err
	}
	br, err := index(bridge)
	if err != nil {
		return err
	}
	return c.request(syscall.RTM_NEWLINK, 0, ifInfomsg(idx, 0, 0), Uint32(iflaMaster, uint32(br)))
}

// SetUp brings a link up, like `ip link set NAME up`. The change mask
// says which flag bits we're setting; everything else stays as it is.
func (c *Conn) SetUp(name string) error {
	idx, err := index(name)
	if err != nil {
		return err
	}
	return c.request(syscall.RTM_NEWLINK, 0, ifInfomsg(idx, syscall.IFF_UP, syscall.IFF_UP))
}

// DeleteLink deletes a link, like `ip link del NAME`. Deleting either end
// of a veth pair deletes both.
func (c *Conn) DeleteLink(name string) error {
	idx, err := index(name)
	if err != nil {
		return err
	}
	return c.request(syscall.RTM_DELLINK, 0, ifInfomsg(idx, 0, 0))
}

// AddAddr assigns an IPv4 address, like `ip addr add 10.77.0.2/24 dev NAME`.
// Adding it also makes the kernel add the route for the subnet.
func (c *Conn) AddAddr(name string, addr *net.IPNet) error {
	idx, err := index(name)
	if err != nil {
		return err
	}
	ip4 := addr.IP.To4()
	if ip4 == nil {
		return fmt.Errorf("%s is not an IPv4 address", addr.IP)
	}
	ones, _ := addr.Mask.Size()
	body := make([]byte, syscall.SizeofIfAddrmsg) // struct ifaddrmsg: 8 bytes
	body[0] = syscall.AF_INET
	body[1] = byte(ones)
	binary.NativeEndian.PutUint32(body[4:8], uint32(idx))
	return c.request(syscall.RTM_NEWADDR, create, body,
		Attr{Type: ifaLocal, Data: ip4},
		Attr{Type: ifaAddress, Data: ip4},
	)
}

// AddDefaultRoute adds "default via GW dev NAME" to the main table.
func (c *Conn) AddDefaultRoute(name string, gw net.IP) error {
	idx, err := index(name)
	if err != nil {
		return err
	}
	gw4 := gw.To4()
	if gw4 == nil {
		return fmt.Errorf("%s is not an IPv4 address", gw)
	}
	body := make([]byte, syscall.SizeofRtMsg) // struct rtmsg: 12 bytes
	body[0] = syscall.AF_INET
	body[1] = 0                         // dst_len 0: the default route matches everything
	body[4] = syscall.RT_TABLE_MAIN     // table
	body[5] = syscall.RTPROT_BOOT       // protocol: added by a tool, like `ip route add`
	body[6] = syscall.RT_SCOPE_UNIVERSE // scope: a route to somewhere beyond this link
	body[7] = syscall.RTN_UNICAST       // type
	return c.request(syscall.RTM_NEWROUTE, create, body,
		Attr{Type: rtaGateway, Data: gw4},
		Uint32(rtaOif, uint32(idx)),
	)
}
