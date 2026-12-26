package network

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Where the host keeps its DNS settings. On systemd-resolved machines,
// /etc/resolv.conf only points at a local stub resolver (127.0.0.53), and
// the real upstream servers are listed in /run/systemd/resolve/resolv.conf.
const (
	HostResolvConf     = "/etc/resolv.conf"
	ResolvedResolvConf = "/run/systemd/resolve/resolv.conf"
)

// fallbackDNS is used when the host has no nameserver a container could
// reach. Docker falls back to Google's public resolvers the same way.
var fallbackDNS = []string{"8.8.8.8", "8.8.4.4"}

// EtcFiles writes /etc/hostname, /etc/hosts and (when withDNS is set)
// /etc/resolv.conf for one container into dir, and returns a map from
// path inside the container to file on the host, for bind mounting.
//
// Bind-mounting our own copies, instead of editing the files in the
// rootfs, leaves the rootfs untouched and gives every container its own
// hostname and addresses, which is what Docker does too.
func EtcFiles(dir, hostname string, ip net.IP, withDNS bool) (map[string]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	self := "127.0.1.1" // Debian's convention for "this host" without a network
	if ip != nil {
		self = ip.String()
	}
	files := map[string][]byte{
		"/etc/hostname": []byte(hostname + "\n"),
		"/etc/hosts": []byte(fmt.Sprintf("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n%s\t%s\n",
			self, hostname)),
	}
	if withDNS {
		rc, err := ResolvConf(HostResolvConf, ResolvedResolvConf)
		if err != nil {
			return nil, err
		}
		files["/etc/resolv.conf"] = rc
	}

	mounts := map[string]string{}
	for target, content := range files {
		src := filepath.Join(dir, filepath.Base(target))
		if err := os.WriteFile(src, content, 0o644); err != nil {
			return nil, err
		}
		mounts[target] = src
	}
	return mounts, nil
}

// ResolvConf builds the container's resolv.conf from the host's.
//
// The catch: a nameserver on 127.0.0.0/8 means "a resolver on this
// machine's loopback". Inside the container's network namespace,
// loopback is the container's own, and nothing listens there. So:
//
//  1. use the host's file if it has a nameserver that isn't loopback
//  2. else, on systemd-resolved hosts, use the upstream servers it knows
//  3. else fall back to public resolvers
//
// search and options lines are kept from the file the servers came from.
func ResolvConf(hostPath, resolvedPath string) ([]byte, error) {
	for _, path := range []string{hostPath, resolvedPath} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if out, ok := withoutLoopback(b); ok {
			return out, nil
		}
	}
	var out bytes.Buffer
	for _, ns := range fallbackDNS {
		fmt.Fprintf(&out, "nameserver %s\n", ns)
	}
	return out.Bytes(), nil
}

// withoutLoopback drops loopback nameservers and comments, and reports
// whether any usable nameserver is left.
func withoutLoopback(b []byte) ([]byte, bool) {
	var out bytes.Buffer
	usable := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") {
			continue
		}
		if fields[0] == "nameserver" && len(fields) > 1 {
			ip := net.ParseIP(fields[1])
			if ip == nil || ip.IsLoopback() {
				continue
			}
			usable = true
		}
		out.WriteString(line + "\n")
	}
	return out.Bytes(), usable
}
