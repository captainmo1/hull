//go:build integration

package container_test

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/captainmo1/hull/internal/network"
)

// hasProgram reports whether the rootfs has an executable called name in
// one of the usual directories.
func hasProgram(rootfs, name string) bool {
	for _, dir := range []string{"bin", "sbin", "usr/bin", "usr/sbin"} {
		if _, err := os.Stat(filepath.Join(rootfs, dir, name)); err == nil {
			return true
		}
	}
	return false
}

// interfaces lists the interface names in a /proc/net/dev listing.
func interfaces(procNetDev string) []string {
	var names []string
	for _, line := range strings.Split(procNetDev, "\n")[2:] {
		if name, _, ok := strings.Cut(line, ":"); ok {
			names = append(names, strings.TrimSpace(name))
		}
	}
	sort.Strings(names)
	return names
}

func TestNetwork(t *testing.T) {
	rootfs := testRootfs(t)
	bin := hullBinary(t)

	t.Run("none: only loopback, and it's up", func(t *testing.T) {
		out, _, code := hullRunArgs(t, bin, "run", rootfs, "/bin/sh", "-c",
			"cat /proc/net/dev; echo ---; ping -c 1 -W 2 127.0.0.1 > /dev/null && echo lo-works")
		dev, rest, _ := strings.Cut(out, "---")
		if got := interfaces(dev); len(got) != 1 || got[0] != "lo" {
			t.Errorf("interfaces = %v, want [lo]", got)
		}
		if code != 0 || !strings.Contains(rest, "lo-works") {
			t.Errorf("ping 127.0.0.1 failed (exit %d): loopback must be brought up", code)
		}
	})

	t.Run("host: the host's interfaces", func(t *testing.T) {
		out, _, _ := hullRunArgs(t, bin, "run", "--net", "host", rootfs, "/bin/cat", "/proc/net/dev")
		host, _ := os.ReadFile("/proc/net/dev")
		if got, want := interfaces(out), interfaces(string(host)); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("interfaces = %v, want the host's %v", got, want)
		}
	})

	if _, err := exec.LookPath("iptables"); err != nil {
		t.Skip("bridge tests need iptables")
	}

	t.Run("bridge: address, route and the gateway", func(t *testing.T) {
		out, stderr, code := hullRunArgs(t, bin, "run", "--net", "bridge", "--hostname", "box", rootfs, "/bin/sh", "-c",
			"ip -4 -o addr show eth0; ip route; ping -c 1 -W 2 10.77.0.1 > /dev/null && echo gateway-reachable; "+
				"cat /etc/hostname /etc/hosts /etc/resolv.conf")
		if code != 0 {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		for _, want := range []string{"inet 10.77.0.", "default via 10.77.0.1 dev eth0", "gateway-reachable", "box\n", "\tbox\n", "nameserver "} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "nameserver 127.") {
			t.Errorf("resolv.conf has a loopback nameserver the container can't reach:\n%s", out)
		}
	})

	t.Run("bridge: reachable from the host and from other containers", func(t *testing.T) {
		const name, ip = "hull-it-web", "10.77.0.50"
		if !hasProgram(rootfs, "httpd") {
			// Alpine moved httpd out of busybox into busybox-extras. The
			// busybox rootfs job covers this test.
			t.Skip("this rootfs has no httpd")
		}
		// PID 1 is the shell, which exits after 6s; the kernel then kills
		// httpd, and hull cleans up. (httpd as PID 1 would ignore SIGTERM.)
		web := exec.Command(bin, "run", "--net", "bridge", "--name", name, "--ip", ip, rootfs, "/bin/sh", "-c",
			"mkdir -p /tmp/www && echo hello from hull > /tmp/www/index.html && httpd -f -p 8080 -h /tmp/www & sleep 6")
		var webOut strings.Builder
		web.Stdout, web.Stderr = &webOut, &webOut
		if err := web.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if t.Failed() {
				t.Logf("web container output: %q", webOut.String())
			}
		}()

		// From the host, through hull0.
		var body string
		client := http.Client{Timeout: time.Second}
		for i := 0; i < 50 && body == ""; i++ {
			if resp, err := client.Get("http://" + ip + ":8080/"); err == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				body = string(b)
			} else {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if body != "hello from hull\n" {
			t.Errorf("host -> container: got %q", body)
		}

		// From another container, across the bridge.
		out, _, _ := hullRunArgs(t, bin, "run", "--net", "bridge", rootfs, "/bin/wget", "-q", "-O", "-", "http://"+ip+":8080/")
		if out != "hello from hull" {
			t.Errorf("container -> container: got %q", out)
		}

		// The same address can't be handed out twice.
		_, stderr, code := hullRunArgs(t, bin, "run", "--net", "bridge", "--ip", ip, rootfs, "/bin/true")
		if code == 0 || !strings.Contains(stderr, "already in use by container "+name) {
			t.Errorf("duplicate --ip: exit %d, stderr %q", code, stderr)
		}

		if err := web.Wait(); err != nil {
			t.Fatalf("web container: %v", err)
		}

		// Cleanup: address released, veth gone, run directory gone.
		if _, err := os.Stat(filepath.Join(network.DefaultIPAMDir, ip)); err == nil {
			t.Errorf("%s still allocated after the container exited", ip)
		}
		if _, err := net.InterfaceByName(network.HostVethName(name)); err == nil {
			t.Errorf("veth %s still exists", network.HostVethName(name))
		}
		if _, err := os.Stat(filepath.Join("/run/hull", name)); err == nil {
			t.Errorf("/run/hull/%s still exists", name)
		}
	})

	t.Run("bridge: NAT rule is in place exactly once", func(t *testing.T) {
		out, err := exec.Command("iptables", "-w", "-t", "nat", "-S", "POSTROUTING").Output()
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(out), "-s 10.77.0.0/24 ! -o hull0 -j MASQUERADE"); n != 1 {
			t.Errorf("MASQUERADE rule appears %d times:\n%s", n, out)
		}
	})

	t.Run("bridge: the internet, through NAT", func(t *testing.T) {
		// Needs real internet access, so it's opt-in. CI turns it on.
		if os.Getenv("HULL_TEST_INTERNET") == "" {
			t.Skip("set HULL_TEST_INTERNET=1 to test outbound access")
		}
		out, stderr, code := hullRunArgs(t, bin, "run", "--net", "bridge", rootfs, "/bin/sh", "-c",
			"wget -q -T 10 -O /dev/null http://example.com/ && echo reached-the-internet")
		t.Logf("exit %d, stdout %q, stderr %q", code, out, stderr)
		if !strings.Contains(out, "reached-the-internet") {
			t.Error("no outbound access: DNS (resolv.conf) or NAT isn't working")
		}
	})
}
