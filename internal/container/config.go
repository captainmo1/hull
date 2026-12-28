// Package container holds everything hull needs to start a container:
// the parent side (run_linux.go), the container's init (init_linux.go),
// the root filesystem switch (rootfs_linux.go) and the minimal /dev
// (dev_linux.go). Resource limits live in package cgroups.
package container

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/captainmo1/hull/internal/cgroups"
	"github.com/captainmo1/hull/internal/image"
)

// Config describes one container. The parent fills it in from the command
// line and sends it to the container's init process as JSON over a pipe.
// That's the same idea runc uses: runc's parent sends its config down
// a pipe that the child finds through the _LIBCONTAINER_INITPIPE variable.
type Config struct {
	// Rootfs is an absolute path to the directory that becomes "/" in the container.
	Rootfs string `json:"rootfs"`
	// Args is the command to run, like argv: Args[0] is the program.
	Args []string `json:"args"`
	// Hostname is set inside the container's UTS namespace.
	Hostname string `json:"hostname"`
	// Name identifies the container on the host. Its cgroup is
	// /sys/fs/cgroup/hull/<Name>.
	Name string `json:"name"`
	// Resources are the cgroup limits. Zero values mean no limit.
	Resources cgroups.Resources `json:"resources"`
	// Stats asks the parent to print what the container used when it exits.
	Stats bool `json:"stats"`
	// Network is how the container is connected. See NetConfig.
	Network NetConfig `json:"network"`
	// EtcFiles maps files inside the container (/etc/hosts...) to files
	// on the host that are bind-mounted over them. The parent writes them.
	EtcFiles map[string]string `json:"etc_files,omitempty"`
	// Image is the image the container runs, as name:tag, if it was
	// started from one rather than from a rootfs directory.
	Image string `json:"image,omitempty"`
	// Overlay is set for containers started from an image: init mounts
	// these layers with overlayfs at Rootfs. See walkthrough chapter 5.
	Overlay *Overlay `json:"overlay,omitempty"`
}

// Overlay describes the overlayfs mount that becomes the container's root.
type Overlay struct {
	Lower []string `json:"lower"` // image layers, bottom first, read-only
	Upper string   `json:"upper"` // this container's writable layer
	Work  string   `json:"work"`  // overlayfs's scratch space, same filesystem as Upper
	Dir   string   `json:"dir"`   // holds upper/, work/ and merged/, removed on exit
}

// Network modes for --net.
const (
	NetNone   = "none"   // own network namespace, loopback only (the default)
	NetHost   = "host"   // no network namespace: the host's interfaces
	NetBridge = "bridge" // own namespace, eth0 on the hull0 bridge, NAT to the outside
)

// NetConfig is the container's network setup.
type NetConfig struct {
	Mode string `json:"mode"`
	// RequestedIP is --ip, if given (bridge only).
	RequestedIP string `json:"requested_ip,omitempty"`
	// Addr and Gateway are filled in by the parent once it has allocated
	// an address, e.g. "10.77.0.2/24" and "10.77.0.1".
	Addr    string `json:"addr,omitempty"`
	Gateway string `json:"gateway,omitempty"`
}

// Options are the `hull run` flags, before validation.
type Options struct {
	Hostname string
	Name     string // empty: a random name
	Memory   string // e.g. "256m", empty for no limit
	CPUs     string // e.g. "1.5", empty for no limit
	Pids     int64  // 0 for no limit
	Stats    bool
	Net      string // none (default), host or bridge
	IP       string // a specific address on the bridge, e.g. 10.77.0.50
	// ImageRoot is the image store; empty means image.DefaultRoot.
	ImageRoot string
}

// NeedsCgroup reports whether the container needs its own cgroup.
func (c *Config) NeedsCgroup() bool {
	return !c.Resources.IsZero() || c.Stats
}

// NewConfig validates the positional arguments of `hull run`
// (<rootfs> <command> [args...]) and its flags, and returns a Config.
func NewConfig(positional []string, opts Options) (*Config, error) {
	if len(positional) < 2 {
		return nil, errors.New("need a rootfs directory or an image, and a command, e.g. hull run ./rootfs /bin/sh")
	}

	if err := validateHostname(opts.Hostname); err != nil {
		return nil, err
	}

	name := opts.Name
	if name == "" {
		name = randomName()
	}
	if err := validateName(name); err != nil {
		return nil, err
	}

	rootfs, imageRef, overlay, err := resolveRoot(positional[0], name, opts.ImageRoot)
	if err != nil {
		return nil, err
	}

	var res cgroups.Resources
	if opts.Memory != "" {
		if res.MemoryBytes, err = cgroups.ParseMemory(opts.Memory); err != nil {
			return nil, err
		}
	}
	if opts.CPUs != "" {
		if res.CPUs, err = cgroups.ParseCPUs(opts.CPUs); err != nil {
			return nil, err
		}
	}
	if err := cgroups.ValidatePids(opts.Pids); err != nil {
		return nil, err
	}
	res.PidsMax = opts.Pids

	netcfg, err := newNetConfig(opts.Net, opts.IP)
	if err != nil {
		return nil, err
	}

	return &Config{
		Rootfs:    rootfs,
		Args:      positional[1:],
		Hostname:  opts.Hostname,
		Name:      name,
		Resources: res,
		Stats:     opts.Stats,
		Network:   netcfg,
		Image:     imageRef,
		Overlay:   overlay,
	}, nil
}

// resolveRoot decides what becomes the container's "/". A directory that
// exists is used as a rootfs, as in the earlier chapters. Anything else
// that looks like an image reference is looked up in the image store, and
// the container gets an overlay of the image's layers instead.
func resolveRoot(arg, container, storeRoot string) (rootfs, ref string, ov *Overlay, err error) {
	if fi, statErr := os.Stat(arg); statErr == nil || image.ValidRef(arg) != nil {
		// Resolve to an absolute path now, while we still see the host's
		// filesystem and the user's working directory. Init runs inside a
		// new mount namespace and must not depend on either.
		abs, err := filepath.Abs(arg)
		if err != nil {
			return "", "", nil, fmt.Errorf("rootfs: %w", err)
		}
		if statErr != nil {
			return "", "", nil, fmt.Errorf("rootfs: %w", statErr)
		}
		if !fi.IsDir() {
			return "", "", nil, fmt.Errorf("rootfs %s is not a directory", abs)
		}
		return abs, "", nil, nil
	}

	if storeRoot == "" {
		storeRoot = image.DefaultRoot
	}
	store := &image.Store{Root: storeRoot}
	img, err := store.Lookup(arg)
	if err != nil {
		return "", "", nil, fmt.Errorf("%q is not a directory, and %w", arg, err)
	}
	dir := store.ContainerDir(container)
	return filepath.Join(dir, "merged"), img.Ref(), &Overlay{
		Lower: store.LayerDirs(img),
		Upper: filepath.Join(dir, "upper"),
		Work:  filepath.Join(dir, "work"),
		Dir:   dir,
	}, nil
}

func newNetConfig(mode, ip string) (NetConfig, error) {
	if mode == "" {
		mode = NetNone
	}
	switch mode {
	case NetNone, NetHost, NetBridge:
	default:
		return NetConfig{}, fmt.Errorf("--net %q: want none, host or bridge", mode)
	}
	if ip != "" {
		if mode != NetBridge {
			return NetConfig{}, errors.New("--ip only works with --net bridge")
		}
		if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
			return NetConfig{}, fmt.Errorf("--ip %q is not an IPv4 address", ip)
		}
	}
	return NetConfig{Mode: mode, RequestedIP: ip}, nil
}

// randomName returns 12 random hex characters, like a short Docker ID.
func randomName() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on Linux
	return hex.EncodeToString(b)
}

// validateName keeps container names safe to use as a directory name:
// 1 to 64 letters, digits, '_', '.' or '-', not starting with '.' or '-'.
func validateName(n string) error {
	if len(n) == 0 || len(n) > 64 {
		return fmt.Errorf("name %q must be 1 to 64 characters", n)
	}
	if n[0] == '.' || n[0] == '-' {
		return fmt.Errorf("name %q must not start with '.' or '-'", n)
	}
	for _, c := range n {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
		if !ok {
			return fmt.Errorf("name %q may only contain letters, digits, '_', '.' and '-'", n)
		}
	}
	return nil
}

// validateHostname accepts a single DNS label (RFC 1123): 1 to 63 letters,
// digits or hyphens, not starting or ending with a hyphen. The kernel
// would accept almost any 64 bytes, but a hostname that breaks DNS tools
// inside the container is never what anyone wants.
func validateHostname(h string) error {
	if len(h) == 0 || len(h) > 63 {
		return fmt.Errorf("hostname %q must be 1 to 63 characters", h)
	}
	if h[0] == '-' || h[len(h)-1] == '-' {
		return fmt.Errorf("hostname %q must not start or end with a hyphen", h)
	}
	for _, c := range h {
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlnum && c != '-' {
			return fmt.Errorf("hostname %q may only contain letters, digits and hyphens", h)
		}
	}
	return nil
}
