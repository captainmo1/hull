// Package container holds everything hull needs to start a container:
// the parent side (run_linux.go), the container's init (init_linux.go),
// the root filesystem switch (rootfs_linux.go) and the minimal /dev
// (dev_linux.go).
package container

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
}

// NewConfig validates the positional arguments of `hull run`
// (<rootfs> <command> [args...]) and returns a Config.
func NewConfig(positional []string, hostname string) (*Config, error) {
	if len(positional) < 2 {
		return nil, errors.New("need a rootfs directory and a command, e.g. hull run ./rootfs /bin/sh")
	}

	// Resolve to an absolute path now, while we still see the host's
	// filesystem and the user's working directory. Init runs inside a
	// new mount namespace and must not depend on either.
	rootfs, err := filepath.Abs(positional[0])
	if err != nil {
		return nil, fmt.Errorf("rootfs: %w", err)
	}
	fi, err := os.Stat(rootfs)
	if err != nil {
		return nil, fmt.Errorf("rootfs: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("rootfs %s is not a directory", rootfs)
	}

	if err := validateHostname(hostname); err != nil {
		return nil, err
	}

	return &Config{
		Rootfs:   rootfs,
		Args:     positional[1:],
		Hostname: hostname,
	}, nil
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
