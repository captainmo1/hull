package container

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"github.com/captainmo1/hull/internal/network"
	"github.com/captainmo1/hull/internal/security"
)

// initPipeFd is where init finds the config pipe: ExtraFiles[0] in the
// parent always becomes file descriptor 3 in the child.
const initPipeFd = 3

// configureNetwork runs network.ConfigureContainer with the address the
// parent allocated, or with none for --net none (loopback only).
func configureNetwork(n NetConfig) error {
	var addr *net.IPNet
	var gw net.IP
	if n.Mode == NetBridge {
		ip, subnet, err := net.ParseCIDR(n.Addr)
		if err != nil {
			return fmt.Errorf("container address %q: %w", n.Addr, err)
		}
		addr = &net.IPNet{IP: ip, Mask: subnet.Mask}
		gw = net.ParseIP(n.Gateway)
	}
	return network.ConfigureContainer(addr, gw)
}

// Init runs inside the new namespaces as PID 1. It reads the config from
// the parent, sets up the container, and then replaces itself with the
// user's command via execve(2). It returns only on error.
func Init() error {
	// Capabilities, the seccomp filter and (with raw syscalls) user IDs
	// belong to one OS thread in Linux. Pin this goroutine to its thread,
	// so the thread we restrict in dropPrivileges is the one that execs.
	runtime.LockOSThread()

	pipe := os.NewFile(initPipeFd, "hull-init-pipe")
	if pipe == nil {
		return fmt.Errorf("fd %d is not open: init must be started by `hull run`", initPipeFd)
	}
	var cfg Config
	err := json.NewDecoder(pipe).Decode(&cfg)
	pipe.Close() // close it so the user's command doesn't inherit it
	if err != nil {
		return fmt.Errorf("read config from parent: %w", err)
	}
	if len(cfg.Args) == 0 {
		return fmt.Errorf("no command to run")
	}

	// We're alone in a new UTS namespace, so this changes the hostname
	// only for the container. Try `hostname` on the host afterwards.
	if err := syscall.Sethostname([]byte(cfg.Hostname)); err != nil {
		return fmt.Errorf("sethostname: %w", err)
	}

	// Inside our own network namespace, finish the network setup: lo up,
	// and with --net bridge the address and default route on eth0, which
	// the parent created for us before it sent the config.
	if cfg.Network.Mode != NetHost {
		if err := configureNetwork(cfg.Network); err != nil {
			return err
		}
	}

	if err := setupRootfs(&cfg); err != nil {
		return err
	}

	// The working directory, from -w or the image's WorkingDir. Docker
	// creates it if the image doesn't have it, and so do we.
	if err := os.MkdirAll(cfg.Cwd, 0o755); err != nil {
		return fmt.Errorf("working directory %s: %w", cfg.Cwd, err)
	}
	if err := os.Chdir(cfg.Cwd); err != nil {
		return fmt.Errorf("working directory %s: %w", cfg.Cwd, err)
	}

	// Look the program up *after* pivot_root, so PATH is searched in the
	// container's filesystem, not the host's. PATH comes from our
	// environment, which the parent built from the image's Env.
	path, err := exec.LookPath(cfg.Args[0])
	if err != nil {
		return fmt.Errorf("find %q in the container: %w", cfg.Args[0], err)
	}

	// Last step before exec: give up everything the command shouldn't
	// have. See walkthrough chapter 7.
	if err := dropPrivileges(&cfg); err != nil {
		return err
	}

	// execve keeps our PID (1), our namespaces and our open stdio, and
	// swaps in the new program. From here on, the user's command *is* PID 1.
	if err := syscall.Exec(path, cfg.Args, os.Environ()); err != nil {
		return fmt.Errorf("exec %s: %w", path, err)
	}
	return nil // unreachable: a successful exec never returns
}

// dropPrivileges runs after all the setup that needed root, in this
// order, each step needing the privileges the later ones take away:
//
//  1. resolve the user in the container's /etc/passwd (needs the new root)
//  2. drop capabilities from the bounding set (needs CAP_SETPCAP)
//  3. switch groups and user (needs CAP_SETGID, CAP_SETUID)
//  4. set the remaining capability sets
//  5. no_new_privs, so nothing we exec can gain privileges back
//  6. the seccomp filter (needs no_new_privs or CAP_SYS_ADMIN)
func dropPrivileges(cfg *Config) error {
	user, err := security.ResolveUser(cfg.User, "/etc/passwd", "/etc/group")
	if err != nil {
		return err
	}
	keep, err := security.Mask(cfg.Caps)
	if err != nil {
		return err
	}
	if err := security.DropBoundingSet(keep); err != nil {
		return err
	}
	if user.UID != 0 || user.GID != 0 || len(user.Groups) > 0 {
		if err := security.SwitchUser(user.UID, user.GID, user.Groups); err != nil {
			return err
		}
	}
	if user.UID != 0 {
		// setuid to a non-root user already cleared the permitted and
		// effective sets; clear inheritable too. Non-root users get no
		// capabilities, as in Docker.
		keep = 0
		// HOME should be the user's, not root's default. A user that isn't
		// in /etc/passwd gets "/", as in Docker.
		if os.Getenv("HOME") == "/root" {
			home := user.Home
			if home == "" {
				home = "/"
			}
			os.Setenv("HOME", home)
		}
	}
	if err := security.SetCapabilities(keep); err != nil {
		return err
	}
	if err := security.SetNoNewPrivs(); err != nil {
		return err
	}
	if cfg.Seccomp {
		if err := security.InstallFilter(); err != nil {
			return err
		}
	}
	return nil
}
