package container

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// initPipeFd is where init finds the config pipe: ExtraFiles[0] in the
// parent always becomes file descriptor 3 in the child.
const initPipeFd = 3

// Init runs inside the new namespaces as PID 1. It reads the config from
// the parent, sets up the container, and then replaces itself with the
// user's command via execve(2). It returns only on error.
func Init() error {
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

	if err := setupRootfs(cfg.Rootfs); err != nil {
		return err
	}

	// Look the program up *after* pivot_root, so PATH is searched in the
	// container's filesystem, not the host's.
	path, err := exec.LookPath(cfg.Args[0])
	if err != nil {
		return fmt.Errorf("find %q in the container: %w", cfg.Args[0], err)
	}

	// execve keeps our PID (1), our namespaces and our open stdio, and
	// swaps in the new program. From here on, the user's command *is* PID 1.
	if err := syscall.Exec(path, cfg.Args, os.Environ()); err != nil {
		return fmt.Errorf("exec %s: %w", path, err)
	}
	return nil // unreachable: a successful exec never returns
}
