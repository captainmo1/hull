// Command hull is a tiny container runtime, written to show what a
// container really is: an ordinary Linux process that the kernel has
// put in its own namespaces, with its own root filesystem.
//
// Start with docs/WALKTHROUGH.md if you're reading the code to learn.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"

	"github.com/captainmo1/hull/internal/container"
)

const usage = `hull: a tiny container runtime, built to understand how containers work

Usage:
  hull run [flags] <rootfs> <command> [args...]

Flags for run:
  --hostname string   hostname inside the container (default "hull")
  --name string       container name, used for its cgroup (default: random)
  --memory size       memory limit, e.g. 256m or 1g (no swap on top)
  --cpus number       CPU limit, e.g. 0.5 or 2
  --pids number       most processes and threads at once (min 16)
  --stats             print CPU time, peak memory and OOM kills on exit
  --net mode          none (default): own network, loopback only
                      bridge: eth0 on the hull0 bridge, NAT to the outside
                      host: share the host's network
  --ip address        a specific address with --net bridge, e.g. 10.77.0.50

--memory, --cpus, --pids and --stats need cgroup v2.

hull must run as root, because it creates namespaces and mounts filesystems.
`

func main() {
	// hull starts a container by re-executing its own binary with argv[1]
	// set to "init". That second copy runs inside the new namespaces and
	// becomes the container's PID 1. See internal/container/run_linux.go
	// for why we re-exec instead of forking.
	if len(os.Args) > 1 && os.Args[1] == container.InitArg {
		// Init only returns if something went wrong. On success it calls
		// execve(2), which replaces this process with the user's command.
		err := container.Init()
		fmt.Fprintf(os.Stderr, "hull init: %v\n", err)
		// Use the shell's conventions, which `docker run` follows too:
		// 127 for "command not found", 126 for "found but can't run it".
		switch {
		case errors.Is(err, exec.ErrNotFound):
			os.Exit(127)
		case errors.Is(err, os.ErrPermission):
			os.Exit(126)
		}
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "hull: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	var opts container.Options
	fs.StringVar(&opts.Hostname, "hostname", "hull", "hostname inside the container")
	fs.StringVar(&opts.Name, "name", "", "container name")
	fs.StringVar(&opts.Memory, "memory", "", "memory limit")
	fs.StringVar(&opts.CPUs, "cpus", "", "CPU limit")
	fs.Int64Var(&opts.Pids, "pids", 0, "process and thread limit")
	fs.BoolVar(&opts.Stats, "stats", false, "print resource usage on exit")
	fs.StringVar(&opts.Net, "net", "none", "network mode: none, bridge or host")
	fs.StringVar(&opts.IP, "ip", "", "address on the bridge")

	// flag stops parsing at the first non-flag argument, so in
	// `hull run --hostname box ./rootfs ls -l` the "-l" goes to ls, not hull.
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := container.NewConfig(fs.Args(), opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hull run: %v\n", err)
		return 2
	}

	code, err := container.Run(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hull run: %v\n", err)
		return 1
	}
	// hull exits with the container's exit code, like `docker run` does.
	return code
}
