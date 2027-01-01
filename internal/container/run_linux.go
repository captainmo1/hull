package container

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/captainmo1/hull/internal/cgroups"
	"github.com/captainmo1/hull/internal/image"
	"github.com/captainmo1/hull/internal/network"
)

// InitArg is the argv[1] hull gives itself when it re-executes as the
// container's init process.
const InitArg = "init"

// namespaces are the kernel namespaces each container gets, for now:
//
//	CLONE_NEWUTS  own hostname and domain name
//	CLONE_NEWPID  own process ID space: the first process is PID 1
//	CLONE_NEWNS   own mount table, so pivot_root and /proc don't touch the host
//	CLONE_NEWIPC  own System V IPC objects and POSIX message queues
//
// The network namespace (CLONE_NEWNET) is added per container in Run,
// because --net host leaves it out.
const namespaces = syscall.CLONE_NEWUTS |
	syscall.CLONE_NEWPID |
	syscall.CLONE_NEWNS |
	syscall.CLONE_NEWIPC

// containerEnv is the whole environment the container starts with. We
// deliberately don't pass the host's environment through: it would leak
// host paths, tokens and settings into the container.
func containerEnv() []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
	}
	if term := os.Getenv("TERM"); term != "" {
		env = append(env, "TERM="+term)
	}
	return env
}

// Run starts the container described by cfg, waits for it, and returns
// its exit code.
//
// Why re-exec? In C you'd call clone(2) or unshare(2) and keep running
// your own code in the child. Go can't do that safely: a Go program is
// several threads from the start, and unshare(CLONE_NEWNS) or
// CLONE_NEWPID only affect the calling thread or its future children.
// So we let the Go runtime's own fork+exec put the new process into
// fresh namespaces (SysProcAttr.Cloneflags), and the program it execs
// is /proc/self/exe: hull itself. runc solves the same problem with a
// small C constructor (nsexec) that runs before the Go runtime starts.
func Run(cfg *Config) (int, error) {
	if os.Geteuid() != 0 {
		// Rootless containers need user namespaces. That's chapter 8.
		return 0, errors.New("hull needs root for now (try sudo)")
	}

	// A pipe carries the config from us (the parent) to init. Init gets
	// the read end as file descriptor 3: ExtraFiles[0] always becomes fd 3,
	// after stdin, stdout and stderr.
	r, w, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("create init pipe: %w", err)
	}
	// Closing twice is harmless, so these cover every early return below.
	defer r.Close()
	defer w.Close()

	// /run/hull/<name> holds this container's generated files. Creating it
	// with Mkdir (not MkdirAll) also makes names unique: a second
	// container with the same name fails here.
	runDir := filepath.Join(runRoot, cfg.Name)
	if err := os.MkdirAll(runRoot, 0o755); err != nil {
		return 0, err
	}
	if err := os.Mkdir(runDir, 0o755); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return 0, fmt.Errorf("a container named %q is already running (or %s was left behind)", cfg.Name, runDir)
		}
		return 0, err
	}
	defer os.RemoveAll(runDir)

	// Containers from an image get their own writable layer. Init mounts
	// the overlay inside its mount namespace, so if hull dies, the kernel
	// unmounts it with the namespace and no mount is left on the host.
	if ov := cfg.Overlay; ov != nil {
		// A directory left by a crashed run is stale: the name is free
		// again, or the Mkdir of runDir above would have failed.
		if err := os.RemoveAll(ov.Dir); err != nil {
			return 0, err
		}
		for _, d := range []string{ov.Upper, ov.Work, cfg.Rootfs} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return 0, fmt.Errorf("create overlay directories: %w", err)
			}
		}
		defer os.RemoveAll(ov.Dir)
		// Record which layers we use, so `hull rmi` won't delete them
		// while we run.
		lower := strings.Join(ov.Lower, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(ov.Dir, image.LowerDirsFile), []byte(lower), 0o644); err != nil {
			return 0, err
		}
	}

	cmd := exec.Command("/proc/self/exe", InitArg)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{r}
	cmd.Env = cfg.Env
	if cmd.Env == nil {
		cmd.Env = containerEnv()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: namespaces | netNamespace(cfg),
		// If hull dies, the kernel sends SIGKILL to the container, so we
		// never leave an orphaned container running. Caveat: Pdeathsig
		// fires when the *thread* that started the child exits, not the
		// whole process. Go threads almost never exit, so it's fine here.
		Pdeathsig: syscall.SIGKILL,
	}

	// Resource limits: give the container its own cgroup. See
	// internal/cgroups and walkthrough chapter 3.
	var cg *cgroups.Cgroup
	if cfg.NeedsCgroup() {
		if cg, err = createCgroup(cfg); err != nil {
			return 0, err
		}
		defer func() {
			if err := cg.Destroy(); err != nil {
				fmt.Fprintf(os.Stderr, "hull: %v\n", err)
			}
		}()
		fd, err := cg.Open()
		if err != nil {
			return 0, err
		}
		defer fd.Close()
		// CLONE_INTO_CGROUP (Linux 5.7+): the kernel creates the child
		// directly inside the cgroup. There is no moment where the
		// container runs unlimited, which writing its PID into
		// cgroup.procs after it started could not promise.
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(fd.Fd())
	}

	// Networking, part 1 (before the container exists): the bridge, an
	// address, and the /etc files. See walkthrough chapter 4.
	if cfg.Network.Mode == NetBridge {
		release, err := allocateAddress(cfg)
		if err != nil {
			return 0, err
		}
		defer release()
	}
	var ip net.IP
	if cfg.Network.Addr != "" {
		ip, _, _ = net.ParseCIDR(cfg.Network.Addr)
	}
	etc, err := network.EtcFiles(runDir, cfg.Hostname, ip, cfg.Network.Mode != NetNone)
	if err != nil {
		return 0, fmt.Errorf("write /etc files: %w", err)
	}
	cfg.EtcFiles = etc

	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start init: %w", err)
	}
	// The child has its own copy of the read end now. Close ours, or the
	// child would never see EOF if we died mid-write.
	r.Close()

	// Networking, part 2: the container's network namespace exists now
	// (it's its init's), but init is still blocked reading the pipe. So we
	// can plug in the veth pair before it configures eth0.
	if cfg.Network.Mode == NetBridge {
		if err := network.AttachVeth(cfg.Name, cmd.Process.Pid); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return 0, err
		}
		defer func() {
			if err := network.DetachVeth(cfg.Name); err != nil {
				fmt.Fprintf(os.Stderr, "hull: %v\n", err)
			}
		}()
	}

	if err := json.NewEncoder(w).Encode(cfg); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 0, fmt.Errorf("send config to init: %w", err)
	}
	w.Close()

	stop := forwardSignals(cmd.Process)
	defer stop()

	code, err := exitCode(cmd.Wait())
	if cg != nil {
		report(cfg, cg)
	}
	return code, err
}

// runRoot holds one directory per running container.
const runRoot = "/run/hull"

// netNamespace returns CLONE_NEWNET unless the container shares the
// host's network.
func netNamespace(cfg *Config) uintptr {
	if cfg.Network.Mode == NetHost {
		return 0
	}
	return syscall.CLONE_NEWNET
}

// allocateAddress prepares the bridge and reserves the container's
// address. The returned function gives the address back.
func allocateAddress(cfg *Config) (release func(), err error) {
	if err := network.EnsureBridge(); err != nil {
		return nil, err
	}
	var want net.IP
	if cfg.Network.RequestedIP != "" {
		want = net.ParseIP(cfg.Network.RequestedIP)
	}
	ipam := network.NewIPAM(network.DefaultIPAMDir)
	addr, err := ipam.Allocate(cfg.Name, want)
	if err != nil {
		return nil, fmt.Errorf("allocate an address: %w", err)
	}
	cfg.Network.Addr = addr.String()
	cfg.Network.Gateway = network.Gateway().String()
	return func() {
		if err := ipam.Release(addr.IP); err != nil {
			fmt.Fprintf(os.Stderr, "hull: release %s: %v\n", addr.IP, err)
		}
	}, nil
}

// createCgroup checks that the machine has cgroup v2 and makes the
// container's cgroup.
func createCgroup(cfg *Config) (*cgroups.Cgroup, error) {
	if !cgroups.IsV2(cgroups.DefaultRoot) {
		return nil, errors.New("--memory, --cpus, --pids and --stats need cgroup v2, " +
			"and this machine still uses cgroup v1 (check: stat -fc %T /sys/fs/cgroup should print cgroup2fs)")
	}
	var extra []string
	if cfg.Stats {
		// memory.peak only exists where the memory controller is on.
		extra = append(extra, "memory")
	}
	return cgroups.Create(cgroups.DefaultRoot, cfg.Name, cfg.Resources, extra...)
}

// report tells the user what the container used, and above all whether
// the OOM killer stopped something: otherwise all they'd see is a
// mysterious exit code 137.
func report(cfg *Config, cg *cgroups.Cgroup) {
	st, err := cg.Stats()
	if err != nil {
		fmt.Fprintf(os.Stderr, "hull: read container stats: %v\n", err)
		return
	}
	if st.OOMKills > 0 {
		fmt.Fprintf(os.Stderr, "hull: the OOM killer stopped %d process(es): the container hit its memory limit of %s\n",
			st.OOMKills, cgroups.FormatBytes(cfg.Resources.MemoryBytes))
	}
	if cfg.Stats {
		peak := "unknown"
		if st.MemoryPeak > 0 {
			peak = cgroups.FormatBytes(st.MemoryPeak)
		}
		fmt.Fprintf(os.Stderr, "hull: stats: cpu %.2fs, memory peak %s, oom kills %d\n",
			st.CPUUsage.Seconds(), peak, st.OOMKills)
	}
}

// forwardSignals passes termination signals sent to hull on to the
// container, so `kill <hull pid>` or a service manager stopping hull
// stops the container cleanly instead of SIGKILLing it via Pdeathsig.
//
// SIGINT is the exception: we ignore it. When you press Ctrl-C in a
// terminal, the kernel already sends SIGINT to the whole foreground
// process group, and the container's process is in that group. If we
// forwarded it too, the container would get it twice.
//
// One more thing to know: the container's first process is PID 1 in its
// namespace, and the kernel only delivers a signal to PID 1 if the process
// installed a handler for it. That's why `docker stop` on a plain shell
// waits 10 seconds and then sends SIGKILL, and why tini exists.
func forwardSignals(p *os.Process) (stop func()) {
	signal.Ignore(syscall.SIGINT)
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-ch:
				_ = p.Signal(sig)
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

// exitCode turns the result of cmd.Wait into a shell-style exit code:
// the process's own exit status, or 128+N if signal N killed it.
func exitCode(waitErr error) (int, error) {
	if waitErr == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return 0, fmt.Errorf("wait for container: %w", waitErr)
	}
	ws, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok {
		return exitErr.ExitCode(), nil
	}
	if ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return ws.ExitStatus(), nil
}
