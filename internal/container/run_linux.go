package container

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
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
// The network namespace (CLONE_NEWNET) comes in step 4, together with
// a veth pair, because an empty network namespace has only a loopback
// device, and that device starts out down.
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
		// Rootless containers need user namespaces. That's step 6.
		return 0, errors.New("hull needs root for now (try sudo)")
	}

	// A pipe carries the config from us (the parent) to init. Init gets
	// the read end as file descriptor 3: ExtraFiles[0] always becomes fd 3,
	// after stdin, stdout and stderr.
	r, w, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("create init pipe: %w", err)
	}

	cmd := exec.Command("/proc/self/exe", InitArg)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{r}
	cmd.Env = containerEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: namespaces,
		// If hull dies, the kernel sends SIGKILL to the container, so we
		// never leave an orphaned container running. Caveat: Pdeathsig
		// fires when the *thread* that started the child exits, not the
		// whole process. Go threads almost never exit, so it's fine here.
		Pdeathsig: syscall.SIGKILL,
	}

	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return 0, fmt.Errorf("start init: %w", err)
	}
	// The child has its own copy of the read end now. Close ours, or the
	// child would never see EOF if we died mid-write.
	r.Close()

	if err := json.NewEncoder(w).Encode(cfg); err != nil {
		w.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 0, fmt.Errorf("send config to init: %w", err)
	}
	w.Close()

	stop := forwardSignals(cmd.Process)
	defer stop()

	return exitCode(cmd.Wait())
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
