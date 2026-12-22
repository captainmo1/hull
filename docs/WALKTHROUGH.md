# hull walkthrough

This is the companion to the code: one chapter per stage of the build. Each chapter says what was built, why it works
that way, how to see it working with your own eyes, and the questions an interviewer could ask you about it.

Read the chapter, then read the files it points to. The comments in the code are written to be read in that order.

- [Chapter 1: a process in its own namespaces](#chapter-1-a-process-in-its-own-namespaces)
- [Chapter 2: a minimal /dev and a real distribution](#chapter-2-a-minimal-dev-and-a-real-distribution)

---

## Chapter 1: a process in its own namespaces

**Files:** `cmd/hull/main.go` → `internal/container/run_linux.go` → `init_linux.go` → `rootfs_linux.go`

### The one idea to hold on to

A container is not a thing the kernel knows about. The kernel knows about **processes**, and it has a few features
that change what a process can see:

| Feature | Changes what the process sees | hull |
|---|---|---|
| Namespaces | hostname, process IDs, mounts, network, users, IPC | ch.1 (UTS, PID, mount, IPC), ch.4 (net), ch.6 (user) |
| A different root filesystem | which files exist | ch.1 (pivot_root), ch.5 (overlayfs) |
| cgroups | how much CPU, memory and how many PIDs it may use | ch.3 |
| Capabilities, seccomp | which privileged operations and syscalls it may use | ch.6 |

"Container" is the name we give to a process with all of these turned on. Docker, containerd and Kubernetes all end
up calling runc, and runc does what hull does, with far more care for the edge cases.

### What happens when you type `hull run ./rootfs /bin/sh`

```mermaid
sequenceDiagram
    participant P as hull run (parent, host namespaces)
    participant K as kernel
    participant I as hull init (child, new namespaces)
    P->>P: validate args, make rootfs path absolute
    P->>K: fork+exec /proc/self/exe init<br/>with CLONE_NEWUTS|NEWPID|NEWNS|NEWIPC
    K->>I: new process: PID 1 in a new PID namespace
    P->>I: config as JSON over the pipe on fd 3
    I->>K: sethostname("hull")
    I->>K: mount --make-rprivate /
    I->>K: bind-mount rootfs onto itself
    I->>K: pivot_root(".", "."), then unmount the old root
    I->>K: mount proc on /proc
    I->>K: execve("/bin/sh"): sh is now PID 1
    P->>P: wait, forward SIGTERM etc., exit with sh's exit code
```

### Why hull runs itself twice

In C, you'd call `clone(2)` with namespace flags and keep running your own code in the child. Go can't do that
safely. A Go program has several OS threads from the moment it starts, and namespace calls like `unshare(2)` affect
only the calling thread. Some, like a new PID namespace, affect only the *children* of the caller.

So hull lets the Go runtime do a normal fork+exec, with `SysProcAttr.Cloneflags` asking the kernel to put the new
process in fresh namespaces. The program it executes is `/proc/self/exe`, a magic link to the running binary, with
`init` as its first argument. `main()` checks for that argument and runs `container.Init()` instead of the CLI.

runc solves the same problem differently: it links in a small C function (`nsexec`) that runs before the Go runtime
starts, so it can still call `clone` from a single-threaded process. That's worth knowing, and you've seen that code
from the inside in your own runc PRs.

### Why the config travels over a pipe

The child needs the rootfs path, the command and the hostname. You could pass them as arguments or environment
variables, but then they would show up in `ps` and in `/proc/<pid>/environ`, and the user's command would inherit
the environment. A pipe is private: the parent writes JSON into it, and the child reads it from file descriptor 3
(Go's `ExtraFiles[0]` always lands on fd 3, after stdin, stdout and stderr). The child closes it before `execve`,
so the user's command never sees it.

runc does the same, through the `_LIBCONTAINER_INITPIPE` environment variable, which tells its child which fd to read.

### The namespaces, one at a time

- **UTS** (`CLONE_NEWUTS`): own hostname. `sethostname` inside changes nothing on the host.
- **PID** (`CLONE_NEWPID`): the child is PID 1 in a new process-ID space. It can't see or signal host processes.
  The host still sees it under its normal PID.
- **Mount** (`CLONE_NEWNS`, the oldest namespace, hence the odd name): own copy of the mount table. Everything we
  mount or unmount in `rootfs_linux.go` stays inside.
- **IPC** (`CLONE_NEWIPC`): own System V shared memory, semaphores and message queues. Without it, a container could
  attach to a host database's shared memory segment.

Network comes in chapter 4. A brand-new network namespace has only a loopback device, and it starts out down, so it
isn't useful until we wire up a veth pair.

### The root filesystem switch, step by step (`rootfs_linux.go`)

1. **`mount --make-rprivate /`.** On systemd machines `/` is a *shared* mount, so mount events propagate between
   namespaces. If we skipped this, unmounting the old root later could propagate back to the host. This is one of the
   classic container bugs.
2. **Bind-mount the rootfs onto itself.** `pivot_root` needs the new root to be a mount point, and a plain directory
   isn't one.
3. **`pivot_root(".", ".")`.** This makes the rootfs the root of the mount namespace and stacks the old root on top
   of it. We step into the old root (through an fd we opened earlier) and unmount it with `MNT_DETACH`. After that,
   the host's filesystem is simply not in our mount table anymore.
4. **Mount `/proc`.** procfs shows the processes of the PID namespace it was mounted from. Mounted fresh inside the
   container, `ps` shows only the container's processes.

**Why not `chroot`?** `chroot` only changes how one process resolves `/`. The old root stays mounted and reachable,
and a root process can break out with a second `chroot` and enough `..`. `pivot_root` changes the root of the whole
mount namespace, and once the old root is unmounted, there's nothing to escape to. (User namespaces and capabilities
in chapter 6 close the remaining doors.)

### PID 1 is special

Once `init` calls `execve`, your command is PID 1 in its namespace, and the kernel treats PID 1 differently:

- **Signals.** A signal sent to PID 1 from inside its own namespace is dropped unless the process installed a handler
  for it. That includes SIGKILL, and a process signalling itself. The integration test
  `PID 1 ignores signals it has no handler for` proves it: `kill -KILL $$; echo survived` prints `survived`.
  Signals from the *parent* namespace still work, which is why `docker stop` can fall back to SIGKILL.
- **Zombies.** PID 1 adopts every orphaned process in the namespace and has to `wait()` for them. A shell does this.
  Most applications don't, so their orphans pile up as zombies. That's the reason `tini` and `docker run --init`
  exist. hull will grow an optional tiny init later.

The parent side (`forwardSignals` in `run_linux.go`) forwards SIGTERM, SIGHUP, SIGQUIT, SIGUSR1 and SIGUSR2 to the
container, so stopping hull stops the container. It *ignores* SIGINT: Ctrl-C already reaches the container directly,
because the kernel sends it to the whole foreground process group, and the container's process is in that group.

### Exit codes

`hull` exits with the container's exit code, using shell conventions: the command's status, `128 + N` if signal N
killed it, `127` if the command wasn't found, `126` if it was found but couldn't be executed. That's what
`docker run` does too, and it's what CI scripts depend on.

### See it yourself

```bash
make build rootfs                     # needs busybox-static: sudo apt-get install busybox-static
sudo ./bin/hull run --hostname box ./rootfs /bin/sh
```

Inside the container:

```sh
hostname                  # box
echo $$                   # 1
ps                        # only sh and ps
cat /proc/self/mountinfo  # just / and /proc
ls /                      # bin etc proc root tmp: the rootfs, not your host
```

In a second terminal on the host:

```bash
hostname                                   # unchanged
ps -ef | grep 'hull init'                  # nothing: init became sh
pgrep -f '/bin/sh' | xargs -I{} ls -l /proc/{}/ns/   # compare namespace IDs with: ls -l /proc/self/ns/
sudo nsenter --target <pid of sh> --uts hostname     # box: enter the container's UTS namespace from the host
```

Run the tests: `make test` (no root) and `make integration` (root, needs `make rootfs` first).

### Questions you should be able to answer

1. **What is a container, in kernel terms?** A process (or process tree) with its own namespaces, a different root
   filesystem, cgroup limits and reduced privileges. The kernel has no "container" object.
2. **Why does hull re-exec itself instead of forking?** A Go process is multi-threaded from the start, and namespace
   syscalls apply to one thread or to future children. Re-executing gives a clean, single-purpose process that starts
   inside the namespaces. runc uses a C constructor (`nsexec`) for the same reason.
3. **pivot_root vs chroot?** chroot changes one process's view of `/` and is escapable by root. pivot_root swaps the
   root mount of the mount namespace, and the old root can then be unmounted entirely.
4. **Why make mounts private first?** With shared propagation, mount and unmount events in the container's namespace
   can propagate to the host.
5. **Why does `docker stop` sometimes take 10 seconds?** The app is PID 1 and has no SIGTERM handler, so the kernel
   drops the signal. Docker waits out its timeout and sends SIGKILL from the parent namespace.
6. **Why is the config sent over a pipe?** Arguments and environment variables are visible in `/proc` and inherited
   by the user's command. A pipe on fd 3 is private and is closed before exec.
7. **What does the container still share with the host after chapter 1?** The network, the user IDs (root inside is
   root outside), all host devices (no `/dev` yet), and unlimited CPU and memory. Chapters 2 to 6 fix each of these.

### Next

Chapter 2: a minimal `/dev`, a real Alpine rootfs, and a few more integration tests.

---

## Chapter 2: a minimal /dev and a real distribution

**Files:** `internal/container/dev_linux.go`, the new step 3 in `rootfs_linux.go`, `scripts/alpine-rootfs.sh`,
`.github/workflows/ci.yml`

### The problem

At the end of chapter 1, `/dev` inside the container was whatever directory the rootfs shipped. The busybox rootfs
has none, so the first `cmd > /dev/null` in any script failed. Programs also expect `/dev/urandom` for randomness,
`/dev/pts` for terminals and `/dev/shm` for shared memory.

The lazy fix would be to bind-mount the host's `/dev` into the container. Never do that: it contains the host's
disks (`/dev/sda`, `/dev/nvme0n1`), `/dev/mem`, `/dev/kmsg` and every GPU. A root process with the host's disk
devices can read or rewrite the host's filesystem directly, and no namespace helps.

### What hull builds instead (`setupDev`)

```text
/dev                  tmpfs (mode 755, nosuid)
├── null zero full    bind mounts of the host's nodes
├── random urandom
├── tty
├── pts/              devpts, newinstance: the container's own pseudo-terminals
├── shm/              tmpfs: POSIX shared memory
├── mqueue/           mqueue: POSIX message queues of the container's IPC namespace
└── fd stdin stdout stderr ptmx    symlinks
```

That's the same set of devices Docker and runc give every container. Each one has a job:

| Device | What it's for |
|---|---|
| `null` | discards writes, reads as empty. Every shell script uses it. |
| `zero` | endless zero bytes: `dd if=/dev/zero` to make files, or `mmap` for zeroed memory |
| `full` | every write fails with ENOSPC. It exists to test what programs do when the disk fills up. |
| `random`, `urandom` | the kernel's random number generator. TLS libraries need it. |
| `tty` | "my controlling terminal", whatever it is. `ssh` and `sudo` open it to prompt for passwords. |

### Decisions worth understanding

**A tmpfs on /dev.** Everything we create lives in memory. Nothing is written into the rootfs directory on disk, and
whatever the rootfs shipped in its own `/dev` is hidden underneath. The integration test
`nothing leaks into the rootfs on disk` checks this.

**Bind mounts instead of mknod.** You can create a device node with `mknod(2)` if you know its major and minor
numbers (`/dev/null` is 1,3). That needs CAP_MKNOD, and inside a user namespace the kernel refuses it outright,
because a device node created there would let an unprivileged user reach real hardware. A bind mount of the host's
`/dev/null` *is* the same device and works in both cases, which matters for rootless mode in chapter 6. runc does
both: mknod when it can, bind mounts when it's in a user namespace.

**devpts with `newinstance`.** Without it, the container would share the host's set of pseudo-terminals, and
`/dev/pts/0` might be your SSH session. A root process that can open your terminal can inject keystrokes into it.
`newinstance` gives the container an empty, private pty namespace. `ptmxmode=0666` makes its `ptmx` usable, and the
`/dev/ptmx` symlink points to it. The test `own pseudo-terminal instance` checks that `/dev/pts` holds only `ptmx`.

**Why /dev is built before pivot_root.** We copy device nodes *from* the host's `/dev`. After `pivot_root` and the
unmount of the old root, the host's `/dev` is gone from our mount table, so it has to happen before.

**mqueue is where the IPC namespace becomes visible.** Chapter 1 created an IPC namespace, but nothing showed it.
An mqueue filesystem lists the message queues of the IPC namespace it was mounted from, so this mount shows the
container's own (empty) set.

### What /dev doesn't protect against yet

A root process in the container still has CAP_MKNOD, so it could run `mknod /tmp/disk b 8 0` and open the host's
first SCSI disk through it. Two things close that door, and both are coming:

- the **device cgroup controller** (chapter 3): the kernel refuses to open any device not on an allow list, whatever
  the node's permissions say. On cgroup v2 it's an eBPF program attached to the cgroup.
- **dropping capabilities** (chapter 6): without CAP_MKNOD, mknod fails.

That layering, a filesystem view *and* a kernel-enforced rule, is how real runtimes work. Namespaces decide what a
process can *see*. cgroups and capabilities decide what it can *do*.

### A real distribution: Alpine

`make rootfs-alpine` runs `scripts/alpine-rootfs.sh`. It downloads the official Alpine minirootfs (about 4 MB, the
same files the `alpine` image on Docker Hub is built from), checks its SHA-256 and unpacks it.

Be precise about what that checksum proves. The `.sha256` file comes from the same server as the tarball, so it
catches a corrupt or truncated download, not a compromised mirror: an attacker who can replace the tarball can
replace the checksum too. To defend against that, pin the hash in your own repo (`ALPINE_SHA256=...`) or verify the
`.asc` signature against Alpine's published signing key. This is the same trust question as `docker pull` by tag
versus by digest.

The new test `a real distribution runs` runs `apk --version` inside an Alpine container. `apk` is dynamically linked,
so the test also proves that the dynamic loader (`/lib/ld-musl-x86_64.so.1`) and its libraries are found inside the
new root, not on the host.

### CI now tests two root filesystems

The integration job is a matrix: `integration (busybox)` and `integration (alpine)`, with `fail-fast: false` so one
failing doesn't cancel the other. The lint job also runs `shellcheck` on the scripts. All three jobs run on every
push.

### See it yourself

```bash
make build rootfs-alpine
sudo ./bin/hull run --hostname alpine ./rootfs /bin/sh
```

Inside:

```sh
cat /etc/os-release        # Alpine Linux v3.25
ls -l /dev                 # the minimal set, nothing else
ls /dev/pts                # only ptmx: none of your host's terminals
echo hi > /dev/full        # "No space left on device"
mount | grep /dev          # tmpfs, devpts, shm, mqueue and the bind mounts
ls /dev/sda /dev/nvme0n1   # No such file or directory
```

### Questions you should be able to answer

1. **Why not bind-mount the host's /dev into a container?** It holds the host's disks, `/dev/mem`, `/dev/kmsg` and
   GPUs. A root process with access to the raw disk can rewrite the host's filesystem, whatever the namespaces say.
2. **Bind mount or mknod for device nodes, and why does it matter for rootless containers?** mknod needs CAP_MKNOD
   and is refused inside a user namespace. A bind mount of the host's node works in both cases.
3. **What is /dev/full for?** Testing how programs handle a full disk: every write fails with ENOSPC.
4. **What does devpts `newinstance` protect against?** Sharing the host's pseudo-terminals. Without it, a container
   could open a host terminal like `/dev/pts/0` and inject input into it.
5. **A root process in the container runs `mknod /tmp/sda b 8 0`. What stops it from reading the host's disk?**
   With hull today, nothing. In Docker, two things do: the device cgroup allow list, and CAP_MKNOD being dropped.
   (Chapters 3 and 6.)
6. **You verify a download against a .sha256 file from the same server. What does that protect against?**
   Corruption, not tampering. For tampering you need a hash or signature that comes from somewhere the attacker
   doesn't control.

### Next

Chapter 3: cgroups v2. Limits for memory, CPU and the number of processes, and what the OOM killer does inside a
container.
