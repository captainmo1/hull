# hull walkthrough

This is the companion to the code: one chapter per stage of the build. Each chapter says what was built, why it works
that way, how to see it working with your own eyes, and the questions an interviewer could ask you about it.

Read the chapter, then read the files it points to. The comments in the code are written to be read in that order.

- [Chapter 1: a process in its own namespaces](#chapter-1-a-process-in-its-own-namespaces)
- [Chapter 2: a minimal /dev and a real distribution](#chapter-2-a-minimal-dev-and-a-real-distribution)
- [Chapter 3: resource limits with cgroups v2](#chapter-3-resource-limits-with-cgroups-v2)
- [Chapter 4: networking from scratch](#chapter-4-networking-from-scratch)
- [Chapter 5: images, layers and overlayfs](#chapter-5-images-layers-and-overlayfs)
- [Chapter 6: hull pull, talking to a registry](#chapter-6-hull-pull-talking-to-a-registry)
- [Chapter 7: hardening](#chapter-7-hardening)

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
in chapters 7 and 8 close the remaining doors.)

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
`/dev/null` *is* the same device and works in both cases, which matters for rootless mode in chapter 8. runc does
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
first SCSI disk through it. Two things can close that door:

- the **device cgroup controller** (chapter 8): the kernel refuses to open any device not on an allow list, whatever
  the node's permissions say. On cgroup v2 it's an eBPF program attached to the cgroup.
- **dropping CAP_MKNOD** (chapter 7): then mknod fails.

Docker, interestingly, keeps CAP_MKNOD and relies on the device cgroup alone. hull drops CAP_MKNOD until it has its
own device filter.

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
   With hull as of this chapter, nothing. In Docker, the device cgroup allow list: the container can create the
   node (Docker keeps CAP_MKNOD) but the kernel won't let it open it. Since chapter 7, hull drops CAP_MKNOD, so the
   mknod itself fails, and chapter 8 adds the device filter.
6. **You verify a download against a .sha256 file from the same server. What does that protect against?**
   Corruption, not tampering. For tampering you need a hash or signature that comes from somewhere the attacker
   doesn't control.

### Next

Chapter 3: cgroups v2. Limits for memory, CPU and the number of processes, and what the OOM killer does inside a
container.

---

## Chapter 3: resource limits with cgroups v2

**Files:** `internal/cgroups/resources.go` → `internal/cgroups/cgroups_linux.go` → `createCgroup` and `report` in
`internal/container/run_linux.go` → `internal/container/integration_cgroups_test.go`

### Namespaces limit what you see, cgroups limit what you use

After chapter 2, a container sees only its own processes, mounts and devices, but it can still use all the host's
memory, every CPU, and as many processes as it likes. One `:(){ :|:& };:` fork bomb inside it would take the whole
machine down. Control groups (cgroups) are the kernel feature that fixes that.

### cgroup v2 is a filesystem

```text
/sys/fs/cgroup/                    the root cgroup (cgroup2fs)
├── cgroup.controllers             "cpuset cpu io memory hugetlb pids rdma misc": what the kernel offers
├── cgroup.subtree_control         "+cpu +memory +pids": what children of the root may use
├── system.slice/                  systemd's cgroups for services
└── hull/                          created by hull, never holds a process itself
    ├── cgroup.subtree_control     "+cpu +memory +pids"
    └── 3f9c2a1b7d0e/              one container (--name, or a random name)
        ├── cgroup.procs           the PIDs in it
        ├── memory.max             268435456
        ├── memory.swap.max        0
        ├── cpu.max                50000 100000
        ├── pids.max               64
        ├── cpu.stat               usage_usec, nr_throttled, throttled_usec ...
        ├── memory.events          ... oom_kill 1
        └── memory.peak            highest memory use so far
```

Every directory is a cgroup. `mkdir` creates one, complete with its interface files, `rmdir` deletes it, and you
configure it by writing plain text into files. There's no special syscall and no library. That's the whole of
`cgroups_linux.go`: `os.Mkdir`, `os.WriteFile`, `os.ReadFile`.

**v1 versus v2.** cgroup v1 had a separate hierarchy per controller (`/sys/fs/cgroup/memory/...`,
`/sys/fs/cgroup/cpu/...`), so one process could sit in different places in each, which made consistent limits hard.
v2 has one tree, and each process is in exactly one cgroup. Current distributions boot with v2, and so do GitHub's
runners. Some machines and sandboxes still use v1, so hull refuses limits there, and the limit tests are written to
run in CI (see below).

### Two rules that explain the code

1. **A controller only works in a cgroup if its parent enabled it for its children**, by writing `+memory` into
   the parent's `cgroup.subtree_control`. So `Create` enables the controllers in the root (for `hull/`) and in
   `hull/` (for the container).
2. **No internal processes.** A cgroup that hands controllers down to children can't have processes of its own.
   That's why `hull/` stays empty and every container gets a child cgroup.

### The limits, file by file

| Flag | File | Value | What the kernel does |
|---|---|---|---|
| `--memory 256m` | `memory.max` | `268435456` | Over the limit, the kernel reclaims memory (page cache first), and if that fails, the OOM killer picks a process *in this cgroup*. |
| (with `--memory`) | `memory.swap.max` | `0` | No swap, so `memory.max` is the real ceiling and a container can't make the host thrash. |
| `--cpus 0.5` | `cpu.max` | `50000 100000` | At most 50 ms of CPU time in every 100 ms period. Once the quota is spent, every thread in the cgroup waits for the next period. |
| `--pids 64` | `pids.max` | `64` | `fork()` and `clone()` fail with EAGAIN once there are 64 *tasks*. Tasks include threads. |

Two details are worth knowing for interviews:

- **CPU limits throttle, they don't slow down evenly.** With `--cpus 0.5`, a request that needs 80 ms of CPU runs
  for 50 ms, then the whole cgroup is frozen for the rest of the 100 ms period, then it finishes. Average throughput
  is fine, and tail latency gets worse. `cpu.stat` counts it in `nr_throttled` and `throttled_usec`. That's why many
  Kubernetes teams set CPU *requests* (which become `cpu.weight`, a relative share) and skip CPU *limits*.
- **`pids.max` counts threads.** hull's init is a Go program and runs inside the cgroup until it execs your command.
  The Go runtime starts several threads at once, so a limit of 3 would kill hull before your command ever ran. That's
  why `--pids` has a minimum of 16. Any runtime whose init runs inside the cgroup has to allow for this.

### Starting the container inside the cgroup: CLONE_INTO_CGROUP

The classic way to put a process in a cgroup is to write its PID into `cgroup.procs`. If you do that after starting
it, there's a window where the process runs without limits. A fork bomb only needs microseconds.

hull uses `CLONE_INTO_CGROUP` (Linux 5.7+) instead. In Go, that's two fields:

```go
cmd.SysProcAttr.UseCgroupFD = true
cmd.SysProcAttr.CgroupFD = int(fd.Fd()) // an open fd of /sys/fs/cgroup/hull/<name>
```

The kernel then creates the child directly in the cgroup. There is no moment where it's outside.

(hull would actually be safe with the old approach too: its init blocks reading the config pipe before it runs
anything of yours. If you mention that in an interview, you've shown you understand the race, not just the fix.)

### Exit code 137 and the OOM killer

When the OOM killer stops a process, it sends SIGKILL, so the shell reports `128 + 9 = 137`. On its own, 137 is
ambiguous: someone could have run `kill -9`. The cgroup knows the difference: `memory.events` has an `oom_kill`
counter. After the container exits, `report` reads it and says so:

```text
$ sudo ./bin/hull run --memory 32m ./rootfs /bin/sh -c 'head -c 64m /dev/zero | tail > /dev/null'
hull: the OOM killer stopped 2 process(es): the container hit its memory limit of 32.0MiB
$ echo $?
137
```

(That output is from the CI run on GitHub.) Kubernetes does the same thing: when a container is OOM-killed, the pod
status says `OOMKilled`, based on the same kernel signal.

### Cleaning up

`Destroy` runs when the container exits:

1. When a PID namespace's init (your command) exits, the kernel kills everything else in that namespace. So
   normally the cgroup is already emptying.
2. `cgroup.kill` (Linux 5.14+) sends SIGKILL to everything left, including any process that somehow left the PID
   namespace but not the cgroup.
3. `rmdir` fails with EBUSY until the last process is really gone, so `Destroy` retries for up to 2 seconds.

A runtime that skips this leaks empty cgroups on every run. The test `limits are written and the cgroup is removed`
checks the directory is gone after exit.

### How it's tested without cgroup v2 here

- **Unit tests** (`internal/cgroups/cgroups_test.go`) run `Create` against a fake cgroup root: a temp directory with
  a `cgroup.controllers` file. They check the files written, the controllers enabled at each level, and the errors,
  with no root and no cgroup v2.
- **Integration tests** (`integration_cgroups_test.go`) skip unless `/sys/fs/cgroup` is cgroup2fs, so they run on
  GitHub's runners. They check the real kernel behaviour: an OOM kill, a fork bomb stopped by `--pids`
  ("can't fork: Resource temporarily unavailable"), and `--cpus 0.5` giving **1.03 s** of CPU time over 2 s of
  spinning, measured from `cpu.stat`.
- On a cgroup v1 machine, `hull run --memory ...` fails with a clear error instead of pretending to apply a limit.

### Not done yet: the device controller

Chapter 2 ended with the open `mknod` hole. On cgroup v1 the device controller was a file (`devices.allow`). On v2
it's an eBPF program of type `BPF_PROG_TYPE_CGROUP_DEVICE` attached to the cgroup, which allows or denies each
device open. That needs a small eBPF program and a loader, so it moves to chapter 8.

### See it yourself

You need a machine with cgroup v2: `stat -fc %T /sys/fs/cgroup` should print `cgroup2fs`.

```bash
make build rootfs

# OOM kill
sudo ./bin/hull run --memory 32m ./rootfs /bin/sh -c 'head -c 64m /dev/zero | tail > /dev/null'; echo "exit $?"

# fork bomb against --pids
sudo ./bin/hull run --pids 16 ./rootfs /bin/sh -c 'while :; do sleep 60 & done'

# half a CPU, then look at the numbers
sudo ./bin/hull run --cpus 0.5 --stats ./rootfs /bin/sh -c "timeout 2 sh -c 'while :; do :; done'"

# watch a running container's cgroup from the host
sudo ./bin/hull run --name demo --memory 64m ./rootfs /bin/sleep 30 &
cat /sys/fs/cgroup/hull/demo/cgroup.procs /sys/fs/cgroup/hull/demo/memory.current
systemd-cgls /hull
```

### Questions you should be able to answer

1. **What's the difference between cgroup v1 and v2?** v1 has a separate hierarchy per controller, so a process can
   be in different places in each. v2 has one tree, each process is in exactly one cgroup, and controllers are
   enabled per subtree.
2. **What is the "no internal processes" rule?** A cgroup that enables controllers for its children can't contain
   processes itself. That's why runtimes use a parent cgroup (`hull/`, `system.slice/`) plus one child per container.
3. **A container exits with code 137. What happened, and how do you confirm it?** SIGKILL. To confirm an OOM kill,
   check `memory.events` (`oom_kill`) in its cgroup, `dmesg` for the kernel's OOM report, or `OOMKilled` in
   `kubectl describe pod`.
4. **An app has a CPU limit of 0.5 and its p99 latency is bad, but average CPU is under 50%. Why?** CFS bandwidth
   throttling: bursts use up the 50 ms quota early in each 100 ms period, and then the whole cgroup waits. Look at
   `nr_throttled` and `throttled_usec` in `cpu.stat`.
5. **How do Kubernetes resources map to these files?** `limits.memory` → `memory.max`, `limits.cpu` → `cpu.max`,
   `requests.cpu` → `cpu.weight`. Memory requests are used for scheduling and eviction, not written as a hard limit.
6. **Why start the process with CLONE_INTO_CGROUP instead of writing its PID to cgroup.procs?** Writing the PID
   after start leaves a window where the process runs unlimited. CLONE_INTO_CGROUP creates it inside the cgroup.
7. **Why does hull refuse `--pids 3`?** `pids.max` counts threads, and hull's Go init needs several before it execs
   your command.
8. **Why set `memory.swap.max` to 0?** So the memory limit is real. With swap, a container over its limit swaps
   instead of being stopped, and that can slow down the whole host.

### Next

Chapter 4: networking. A network namespace, a veth pair, a bridge and NAT, so the container can reach the internet
without seeing the host's interfaces.

---

## Chapter 4: networking from scratch

**Files:** `internal/netlink/netlink_linux.go` → `internal/network/network_linux.go`, `ipam.go`, `etc.go` →
`allocateAddress` and the two networking parts of `Run` in `internal/container/run_linux.go` → `configureNetwork` in
`init_linux.go` → `bindEtcFiles` and `safeMountTarget` in `rootfs_linux.go`

### Where we were

Chapters 1 to 3 never created a network namespace, so every container shared the host's network: same interfaces,
same ports, same firewall. A container could bind to port 22 on the host, or talk to anything the host could.
Now every container gets its own network namespace unless you ask for the host's:

| `--net` | Network namespace | What the container sees |
|---|---|---|
| `none` (default) | its own | only `lo`, brought up |
| `bridge` | its own | `lo` and `eth0` with an address on 10.77.0.0/24, a default route, DNS, internet through NAT |
| `host` | the host's | every host interface. Fast and simple, with no isolation at all. |

### The bridge network

```text
 container A (netns)        container B (netns)
   eth0 10.77.0.2             eth0 10.77.0.3
      │  veth pair               │  veth pair
   hv3f9c2a1b (host end)      hv7d0e4c11 (host end)
      └────────────┬─────────────┘
            hull0 bridge 10.77.0.1/24          ← every container's default gateway
                   │
          host routing (ip_forward=1)
                   │
        iptables nat POSTROUTING MASQUERADE    ← rewrite the source to the host's address
                   │
             host eth0 ──── internet
```

- A **veth pair** is a virtual cable: two interfaces, and whatever goes in one comes out the other. One end stays on
  the host, and the other is the container's `eth0`.
- A **bridge** is a virtual switch. Plugging every host end into `hull0` lets containers reach each other, and
  giving `hull0` an address (10.77.0.1) makes the host reachable from them as their gateway.
- **IP forwarding** lets the host route packets from `hull0` out of its real interface. It's off by default on most
  machines. Writing `1` to `/proc/sys/net/ipv4/ip_forward` changes it host-wide until reboot, as Docker does.
- **MASQUERADE** (source NAT) rewrites packets leaving the host so they come from the host's own address. The internet
  answers the host, and conntrack, the kernel's connection tracking, maps each reply back to the right container.

This is Docker's default `bridge` network (`docker0`, 172.17.0.0/16) on a smaller scale. hull uses 10.77.0.0/24,
which clashes with neither Docker nor Podman (10.88.0.0/16).

### The order of events is the interesting part

```text
parent (host netns)                                 child: hull init (new netns, blocked on the pipe)
1. EnsureBridge: hull0, ip_forward, iptables
2. IPAM: reserve 10.77.0.2
3. write /run/hull/<name>/{hosts,hostname,resolv.conf}
4. start the child with CLONE_NEWNET ─────────────► exists, has only `lo` (down), waits for its config
5. AttachVeth: create the pair, host end on hull0,
   and the other end created *as eth0* directly
   inside the child's netns (IFLA_NET_NS_PID)
6. send the config (address, gateway) ────────────► 7. lo up, 10.77.0.2/24 on eth0, eth0 up,
                                                        default via 10.77.0.1
                                                     8. bind-mount the /etc files, pivot_root, exec
9. wait; on exit: delete the veth, release
   the address, remove /run/hull/<name>
```

Step 5 needs the container's network namespace to exist, so it must come after `Start`. Step 7 needs `eth0` to
exist, so it must come after step 5. The config pipe from chapter 1 is what makes that work: init can't do anything
until the parent sends the config, so the parent finishes its half first. runc and CNI follow the same pattern: the
runtime creates the namespace, a CNI plugin wires it up, and only then does the container's process start.

### netlink, from scratch (`internal/netlink`)

`ip link add`, `ip addr add` and `ip route add` don't do anything magic: they send messages to the kernel over a
netlink socket (`socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)`). hull speaks that protocol directly. Every message
looks like this:

```text
┌ nlmsghdr (16 bytes) ─────────────┐┌ ifinfomsg (16 bytes) ┐┌ attributes ──────────────────────────────┐
 length │ type=RTM_NEWLINK │ flags │  family │ index │ flags  │ len│IFLA_IFNAME│"hv3f9c2a1b\0"│pad ...
         flags = REQUEST|ACK|CREATE|EXCL                        len│IFLA_LINKINFO│ nested attributes ...
```

Attributes are type-length-value records padded to 4 bytes, and they can nest. Creating a veth pair is the
deepest case:

```text
IFLA_IFNAME   "hv3f9c2a1b"
IFLA_LINKINFO
  IFLA_INFO_KIND  "veth"
  IFLA_INFO_DATA
    VETH_INFO_PEER  [ifinfomsg] + IFLA_IFNAME "eth0" + IFLA_NET_NS_PID <child's pid>
```

With `NLM_F_ACK` set, the kernel always answers with an `NLMSG_ERROR` message whose first four bytes are 0 for
success or a negative errno (`-EEXIST` when the bridge already exists, which `EnsureBridge` treats as fine).

| hull | the `ip` command it replaces |
|---|---|
| `AddBridge("hull0")` | `ip link add hull0 type bridge` |
| `AddVethPair(host, "eth0", pid)` | `ip link add HOST type veth peer name eth0 netns PID` |
| `SetMaster(host, "hull0")` | `ip link set HOST master hull0` |
| `SetUp(name)` | `ip link set NAME up` |
| `AddAddr("eth0", 10.77.0.2/24)` | `ip addr add 10.77.0.2/24 dev eth0` |
| `AddDefaultRoute("eth0", 10.77.0.1)` | `ip route add default via 10.77.0.1 dev eth0` |
| `DeleteLink(name)` | `ip link del NAME` |

Production code uses `github.com/vishvananda/netlink`, which covers the whole API (runc, CNI plugins and Docker all
use it). hull needs only these few operations, and writing them yourself is the best way to learn what that library
does.

One detail that bites people: **a netlink socket belongs to the network namespace of the thread that created it.**
The parent's socket talks to the host's namespace, and init's socket, opened inside the container, talks to the
container's. That's also how the tests work (see below).

### A new network namespace is darker than you'd think

It contains exactly one interface, `lo`, and **it's down**. Even `ping 127.0.0.1` fails until something brings it
up, and plenty of programs connect to localhost. That's why `ConfigureContainer` brings `lo` up even with
`--net none`, and why the first network test checks exactly that.

### IPAM: who gets which address (`ipam.go`)

Each allocated address is a file, `/run/hull/ipam/10.77.0.2`, holding the container's name, created with `O_EXCL`.
The kernel guarantees that only one process can create a given file, so two containers starting at the same moment
can't get the same address, with no lock and no daemon. `TestIPAMConcurrent` starts 20 allocations at once to check
it. The CNI `host-local` IPAM plugin, which many Kubernetes clusters use, works the same way (in
`/var/lib/cni/networks/<network>/`).

The weakness is also the same: if hull is killed with SIGKILL, it can't release the address. Because `/run` is a
tmpfs, a reboot clears it.

### NAT, and why Docker can break other bridges

`EnsureBridge` makes sure three iptables rules exist, checking with `iptables -C` first so it can run before every
container:

```bash
iptables -t nat    -A POSTROUTING -s 10.77.0.0/24 ! -o hull0 -j MASQUERADE
iptables -t filter -I FORWARD 1 -i hull0 -j ACCEPT
iptables -t filter -I FORWARD 1 -o hull0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

The FORWARD rules are there because of Docker. When Docker starts, it sets the FORWARD chain's default policy to
DROP. On a machine with Docker installed, like GitHub's runners, every other bridge stops forwarding traffic, and
"my containers have no internet" is a very common support question. Putting hull's rules first fixes it for hull0.

hull runs the `iptables` command instead of using a library, which is what Docker has done for years. The modern
replacement is nftables, which Docker and Podman are moving to.

### DNS: the 127.0.0.53 trap (`etc.go`)

On Ubuntu and other systemd-resolved machines, `/etc/resolv.conf` says `nameserver 127.0.0.53`, a stub resolver on
the host's loopback. Copy that into a container and DNS fails: inside the container's network namespace, 127.0.0.53
is the *container's* loopback, and nothing is listening there. `ResolvConf` handles it like Docker does:

1. use the host's file, without its loopback nameservers, if any other nameserver is left
2. otherwise use `/run/systemd/resolve/resolv.conf`, where systemd-resolved lists the real upstream servers
3. otherwise fall back to 8.8.8.8 and 8.8.4.4

On GitHub's runners, step 2 is what happens, and the CI test `bridge: the internet, through NAT` resolves
`example.com` and fetches it.

### /etc/hosts, /etc/hostname, /etc/resolv.conf

hull writes its own copies into `/run/hull/<name>/` and bind-mounts them over the rootfs's files, the way Docker
does. The rootfs isn't edited, apart from empty placeholder files created as mount points when they're missing, and
every container gets its own hostname and address in `/etc/hosts`. Creating `/run/hull/<name>` with `Mkdir` (not
`MkdirAll`) also makes container names unique, cgroup or not.

### A real security bug class: mounting over symlinks

The bind mounts happen *before* `pivot_root`, so paths are resolved against the host's filesystem. Imagine an image
whose `/etc/resolv.conf` is a symlink to `/etc/shadow`. A naive runtime follows the symlink and bind-mounts the
container's resolv.conf over the **host's** `/etc/shadow`. Runtimes have shipped this kind of bug: runc's
CVE-2021-30465 was a race that used symlinks to make a mount land outside the rootfs. runc now resolves such paths
with its `securejoin` library, which follows symlinks but never lets them leave the rootfs.

`safeMountTarget` is stricter: it walks the path one component at a time with `Lstat` and refuses any symlink on
the way. `TestSafeMountTarget` checks both a symlinked file and a symlinked `/etc` directory.

### How it's tested

- **netlink, against the real kernel, safely.** `TestBridgeVethAddrRoute` locks its goroutine to an OS thread,
  calls `unshare(CLONE_NEWNET)` on that thread only, and creates a bridge, a veth pair, addresses and a route there.
  When the goroutine ends, Go throws the thread away, and the namespace with everything in it disappears. The host's
  network is never touched. `TestEnsureBridge` does the same, including the sysctl and the iptables rules (commands
  started from that thread inherit its namespace).
- **Integration tests** (`integration_net_test.go`) start real containers in all three modes. They serve HTTP from
  one container and fetch it from the host and from a second container, check that a duplicate `--ip` is refused,
  that the address, veth and run directory are cleaned up, that the NAT rule exists once, and, in CI, that a
  container reaches the internet.
- **A real debugging story.** The first CI run failed on Alpine only: the host and a second container both got empty
  responses from the web container. The cause wasn't networking. Alpine's busybox doesn't include `httpd`; Alpine
  moved it to a separate `busybox-extras` package, so the server never started. The test now skips when the rootfs
  has no `httpd`, the busybox job still covers it, and the web container's output is logged on failure so the next
  surprise is quicker to read.

### Not done yet

- **Port publishing** (`-p 8080:80`): a DNAT rule in `PREROUTING` (and in `OUTPUT` for connections from the host
  itself), plus a FORWARD accept. A good exercise.
- **IPv6**, **user-defined networks**, and removing `hull0` when no container uses it.
- **Rootless networking**: without root you can't create a veth on the host. Rootless Podman uses user-mode
  networking (slirp4netns or pasta) for this. That belongs with rootless mode in chapter 8.

### See it yourself

```bash
make build rootfs

# none: loopback only
sudo ./bin/hull run ./rootfs /bin/sh -c 'cat /proc/net/dev; ip addr'

# bridge: a web server, reached from the host
sudo ./bin/hull run --net bridge --name web --ip 10.77.0.50 ./rootfs /bin/sh -c \
  'mkdir -p /www && echo hello > /www/index.html && httpd -f -p 8080 -h /www & sleep 60' &
curl http://10.77.0.50:8080/

# while it runs, look at the plumbing from the host
ip link show master hull0           # the host ends of the veth pairs
bridge link                         # the same, from the bridge's side
ls /run/hull/ipam/ /run/hull/web/   # allocated addresses, generated /etc files
sudo iptables -t nat -S POSTROUTING
sudo conntrack -L | grep 10.77      # NAT translations, if conntrack-tools is installed

# inside: route, DNS, the internet
sudo ./bin/hull run --net bridge ./rootfs /bin/sh -c 'ip route; cat /etc/resolv.conf; wget -qO- http://example.com | head -3'
```

### Questions you should be able to answer

1. **What does a brand-new network namespace contain?** Only `lo`, and it's down: even `ping 127.0.0.1` fails until
   it's brought up.
2. **What's a veth pair, and why does a container need one?** A virtual cable between two interfaces. A network
   namespace starts with no connection to anything, so one end goes into the container as `eth0` and the other end
   stays on the host, usually on a bridge.
3. **Walk a packet from a container to the internet.** The container's default route sends it to the bridge
   (10.77.0.1). The host routes it, which needs `ip_forward=1`, out of its real interface. MASQUERADE in `nat
   POSTROUTING` rewrites the source to the host's address. conntrack remembers the mapping and rewrites the reply
   back to the container.
4. **DNS works on the host but not in a container on Ubuntu. Why?** `/etc/resolv.conf` points at systemd-resolved's
   stub on 127.0.0.53, which is the host's loopback. In the container's namespace that address is the container's
   own loopback, where nothing listens.
5. **After installing Docker, containers on another bridge lose internet access. Why?** Docker sets the FORWARD
   chain's policy to DROP. You need explicit FORWARD accept rules for the other bridge, or Docker's `DOCKER-USER`
   chain.
6. **How does an IPAM plugin avoid handing out the same address twice without a lock?** One file per address,
   created with `O_EXCL`: the kernel lets only one creator win.
7. **Why must the veth pair exist before the container configures its network, and how does hull make sure?** Init
   configures `eth0`, so it has to be there first. Init blocks reading its config pipe, and the parent creates the
   veth before sending the config.
8. **What's dangerous about bind-mounting to a path inside an untrusted image?** If the path contains a symlink, it
   can be resolved on the host and the mount can land outside the rootfs, for example over `/etc/shadow`. Resolve
   paths safely (securejoin) or refuse symlinks.
9. **How would you implement `-p 8080:80`?** A DNAT rule in `nat PREROUTING` (and `nat OUTPUT` for local
   connections) from host port 8080 to 10.77.0.X:80, plus a FORWARD accept for the translated traffic.

### Next

Chapter 5: images. Layers, overlayfs, and a writable layer per container.

---

## Chapter 5: images, layers and overlayfs

**Files:** `internal/image/unpack_linux.go` → `internal/image/store.go` → `resolveRoot` in
`internal/container/config.go` → the overlay part of `Run` → `mountOverlay` in `internal/container/rootfs_linux.go`
→ `cmdImport` and `cmdImages` in `cmd/hull/main.go`

### What an image actually is

Until now every container ran straight out of a directory, so two containers from the same rootfs wrote into the
same files. An **image** fixes that, and it's simpler than it sounds:

- a list of **layers**, each a tar archive of files added, changed or deleted compared to the layers below it
- a small JSON **config**: default command, environment, working directory (hull adds this with `hull pull`)

`FROM alpine` is the base layer. Each `RUN`, `COPY` or `ADD` in a Dockerfile adds a layer on top. Running a
container means stacking those layers and adding one more, empty and writable, that belongs to that container only.

### On disk (`internal/image/store.go`)

```text
/var/lib/hull/                       (HULL_ROOT overrides it)
├── layers/sha256/27a013a6c05d…/     one unpacked layer, never modified after import
├── images/base/test.json            {"layers": ["sha256:27a0…", …]}  bottom first
└── containers/197b226faa59/         exists only while the container runs
    ├── upper/                       the container's writes
    ├── work/                        overlayfs's scratch space
    └── merged/                      the mount point that becomes "/"
```

Layers are named by the **SHA-256 of the layer blob**, exactly as registries name them. That's called content
addressing, and it gives you two things for free:

- **Deduplication.** Two images built `FROM alpine` share the same base layer, and it's stored once. The test
  `layers are shared, not copied` imports two images that share a layer and checks only 3 layers are stored, not 4.
- **Integrity.** If the bytes change, the name changes. Next chapter, `hull pull` will check every download against
  the digest in the image manifest.

`ImportLayer` unpacks into a `tmp-` directory and renames it into place only at the end, so a half-unpacked layer
never has a real name. If something fails, the temporary directory is removed (`TestImportLayerFailureLeavesNothing`).

### overlayfs: how the layers become one filesystem

```text
             merged/  ← what the container sees as "/"
   ┌─────────────────────────────────────────────┐
   │ upper/   (read-write, this container only)  │  /note            /bin/ls (whiteout)
   ├─────────────────────────────────────────────┤
   │ layer 3  (read-only)                        │  /data (opaque)   /srv/remove (whiteout)
   │ layer 2  (read-only)                        │  /srv/keep /srv/remove /data/old1
   │ layer 1  (read-only)                        │  /bin/ls /bin/sh /etc/...
   └─────────────────────────────────────────────┘
```

```go
mount("overlay", merged, "overlay", 0,
      "lowerdir=layer3:layer2:layer1,upperdir=upper,workdir=work")
```

- **Lookups go top-down.** The first layer that has a path wins. That's why `lowerdir` lists layers **top first**,
  the reverse of image order, and why `mountOverlay` reverses the list.
- **Writes always go to `upper`.** Changing a file that lives in a lower layer triggers a **copy-up**: the whole
  file is copied into `upper` first, then changed. Appending one line to a 2 GB file in an image copies 2 GB. That's
  why databases keep their data in volumes, not in the container's layer.
- **Deleting a lower file creates a whiteout** in `upper`: a character device with device number 0/0 and the same
  name, meaning "pretend this isn't there". The file still exists in the image.
- **An opaque directory** (the `trusted.overlay.opaque=y` xattr) hides everything below it in lower layers, which is
  how a layer replaces a whole directory.

The layers are never written to, so any number of containers can share them safely. The test `writes stay in the
container` writes a file and deletes `/bin/ls` in one container, then checks a second container and the layer on
disk see neither change.

### Why the overlay is mounted inside the container

Docker mounts each container's overlay in the host's mount namespace (you can see them under
`/var/lib/docker/overlay2/*/merged`). If the daemon crashes, those mounts stay behind.

hull's init mounts the overlay *inside* the container's own mount namespace, right after making the mounts private
(step 1b in `setupRootfs`). When the container's last process exits, the namespace is destroyed and the kernel
unmounts the overlay. The parent only creates and removes the directories. If hull is killed, the worst case is a
leftover directory, which the next run with that name removes.

### Whiteouts in layer tarballs

A layer is a tar file, and tar can't contain "nothing", so OCI images mark deletions with special file names:

| In the OCI layer | Meaning | What `Unpack` creates for overlayfs |
|---|---|---|
| `srv/.wh.remove` | delete `srv/remove` | `srv/remove` as a 0/0 character device |
| `data/.wh..wh..opq` | `data` replaces the directory below | `trusted.overlay.opaque=y` on `data/` |

The test `whiteouts across layers` imports three layers. Layer 2 adds `srv/keep`, `srv/remove`, `data/old1` and
`data/old2`. Layer 3 whites out `srv/remove` and makes `data/` opaque with one new file. Inside the container,
`ls /srv` shows `keep` and `ls /data` shows `new`.

That's also the answer to a classic Dockerfile question. `RUN rm -rf /var/cache/apk` in a *later* step doesn't
shrink the image: the files are still in the earlier layer, and the later layer only adds a whiteout. You have to
delete them in the same `RUN` that created them (or use a multi-stage build).

Creating whiteouts needs root: `mknod` needs CAP_MKNOD, and `trusted.*` xattrs need CAP_SYS_ADMIN. Rootless
container tools use the `userxattr` mount option (Linux 5.11+), which tells overlayfs to read `user.overlay.*`
instead. That's for chapter 8.

### A layer is untrusted input

Anyone can publish an image, so `Unpack` treats every layer as hostile. Container tools have shipped bugs for each
of these:

| Attack | Example entries | Defence in `Unpack` | Test |
|---|---|---|---|
| Path traversal | `../../etc/cron.d/x` | `cleanName` refuses any `..` left after cleaning | `dot-dot`, `dot-dot inside a path` |
| Write through a symlink | `etc -> /etc`, then `etc/passwd` | `checkParents` refuses any symlink on the way to an entry | `write through a symlink` |
| Hard link out | `pw` hard-linked to `../../etc/passwd` | link targets go through `cleanName` and `checkParents` too | `hard link outside`, `hard link via symlink` |
| Replace a planted symlink | symlink `x -> /tmp/victim`, then file `x` | remove the old entry, then create with `O_EXCL`, which never follows symlinks | `TestUnpackLaterEntryWins` |

Symlinks themselves are extracted as they are, even absolute ones like `bin/sh -> /bin/busybox`. They're only ever
followed inside the container, after `pivot_root`, where `/` means the container's root.

Two smaller points: device nodes in a layer are skipped, since hull builds `/dev` itself (chapter 2), and
ownership is applied before the mode, because `chown` clears setuid bits.

### A bug the tests caught

The first version of `Unpack` applied each entry's ownership and mode after creating it, hard links included. A hard
link has no inode of its own, though: it's a second name for the same file. So `chmod` on the link changed the
*original*, and in the test, `bin/busybox` ended up with mode `0000` because the hard-link entry `bin/ash` had mode
0. The fix is one `continue`: hard links get no metadata of their own. Real tarballs usually repeat the original's
mode on the link entry, so this could have gone unnoticed for a long time.

### Details worth knowing

- **`/proc/self/mountinfo` shows the layer paths** (`lowerdir=/var/lib/hull/layers/...`), so a container can see
  where its layers live on the host. Docker containers can too.
- **Mount options are limited to one page (4096 bytes).** With long paths and many layers, `lowerdir` doesn't fit.
  Docker's overlay2 driver works around it with short symlinks (`/var/lib/docker/overlay2/l/ABCDEF…`). hull reports
  a clear error instead.
- **`hull run` accepts a directory or an image.** If the argument exists on disk, it's a rootfs directory, as in
  earlier chapters. Otherwise it's looked up as `name[:tag]` in the store.

### See it yourself

```bash
make build rootfs-alpine

# a rootfs tarball is a one-layer image
tar -C rootfs -czf alpine.tar.gz .
sudo ./bin/hull import alpine:local alpine.tar.gz
sudo ./bin/hull images

# a container from it
sudo ./bin/hull run --name demo alpine:local /bin/sh -c 'echo hi > /note; rm /etc/motd; sleep 30' &

# while it runs, from the host: its writes and its whiteout
sudo ls -l /var/lib/hull/containers/demo/upper /var/lib/hull/containers/demo/upper/etc
#   note          ← the new file
#   c--------- motd  0, 0   ← the whiteout
```

### Questions you should be able to answer

1. **What is a container image made of?** An ordered list of layers (tarballs of filesystem changes) and a config
   (command, environment, working directory). A manifest ties them together by digest.
2. **A container modifies one line of a large file from its image. What happens on disk?** overlayfs copies the
   whole file up into the container's upper layer, then modifies the copy. The image layer is untouched.
3. **Why doesn't `RUN rm -rf /var/cache/apk` in a later Dockerfile step make the image smaller?** The files stay in
   the earlier layer. The later layer only adds whiteouts that hide them.
4. **How are deleted files represented in an OCI layer, and in overlayfs?** OCI uses `.wh.<name>` marker files and
   `.wh..wh..opq` for opaque directories. overlayfs uses 0/0 character devices and the `trusted.overlay.opaque`
   xattr. Runtimes translate between them when unpacking.
5. **Why are layers named by a hash of their content?** Identical layers are stored and downloaded once, and any
   change or corruption is detectable because it changes the name.
6. **Name three ways a malicious layer can attack the host while it's being unpacked.** `..` path traversal, writing
   through a symlink planted by an earlier entry, and hard links to files outside the layer.
7. **Why can a hundred containers share one layer directory safely?** overlayfs never writes to lower layers. Every
   change goes to each container's own upper layer.
8. **Why does `lowerdir` list the layers in reverse order?** overlayfs gives the leftmost directory priority, and the
   top layer has to win.

### Next

Chapter 6: `hull pull`. Talking to a registry like Docker Hub over HTTP: token authentication, manifests and
indexes, picking the right platform, and checking every downloaded layer against its digest.

---

## Chapter 6: hull pull, talking to a registry

**Files:** `internal/registry/reference.go` → `client.go` → `pull.go` → `ImportLayerVerified` and `RemoveImage` in
`internal/image/store.go` → the image defaults in `NewConfig` (`internal/container/config.go`) → `cmdPull` and
`cmdRmi` in `cmd/hull/main.go`

### `docker pull` is HTTPS and JSON

There's no special protocol behind `docker pull`. A registry is an HTTPS server with a small, standardised API (the
OCI distribution spec), and a pull is a handful of GET requests. hull's registry client uses only Go's standard
library: `net/http`, `encoding/json`, `crypto/sha256`.

### From a name to a registry (`reference.go`)

| You type | Registry API host | Repository | Tag | Stored as |
|---|---|---|---|---|
| `alpine` | registry-1.docker.io | library/alpine | latest | `alpine:latest` |
| `busybox:1.37` | registry-1.docker.io | library/busybox | 1.37 | `busybox:1.37` |
| `grafana/loki:3.0` | registry-1.docker.io | grafana/loki | 3.0 | `grafana/loki:3.0` |
| `ghcr.io/owner/app:v2` | ghcr.io | owner/app | v2 | `ghcr.io/owner/app:v2` |
| `alpine@sha256:4bcf…` | registry-1.docker.io | library/alpine | (pinned by digest) | `alpine:latest` |

The rules match Docker's. If the first part of the name has a dot or a port, or is `localhost`, it's a registry
host. Otherwise the image is on Docker Hub. One-word Docker Hub names live in the `library` namespace, where the
official images are. And `docker.io` is only a name: the API lives at `registry-1.docker.io`.

### The conversation

```text
hull                                          registry-1.docker.io / auth.docker.io / CDN
 │ GET /v2/library/alpine/manifests/latest
 │     Accept: OCI index, Docker list, OCI manifest, Docker manifest
 │◄──────────── 401  WWW-Authenticate: Bearer realm="https://auth.docker.io/token",
 │                   service="registry.docker.io",scope="repository:library/alpine:pull"
 │ GET https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull
 │◄──────────── 200  {"token": "eyJ..."}                    ← anonymous, pull-only, expires in minutes
 │ GET /v2/library/alpine/manifests/latest   Authorization: Bearer eyJ...
 │◄──────────── 200  an image index: one manifest per platform
 │ GET /v2/library/alpine/manifests/sha256:<the linux/amd64 one>
 │◄──────────── 200  the image manifest: a config digest and layer digests
 │ GET /v2/library/alpine/blobs/sha256:<config>
 │◄──────────── 307  redirect to a CDN URL  ──►  200  the config JSON
 │ GET /v2/library/alpine/blobs/sha256:<layer>
 │◄──────────── 307  redirect to a CDN URL  ──►  200  the layer, gzipped tar
```

The three JSON documents, cut down to what matters:

```jsonc
// index ("manifest list"): one entry per platform
{ "mediaType": "application/vnd.oci.image.index.v1+json",
  "manifests": [
    { "digest": "sha256:1c4e…", "platform": { "os": "linux", "architecture": "amd64" } },
    { "digest": "sha256:9a1f…", "platform": { "os": "linux", "architecture": "arm64", "variant": "v8" } },
    { "digest": "sha256:77b0…", "platform": { "os": "unknown", "architecture": "unknown" } }  // an attestation
  ] }

// image manifest: what to download
{ "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "config": { "digest": "sha256:aded…", "size": 581 },
  "layers": [ { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:f18232…", "size": 3642247 } ] }

// config: how to run it
{ "architecture": "amd64", "os": "linux",
  "config": { "Env": ["PATH=/usr/local/sbin:..."], "Cmd": ["/bin/sh"], "WorkingDir": "/" },
  "rootfs": { "type": "layers", "diff_ids": ["sha256:08000c…"] } }
```

The index is why multi-architecture images "just work": an ARM Mac and an x86 server pull the same tag and get
different manifests. Entries with platform `unknown/unknown` are build attestations (provenance, SBOMs), not
runnable images, so hull skips them.

### Anonymous tokens

The token isn't a password. It's a short-lived statement from the registry's auth server that says "anonymous, may
pull `library/alpine`". The client learns where to get one from the `WWW-Authenticate` header of the first 401, so
the same code works for Docker Hub, GHCR and ECR Public. `parseChallenge` has to handle quoted values with commas
in them (`scope="repository:x:pull,push"`), so it can't just split on commas. `fetchToken` only accepts an `https`
token realm: a registry shouldn't be able to send you somewhere in plain text.

Layer requests are redirected to a CDN. Go's HTTP client follows the redirect and drops the `Authorization` header
when the host changes, so the registry token never reaches the CDN.

### A chain of digests

The most important part of a pull is what gets verified:

```text
tag "latest" ──(trusted on first use)──► manifest digest ──► config digest ──► diff IDs
                                                         └─► layer digests
```

| Link | Check | Where |
|---|---|---|
| tag → manifest | nothing to check: a tag is a movable pointer | — |
| `@sha256:` → manifest | the manifest bytes must hash to the digest you asked for | `fetchManifest` |
| index → manifest | the chosen manifest must hash to the digest in the index | `fetchManifest` |
| manifest → config | the config bytes must hash to `config.digest` | `fetchBlob` |
| manifest → layer | the compressed layer must hash to its digest | `ImportLayerVerified` |
| config → layer content | the *uncompressed* tar must hash to the config's `diff_ids` entry | `ImportLayerVerified` |

So once hull has the right manifest, every byte after that is verified. The one thing taken on trust is which
manifest the tag points to *right now*. That's why production deployments pin images by digest
(`alpine@sha256:...`): a tag can be moved to different content, a digest can't.

**Layer digest versus diff ID.** The digest is the hash of the blob as stored in the registry, usually gzipped. The
diff ID is the hash of the uncompressed tar. They differ because the same content can be compressed in different
ways. Checking both means neither the download nor the decompressor could have changed the content unnoticed.

**What a digest doesn't prove.** Digests prove integrity, not who made the image. A malicious image has a perfectly
valid digest. Proving the publisher needs signatures (Sigstore's cosign, Notary), which is a separate layer on top.

### One pass over the network stream

```text
network ──► sha256 (layer digest) ──► gunzip ──► sha256 (diff ID) ──► tar unpacker ──► layers/sha256/tmp-…/
```

Each layer goes from the HTTP response through both hashes and the unpacker in a single pass. It's never written to
disk compressed, and it's checked before the temporary directory is renamed to its digest. If either hash doesn't
match, the directory is deleted and the pull fails. Docker keeps the compressed blobs as well, because it needs them
to push images; hull doesn't push, so it doesn't.

### What `hull run` does with the config

| Image config | `hull run alpine` | `hull run alpine echo hi` |
|---|---|---|
| `Cmd: ["/bin/sh"]` | runs `/bin/sh` | runs `echo hi` (arguments replace `Cmd`) |
| `Entrypoint: ["/app"]`, `Cmd: ["--help"]` | runs `/app --help` | runs `/app echo hi` (`Entrypoint` stays) |
| `Env` | applied over hull's defaults | same; `-e KEY=VALUE` overrides one key |
| `WorkingDir` | the starting directory, created if missing | same; `-w` overrides it |
| `User` | the user to run as (from chapter 7); `-u` overrides it | same |

That's exactly `docker run`'s behaviour, and the ENTRYPOINT/CMD difference is a favourite interview question.

### `hull rmi` and garbage collection

Removing an image record is easy. Removing its layers is the interesting part, because other images may share them
and running containers may be using them. `RemoveImage` is a small **mark and sweep** collector:

1. **Mark:** every layer referenced by a remaining image, plus every layer listed in a running container's
   `containers/<name>/lowerdirs` file (written by `hull run`).
2. **Sweep:** delete the removed image's layers that weren't marked.

Deleting a layer directory under a mounted overlay is undefined behaviour, so the running-container check matters.
`TestRemoveImage` checks shared layers and layers held by a container.

### Limits

- **zstd-compressed layers** aren't supported: Go's standard library has no zstd decompressor. hull says so clearly.
- **No credentials:** anonymous pulls only, so no private repositories.
- **Docker Hub rate limits:** anonymous pulls are limited per IP address. A 429 response gets an explanation. CI runs
  the real pulls on one job only, and the second registry, Amazon ECR Public, mirrors Docker's official images
  without the same limits.
- **Failed pulls can leave layers behind:** layers that verified before a later one failed stay in the store with
  no image using them. A `hull prune` command could sweep those.

### How it's tested

- **A fake registry** (`registry_test.go`): an `httptest` TLS server that demands a token, serves an index with
  several platforms and an attestation entry, and counts requests. Because `httptest.NewTLSServer` provides a client
  that trusts its certificate, hull's production code needs no "insecure" switch.
- **Tampering:** the fake serves a different layer under a layer's digest, wrong diff IDs in the config, other
  content in answer to a digest request, zstd layers, a missing platform and an unknown tag. Each must fail with a
  clear error, and no image may be saved.
- **Reuse:** a second pull fetches the config again but no layers, and the token is fetched once per pull.
- **Real pulls in CI** (`integration_pull_test.go`): `alpine` from Docker Hub, run with its default command,
  environment and an `-e`/`-w` override, pulled again to check layer reuse, `busybox` from ECR Public, and `rmi`.
  On the first run, alpine's single 3.9 MB layer came from Docker Hub in 122 ms and busybox's 2.2 MB layer from ECR
  Public in 96 ms, both through an index where hull picked linux/amd64.
- **A note on CI itself:** the first CI run for this chapter sat in "queued" for almost four hours. GitHub Actions had
  a platform problem that evening where jobs in some personal-account repositories got no runner. Nothing was wrong
  with the code. When CI is stuck queued and the jobs have no runner assigned, check the status reports before you
  start debugging.

### See it yourself

```bash
make build
sudo ./bin/hull pull alpine
sudo ./bin/hull run alpine cat /etc/os-release
sudo ./bin/hull run -e NAME=you -w /tmp alpine /bin/sh -c 'echo hello $NAME from $(pwd)'
sudo ./bin/hull pull public.ecr.aws/docker/library/busybox
sudo ./bin/hull images
sudo ./bin/hull rmi alpine

# the same conversation by hand
TOKEN=$(curl -s "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull" | jq -r .token)
curl -s -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.oci.image.index.v1+json" \
  https://registry-1.docker.io/v2/library/alpine/manifests/latest | jq '.manifests[] | {digest, platform}'
```

### Questions you should be able to answer

1. **What happens on the network during `docker pull alpine`?** A 401 with a Bearer challenge, an anonymous token
   from the auth server, the tag's manifest (often an index), the platform's manifest, the config blob, and each
   layer blob, usually redirected to a CDN.
2. **What's the difference between a tag and a digest, and why pin by digest?** A tag is a movable pointer, and a
   digest is the hash of a specific manifest. Pinning by digest guarantees you run exactly what you tested.
3. **What's an image index (manifest list)?** A list of manifests, one per platform. It's how one tag serves amd64
   and arm64 machines.
4. **Layer digest versus diff ID?** The digest is the hash of the stored, usually compressed, blob. The diff ID is
   the hash of the uncompressed tar, listed in the image config.
5. **How does an anonymous client get a registry token?** From the `realm` in the 401's `WWW-Authenticate` header,
   passing `service` and `scope`. The token grants pull access to that repository for a few minutes.
6. **`ENTRYPOINT ["/app"]`, `CMD ["--help"]`, and `docker run img --version`: what runs?** `/app --version`.
   Arguments replace `CMD` and are appended to `ENTRYPOINT`.
7. **Does digest verification prove an image is safe?** No. It proves the bytes weren't changed after the digest was
   published. Trusting the publisher needs signatures, such as cosign.
8. **How do you garbage-collect layers safely?** Mark everything still referenced by images *and* by running
   containers, then sweep only what was unmarked. That's the same idea `docker image prune` and containerd's GC use.
9. **CI jobs fail with 429 from Docker Hub. Why, and what do you do?** Anonymous pulls are rate limited per IP, and
   CI runners share IPs. Log in, use a pull-through cache or mirror, or pull from a registry like GHCR or ECR Public.

### Next

Chapter 7: hardening. Dropping capabilities, `no_new_privs`, a seccomp filter, masked paths, and running as the
image's user.

---

## Chapter 7: hardening

**Files:** `internal/security/caps_linux.go` → `seccomp_linux.go` (+ `seccomp_amd64.go`, `seccomp_arm64.go`) →
`user.go` → `dropPrivileges` in `internal/container/init_linux.go` → `maskPaths` in
`internal/container/rootfs_linux.go`

### Root in a container was still root

Until this chapter, root inside a hull container had every one of root's powers on the host: all 41 capabilities,
every system call. Namespaces limit what a process can *see*, but the kernel is shared, and the kernel checks
privileges, not namespaces, before letting you load a module, set the clock or mount a filesystem. With
`CAP_SYS_MODULE`, a container could load a kernel module and own the host in one step.

Real runtimes stack several independent defences, so that one mistake isn't enough to escape. This chapter adds four:
capabilities, `no_new_privs`, a seccomp filter, and masked paths. It also lets containers run as a non-root user.

### What init gives up, and in what order (`dropPrivileges`)

All of this runs at the very end of init, after every mount and network setting that needed root, just before
`execve`. Each step needs a privilege that a later step takes away, so the order is forced:

| Step | Needs | Why here |
|---|---|---|
| 1. resolve the user in `/etc/passwd` | the new root | it must be the *container's* passwd, not the host's |
| 2. drop the capability bounding set | CAP_SETPCAP | must happen before the capabilities are reduced |
| 3. set groups, then GID, then UID | CAP_SETGID, CAP_SETUID | once the UID isn't 0, groups can't change |
| 4. set the remaining capability sets | — | for non-root users: none at all |
| 5. `no_new_privs` | — | nothing exec'd later can gain privileges back |
| 6. the seccomp filter | `no_new_privs` (or CAP_SYS_ADMIN) | last, because it blocks calls the steps above make |

### Capabilities

Since Linux 2.2, root's power has been split into separate capabilities: `CAP_NET_ADMIN` to configure networking,
`CAP_SYS_TIME` to set the clock, `CAP_SYS_MODULE` to load modules, and 38 more. A process has several sets of
them. Two matter most here: the **effective** set is what the kernel checks right now, and the **bounding** set is
the ceiling: nothing, not even a setuid-root program, can ever gain a capability that has left it. That's why init
drops the bounding set first.

hull keeps Docker's default set minus one:

```text
CHOWN  DAC_OVERRIDE  FOWNER  FSETID  KILL  SETGID  SETUID  SETPCAP  SETFCAP
NET_BIND_SERVICE  NET_RAW  SYS_CHROOT  AUDIT_WRITE          (Docker also keeps MKNOD)
```

As a bit mask, that's the `CapEff` line in `/proc/self/status`. Docker's famous value is `00000000a80425fb`, and
hull's is `00000000a00425fb`, the same without bit 27, `MKNOD`. `capsh --decode=a00425fb` turns it back into names.

What matters is what's missing:

- **SYS_ADMIN**, the "new root": mount, namespaces, and a long tail of privileged operations. Many container
  escapes need it.
- **SYS_MODULE** (kernel modules), **SYS_PTRACE** (attach to other processes), **NET_ADMIN** (routes and firewall
  rules), **SYS_TIME** (the clock), **SYS_BOOT** (reboot).
- **DAC_READ_SEARCH**. Docker 0.x kept it, and in 2014 the "Shocker" exploit combined it with the
  `open_by_handle_at` system call to open files on the host by guessing their file handles. Docker dropped it, and
  its seccomp profile blocks that call too. hull does both.

Why no MKNOD? As chapter 2 explained, Docker keeps `CAP_MKNOD` and relies on the device cgroup to stop the container
from *opening* the nodes it creates. hull doesn't have that filter yet (chapter 8), so it doesn't hand out MKNOD:
`mknod /tmp/sda b 8 0` now fails with "Operation not permitted".

`--cap-add NET_ADMIN` and `--cap-drop NET_RAW` adjust the set, `ALL` works with both, as in Docker, and non-root
users get no capabilities at all.

### The Go detail: capabilities belong to a thread

In Linux, capabilities, the seccomp filter and user IDs are **per thread**. A Go program runs on several OS threads,
and the scheduler moves goroutines between them. If init dropped capabilities on one thread and then called `execve`
from another, the container would start with full privileges.

So `Init` starts with `runtime.LockOSThread()`, which pins its goroutine to one thread for good, and
`dropPrivileges` uses raw system calls (`RawSyscall(SYS_CAPSET, ...)`, `SYS_SETRESUID`...) that act on that thread
only. Go's own `syscall.Setuid` changes *every* thread, which is correct for a normal program but unnecessary here:
`execve` starts the new program with the calling thread's credentials and throws all other threads away. runc does
the same, and for the same reason.

### no_new_privs

`prctl(PR_SET_NO_NEW_PRIVS, 1)` makes `execve` unable to add privileges: setuid and setgid bits and file
capabilities are ignored for this process and everything it starts. `sudo` and `su` stop working in the container,
which is the point. It's also what allows a process to install a seccomp filter without `CAP_SYS_ADMIN`.

Docker only sets it with `--security-opt no-new-privileges`. Kubernetes sets it when a pod says
`allowPrivilegeEscalation: false`. hull always sets it.

### seccomp: a filter on system calls

Capabilities decide what privileged operations succeed. seccomp decides which system calls can be made at all,
however privileged the caller. It's a second wall for the case where the first one has a hole: a kernel bug
reachable through some rarely used system call.

A seccomp filter is a small program in **classic BPF**, a tiny virtual machine the kernel runs on every system
call. It reads a `struct seccomp_data` (the call number, the architecture and the arguments) and returns a verdict:
allow, fail with an errno, or kill the process. hull builds its filter by hand in `Filter()`:

```text
  ld  [arch]               ; which ABI is this call using?
  jeq AUDIT_ARCH_X86_64, skip
  ret KILL_PROCESS         ; not ours: kill
  ld  [nr]                 ; the system call number
  jge 0x40000000 -> EPERM  ; x32 ABI numbers on amd64
  jeq clone3 -> ENOSYS
  jeq clone, 0, skip 2
  ld  [args[0]]            ; clone's flags
  jset NAMESPACE_FLAGS -> EPERM, else ALLOW
  jeq kexec_load -> EPERM  ; ...one per blocked call, about forty
  ret ALLOW
  ret ERRNO(EPERM)
  ret ERRNO(ENOSYS)
```

Three parts are subtle, and each is a classic mistake:

1. **Check the architecture first.** On x86_64, a process can also make 32-bit system calls (`int 0x80`), and
   those use *different numbers*: 32-bit `mount` isn't 165. A filter that only compares numbers can be bypassed by
   switching ABI. The same goes for x32, which reuses the 64-bit numbers with bit 30 set. hull kills other
   architectures and denies x32. (Docker instead lists the 32-bit ABIs with their own numbers, so 32-bit programs
   work in Docker and don't in hull.)
2. **clone3 returns ENOSYS.** BPF can only look at the registers, not at memory. `clone`'s flags are in a register,
   so the filter can refuse namespace flags. `clone3` passes its flags in a struct in memory, so the filter can't
   see them. Docker's answer, copied here, is to pretend `clone3` doesn't exist. glibc then falls back to `clone`,
   which the filter can check.
3. **Jumps are 8 bits.** A classic BPF jump can skip at most 255 instructions, which limits how filters are laid
   out. That's one reason real profiles are compiled by a library (libseccomp) rather than written by hand.

**A deny list.** Docker's default profile is an allow list of about 350 calls, which is stricter. hull uses a deny
list of the calls that matter most, because it's short enough to read:

- changing the kernel (`init_module`, `kexec_load`) or the machine (`reboot`, `swapon`)
- the clock (`settimeofday`, `clock_settime`)
- mounts, the new mount API, `pivot_root`
- `unshare` and `setns`. In 2022, CVE-2022-0492 let a process escape through cgroup v1's `release_agent` after
  creating a new user namespace with `unshare`. Containers with a seccomp profile were protected, because they
  couldn't call `unshare`.
- `open_by_handle_at` (Shocker), `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, and `io_uring`, which has had a
  long run of kernel CVEs. Docker started blocking it in 2023.

`--seccomp unconfined` turns the filter off. The integration tests show the layering: with `--cap-add SYS_ADMIN`
alone, `mount` still fails because of seccomp, and only with both flags does it work.

### Masked and read-only paths

`/proc` and `/sys` aren't fully namespaced. Some of their files describe or control the whole host:

| Path | What it is | hull |
|---|---|---|
| `/proc/kcore` | the host's physical memory, as a core file | `/dev/null` mounted over it |
| `/proc/keys`, `/proc/timer_list`, `/proc/sched_debug` | kernel keyrings, every process's timers, the scheduler's state | `/dev/null` |
| `/proc/acpi`, `/proc/scsi`, `/sys/firmware` | hardware details and controls | an empty read-only tmpfs |
| `/proc/sys` | kernel settings (sysctls), mostly host-wide | read-only |
| `/proc/sysrq-trigger` | write `b` to reboot the machine | read-only |
| `/sys` | devices, drivers, kernel objects | mounted read-only |

That's the same list runc uses. Making a bind mount read-only takes two calls, a bind and then a remount with
`MS_RDONLY`, and the remount must repeat `/proc`'s `nosuid,nodev,noexec`, or it would try to remove them.

### Running as a user (`user.go`)

`-u`, or the image's `User` field, accepts Docker's forms: `app`, `1000`, `app:staff`, `1000:1000`. Names are looked
up in the **container's** `/etc/passwd` and `/etc/group`, which is why this happens after `pivot_root`. The host's
"app" user, if there is one, has nothing to do with the image's. Numeric IDs work even without a passwd entry.

The switch sets supplementary groups (every group that lists the user as a member), then the GID, then the UID, in
that order, because a non-root process can't change its groups. Switching from root to another UID clears the
permitted and effective capability sets, so non-root users get no capabilities. `HOME` becomes the user's home
directory, or `/` if the user isn't in passwd, as in Docker.

### Surprises the tests found

- **Commas in paths break overlayfs.** A test named "a user by name, from the image's /etc/passwd" failed with
  "mount overlay: no such file or directory". Go's `t.TempDir()` puts the test name in the directory path, so the
  image store's path contained a comma. overlayfs options are one comma-separated string (and `lowerdir` uses colons
  between layers), so the path got cut in two. `mountOverlay` now refuses such paths with a clear message.
- **Tools that fail quietly.** busybox's `date -s` prints "can't set date: Operation not permitted" and still exits
  with 0. A test that only checked the exit code thought setting the clock had worked. The test now also counts an
  error message as a refusal.
- **A correction.** Chapter 2 used to say Docker drops `CAP_MKNOD`. It doesn't: Docker relies on the device cgroup.
  Chapter 2 is fixed.

### How it's tested

- **Every seccomp rule, without the kernel.** `TestFilterRules` runs the generated program through a 40-line classic
  BPF interpreter: allowed calls, blocked calls, `clone` for a thread (allowed) and into a new user namespace
  (denied), `clone3` (ENOSYS), a 32-bit call (killed) and an x32 call (denied).
- **Then with the kernel, in a subprocess.** A seccomp filter can never be removed, so testing it inside the test
  process would restrict the test process too. `TestMain` doubles as a helper: run with `HULL_SECURITY_HELPER` set,
  the test binary installs the real filter (or drops real capabilities, or switches user), tries some system calls,
  and prints what the kernel answered. The tests read its output.
- **Integration tests** check `CapEff`, `CapBnd`, `NoNewPrivs` and `Seccomp` in a container's `/proc/self/status`;
  that mount, unshare, mknod, setting the clock and writing sysctls fail while chown and ping still work; masking;
  the escape hatches; `--cap-drop ALL`; and a named user with a supplementary group from an image's passwd file.
  The network tests from chapter 4 still pass with all this on, and `ping` still works because `NET_RAW` is kept.

### Not done yet

- **The device filter** (chapter 8): the cgroup v2 eBPF program promised in chapters 2 and 3.
- **Rootless mode** (chapter 8): user namespaces, so the container's root maps to an unprivileged user on the host.
- **AppArmor and SELinux**, which Docker also applies, aren't planned for hull.

### See it yourself

```bash
make build rootfs
sudo ./bin/hull run ./rootfs /bin/sh -c 'grep -E "^(Cap|NoNewPrivs|Seccomp)" /proc/self/status'
capsh --decode=00000000a00425fb          # on the host, if libcap is installed

sudo ./bin/hull run ./rootfs /bin/sh -c 'mount -t tmpfs none /tmp; unshare -n true; mknod /tmp/x b 8 0'
sudo ./bin/hull run ./rootfs /bin/sh -c 'cat /proc/kcore | wc -c; echo 1 > /proc/sys/vm/drop_caches'
sudo ./bin/hull run -u 1000:1000 ./rootfs /bin/sh -c 'id; grep CapEff /proc/self/status'
sudo ./bin/hull run --cap-add SYS_ADMIN ./rootfs /bin/sh -c 'mount -t tmpfs none /tmp'            # seccomp says no
sudo ./bin/hull run --cap-add SYS_ADMIN --seccomp unconfined ./rootfs /bin/sh -c 'mount -t tmpfs none /tmp && echo ok'
```

### Questions you should be able to answer

1. **Is root in a container root on the host?** Without user namespaces, it's the same UID 0, held back only by
   dropped capabilities, seccomp, namespaces and LSMs like AppArmor. With user namespaces, the container's root maps
   to an unprivileged UID on the host.
2. **Capabilities versus seccomp?** Capabilities decide whether privileged operations pass the kernel's permission
   checks. seccomp decides which system calls, and which arguments, reach the kernel at all. Together they're defence
   in depth: seccomp shrinks the kernel attack surface even for operations no capability guards.
3. **Why is `CAP_SYS_ADMIN` so dangerous?** It's a catch-all: mounts, namespaces and many privileged ioctls. Many
   container escapes need it.
4. **What does `no_new_privs` do, and what's the Kubernetes setting for it?** It stops `execve` from granting
   privileges through setuid bits or file capabilities. `allowPrivilegeEscalation: false`.
5. **Why must a seccomp filter check the architecture first?** 32-bit and x32 system calls use different numbers,
   so a number-only filter can be bypassed by switching ABI.
6. **Why do Docker and hull make `clone3` return ENOSYS?** seccomp BPF can't read memory, and `clone3`'s flags are in
   memory, so namespace flags can't be filtered. ENOSYS makes libc fall back to `clone`, whose flags are in a
   register.
7. **What's the capability bounding set, and why is it dropped first?** The ceiling on capabilities any future
   `execve` can grant. Dropping from it needs `CAP_SETPCAP`, which may be gone after the other sets are reduced.
8. **Why resolve the container's user from its own `/etc/passwd`, after `pivot_root`?** User names mean what the
   image says they mean. The host's passwd is a different file with different users.
9. **Why do Go container runtimes call `runtime.LockOSThread` before dropping privileges?** Capabilities, seccomp and
   raw `setuid` are per thread, and `execve` uses the calling thread's credentials. Without the lock, the runtime
   could exec from a thread that still has them.
10. **What's `/proc/kcore`, and why is it masked?** The host's physical memory exposed as a core file. It isn't
    namespaced, so a container should never see it.

### Next

Chapter 8: the device filter, an eBPF program attached to the container's cgroup, and rootless mode with user
namespaces.
