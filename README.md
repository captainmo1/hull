# hull

A tiny container runtime in Go, written from scratch to show what a container actually is: an ordinary Linux process
with its own namespaces, its own root filesystem and its own resource limits.

It's small on purpose. Every step is explained in **[docs/WALKTHROUGH.md](docs/WALKTHROUGH.md)**.

```console
$ make build rootfs
$ sudo ./bin/hull run --hostname box ./rootfs /bin/sh -c 'hostname; echo "pid $$"; ps -o pid,comm; true'
box
pid 1
PID   COMMAND
    1 sh
    6 ps
```

The container has its own hostname, its shell is PID 1, and it can't see a single host process.

With cgroup v2, you can limit it too:

```console
$ sudo ./bin/hull run --memory 32m ./rootfs /bin/sh -c 'head -c 64m /dev/zero | tail > /dev/null'
hull: the OOM killer stopped 2 process(es): the container hit its memory limit of 32.0MiB
$ sudo ./bin/hull run --cpus 0.5 --stats ./rootfs /bin/sh -c "timeout 2 sh -c 'while :; do :; done'"
hull: stats: cpu 1.03s, memory peak 1.2MiB, oom kills 0
```

## How it works

1. `hull run` re-executes itself (`/proc/self/exe init`) in new UTS, PID, mount and IPC namespaces.
2. It sends the container config to that child over a pipe on fd 3.
3. The child sets the hostname, makes all mounts private, builds a minimal `/dev`, `pivot_root`s into the rootfs,
   detaches the old root, mounts a fresh `/proc` and `execve`s your command, which becomes PID 1.
4. With `--memory`, `--cpus` or `--pids`, the child is created directly inside its own cgroup
   (`/sys/fs/cgroup/hull/<name>`) with `CLONE_INTO_CGROUP`.
5. The parent forwards termination signals, reports OOM kills, removes the cgroup and exits with the container's exit
   code (128+N for signal N, 127 for command not found).

## Roadmap

- [x] Namespaces (UTS, PID, mount, IPC), `pivot_root`, `/proc`, exit codes, signal forwarding
- [x] Minimal `/dev` (tmpfs, bind-mounted devices, own devpts, shm, mqueue), Alpine rootfs
- [x] cgroups v2 limits: `--memory`, `--cpus`, `--pids`, `--stats`, OOM reporting, cleanup
- [ ] Networking: network namespace, veth pair, bridge, NAT
- [ ] overlayfs image layers and `hull pull` from OCI registries
- [ ] Hardening: capabilities, `no_new_privs`, seccomp, eBPF device filter, rootless mode with user namespaces
- [ ] Release builds

## Development

```bash
make lint test               # no root needed
make rootfs integration      # starts real containers: needs root and busybox-static
make rootfs-alpine           # or use the official Alpine minirootfs instead (downloads ~4 MB)
```

CI runs the integration tests on GitHub's Ubuntu runners against both a busybox and an Alpine rootfs.

hull is a learning project, not a replacement for runc. Don't run untrusted workloads with it.

## License

MIT
