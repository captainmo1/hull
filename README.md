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

Pull images from a registry, verifying every layer on the way in (real output from CI):

```console
$ sudo ./bin/hull pull alpine
pulling docker.io/library/alpine:latest
  index: picked linux/amd64 4982316723c1
  da0a1c98e295 3.9 MB in 122ms
pulled alpine:latest (manifest sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1)
$ sudo ./bin/hull run alpine cat /etc/os-release
```

Or build one from a directory yourself. Either way, every container gets its own writable layer:

```console
$ tar -C rootfs -czf rootfs.tar.gz . && sudo ./bin/hull import base:v1 rootfs.tar.gz
imported base:v1 (1 layer(s))
  sha256:5966c3a7f452890099cf0f865c3c8686c3547307c3279ad7db9b29eb7ae649c0
$ sudo ./bin/hull run base:v1 /bin/sh -c 'rm /bin/ls; echo note > /note'
$ sudo ./bin/hull run base:v1 /bin/sh -c 'ls /bin/ls /note'
ls: /note: No such file or directory
/bin/ls
```

And give it a network of its own:

```console
$ sudo ./bin/hull run --net bridge ./rootfs /bin/sh -c 'ip -4 -o addr show eth0; ip route; wget -qO /dev/null http://example.com && echo online'
2: eth0    inet 10.77.0.2/24 scope global eth0 ...
default via 10.77.0.1 dev eth0
10.77.0.0/24 dev eth0 scope link  src 10.77.0.2
online
```

## How it works

1. `hull run` re-executes itself (`/proc/self/exe init`) in new UTS, PID, mount, IPC and network namespaces.
2. It sends the container config to that child over a pipe on fd 3.
3. The child sets the hostname, makes all mounts private, builds a minimal `/dev`, `pivot_root`s into the rootfs,
   detaches the old root, mounts a fresh `/proc` and `execve`s your command, which becomes PID 1.
4. With `--memory`, `--cpus` or `--pids`, the child is created directly inside its own cgroup
   (`/sys/fs/cgroup/hull/<name>`) with `CLONE_INTO_CGROUP`.
5. Started from an image (`hull pull` fetches them from registries, verifying every layer), the container gets an
   overlayfs mount of the image's layers under its own writable layer, mounted inside its mount namespace and
   discarded on exit.
6. Just before exec, init drops to Docker's default capabilities (minus MKNOD), sets `no_new_privs`, installs a
   seccomp filter and switches to the image's user. `/proc` and `/sys` are masked like runc's.
7. Every container gets its own network namespace. With `--net bridge`, hull plugs a veth pair into the `hull0`
   bridge before init starts, through a small hand-written netlink client, and NATs outbound traffic.
8. The parent forwards termination signals, reports OOM kills, cleans up the cgroup, veth and address, and exits with
   the container's exit code (128+N for signal N, 127 for command not found).

## Roadmap

- [x] Namespaces (UTS, PID, mount, IPC), `pivot_root`, `/proc`, exit codes, signal forwarding
- [x] Minimal `/dev` (tmpfs, bind-mounted devices, own devpts, shm, mqueue), Alpine rootfs
- [x] cgroups v2 limits: `--memory`, `--cpus`, `--pids`, `--stats`, OOM reporting, cleanup
- [x] Networking: own network namespace, `--net none|bridge|host`, veth pair, bridge, NAT, IPAM, DNS, hand-written netlink
- [x] Images: layer store, safe layer unpacking, OCI whiteouts, overlayfs, `hull import`, `hull images`
- [x] `hull pull` from OCI registries (Docker Hub, GHCR, ECR Public): token auth, multi-platform indexes, digest and diff ID verification; image defaults (Cmd, Entrypoint, Env, WorkingDir), `-e`, `-w`, `hull rmi` with layer garbage collection
- [x] Hardening: capabilities (Docker's defaults minus MKNOD), `no_new_privs`, a hand-written seccomp filter, masked and read-only `/proc` and `/sys`, users (`-u` and the image's `User`), `--cap-add`, `--cap-drop`, `--seccomp`
- [ ] eBPF device filter on cgroup v2, rootless mode with user namespaces
- [ ] Release builds

## Development

```bash
make lint test               # no root needed
make rootfs integration      # starts real containers: needs root, busybox-static and iptables
make rootfs-alpine           # or use the official Alpine minirootfs instead (downloads ~4 MB)
```

CI runs the integration tests on GitHub's Ubuntu runners against both a busybox and an Alpine rootfs.

hull is a learning project, not a replacement for runc. Don't run untrusted workloads with it.

## License

MIT
