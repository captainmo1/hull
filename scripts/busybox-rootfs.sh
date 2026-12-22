#!/usr/bin/env bash
# Build a tiny root filesystem from the host's static busybox binary.
# It works offline, which makes it handy for tests.
#
#   scripts/busybox-rootfs.sh ./rootfs
#
# On Debian/Ubuntu: sudo apt-get install busybox-static
set -euo pipefail

dest="${1:-rootfs}"
busybox="$(command -v busybox || true)"

if [[ -z "$busybox" ]]; then
  echo "busybox not found; on Debian/Ubuntu: sudo apt-get install busybox-static" >&2
  exit 1
fi
# A dynamically linked busybox would need the host's libc inside the rootfs.
if ! file "$busybox" | grep -q 'statically linked'; then
  echo "$busybox is not statically linked; install busybox-static" >&2
  exit 1
fi

mkdir -p "$dest"/{bin,proc,tmp,etc,root}
cp "$busybox" "$dest/bin/busybox"
# busybox decides which tool to be from argv[0], so one symlink per applet
# turns the single binary into sh, ls, ps, hostname and the rest.
for applet in $("$busybox" --list); do
  [[ "$applet" == busybox ]] || ln -sf busybox "$dest/bin/$applet"
done
echo "root:x:0:0:root:/root:/bin/sh" > "$dest/etc/passwd"
echo "root:x:0:" > "$dest/etc/group"

echo "rootfs ready in $dest ($(find "$dest/bin" -mindepth 1 | wc -l) applets)"
