#!/usr/bin/env bash
# Download the official Alpine Linux mini root filesystem (about 4 MB),
# check it against its published SHA-256, and unpack it.
#
#   scripts/alpine-rootfs.sh ./rootfs
#
# This is a real distribution: musl, busybox and the apk package manager,
# the same files the alpine image on Docker Hub is built from.
set -euo pipefail

dest="${1:-rootfs}"
version="${ALPINE_VERSION:-3.25.0}"
branch="v${version%.*}"   # 3.25.0 -> v3.25

case "$(uname -m)" in
  x86_64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *)
    echo "no Alpine minirootfs for $(uname -m) in this script" >&2
    exit 1
    ;;
esac

file="alpine-minirootfs-${version}-${arch}.tar.gz"
url="https://dl-cdn.alpinelinux.org/alpine/${branch}/releases/${arch}/${file}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "downloading $url"
curl -fsSL -o "$tmp/$file" "$url"

# The .sha256 file comes from the same server, so checking it catches a
# corrupt or truncated download, not a compromised mirror. To guard
# against that too, pin the hash yourself (ALPINE_SHA256=...) or verify
# the .asc signature with Alpine's signing key.
if [[ -n "${ALPINE_SHA256:-}" ]]; then
  echo "${ALPINE_SHA256}  ${file}" > "$tmp/$file.sha256"
else
  curl -fsSL -o "$tmp/$file.sha256" "$url.sha256"
fi
(cd "$tmp" && sha256sum -c "$file.sha256")

mkdir -p "$dest"
tar -xzf "$tmp/$file" -C "$dest"
echo "Alpine $version ($arch) unpacked in $dest"
