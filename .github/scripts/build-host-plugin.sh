#!/usr/bin/env bash
# Build a Rust host plugin in the manylinux_2_28 container, so the binary runs
# on any Linux host with glibc >= 2.28 (binaries built in the Nix dev shell
# link against the Nix store's glibc).
#
# Usage (inside quay.io/pypa/manylinux_2_28_x86_64):
#   build-host-plugin.sh <plugin-dir> <artifact> <out-file> [cargo-package]
set -euo pipefail

plugin_dir=$1
artifact=$2
out_file=$3
package=${4:-}

# iceoryx2 generates its POSIX bindings with bindgen, which needs libclang.
# malbox-plugin-transport's gRPC build script needs protoc; the distro
# package predates proto3 `optional`, so fetch the upstream release.
dnf install -y clang-devel unzip
curl -sSfL -o /tmp/protoc.zip \
  https://github.com/protocolbuffers/protobuf/releases/download/v36.2/protoc-36.2-linux-x86_64.zip
unzip -q -o /tmp/protoc.zip -d /usr/local bin/protoc 'include/*'

curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
# shellcheck disable=SC1091
. "$HOME/.cargo/env"

out_file=$(realpath -m "$out_file")
cd "$plugin_dir"
cargo build --release --locked ${package:+-p "$package"} --target-dir /tmp/target
install -D -m 0755 "/tmp/target/release/$artifact" "$out_file"
