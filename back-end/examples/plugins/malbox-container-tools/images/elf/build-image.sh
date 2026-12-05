#!/bin/sh
# Builds the image tool-configs/elf.toml points at.
set -eu
LIEF_VERSION="${LIEF_VERSION:-1.0.0}"
podman build --build-arg "LIEF_VERSION=${LIEF_VERSION}" \
  -t "localhost/malbox-tool-elf:${LIEF_VERSION}" "$(dirname "$0")"
