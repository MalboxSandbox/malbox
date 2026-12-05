#!/bin/sh
# Builds the image tool-configs/pe.toml points at.
set -eu
PEFILE_VERSION="${PEFILE_VERSION:-2024.8.26}"
podman build --build-arg "PEFILE_VERSION=${PEFILE_VERSION}" \
  -t "localhost/malbox-tool-pe:${PEFILE_VERSION}" "$(dirname "$0")"
