#!/bin/sh
# Builds the image tool-configs/zeek.toml points at (docker.io/zeek/zeek:9.0.2).
set -eu
ZEEK_VERSION="${ZEEK_VERSION:-9.0.2}"
podman build --build-arg "ZEEK_VERSION=${ZEEK_VERSION}" \
  -t "localhost/malbox-tool-zeek:${ZEEK_VERSION}" "$(dirname "$0")"
