#!/bin/sh
# Builds the image tool-configs/floss.toml points at.
set -eu
FLOSS_VERSION="${FLOSS_VERSION:-3.2.0}"
podman build --build-arg "FLOSS_VERSION=${FLOSS_VERSION}" \
  -t "localhost/malbox-tool-floss:${FLOSS_VERSION}" "$(dirname "$0")"
