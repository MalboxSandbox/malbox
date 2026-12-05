#!/bin/sh
# Builds the image tool-configs/yara.toml points at.
set -eu
YARA_X_VERSION="${YARA_X_VERSION:-1.25.0}"
podman build --build-arg "YARA_X_VERSION=${YARA_X_VERSION}" \
  -t "localhost/malbox-tool-yara:${YARA_X_VERSION}" "$(dirname "$0")"
