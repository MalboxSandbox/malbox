#!/bin/sh
# Builds the image tool-configs/oletools.toml points at.
set -eu
OLETOOLS_VERSION="${OLETOOLS_VERSION:-0.60.2}"
podman build --build-arg "OLETOOLS_VERSION=${OLETOOLS_VERSION}" \
  -t "localhost/malbox-tool-oletools:${OLETOOLS_VERSION}" "$(dirname "$0")"
