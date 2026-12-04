#!/bin/sh
# Builds the image tool-configs/capa.toml points at.
set -eu
CAPA_VERSION="${CAPA_VERSION:-9.3.1}"
podman build --build-arg "CAPA_VERSION=${CAPA_VERSION}" \
  -t "localhost/malbox-tool-capa:${CAPA_VERSION}" "$(dirname "$0")"
