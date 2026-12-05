#!/bin/sh
# Builds the image tool-configs/die.toml points at. Another version also needs
# its die_<version>_noble_amd64.deb's DIE_SHA256.
set -eu
DIE_VERSION="${DIE_VERSION:-4.0.0}"
DIE_SHA256="${DIE_SHA256:-4cd107f2269c5ddcd3327272a279c5c9d7e726ff194a2d4c5fe46f9f90427480}"
podman build --build-arg "DIE_VERSION=${DIE_VERSION}" --build-arg "DIE_SHA256=${DIE_SHA256}" \
  -t "localhost/malbox-tool-die:${DIE_VERSION}" "$(dirname "$0")"
