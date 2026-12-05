#!/bin/sh
# Builds the image tool-configs/exiftool.toml points at. Another version also
# needs its tarball's EXIFTOOL_SHA256.
set -eu
EXIFTOOL_VERSION="${EXIFTOOL_VERSION:-13.65}"
EXIFTOOL_SHA256="${EXIFTOOL_SHA256:-bf3b7b3ab7da81a22245f53b77929cddcb1c5d22aeb9d77bb55905e265338b01}"
podman build --build-arg "EXIFTOOL_VERSION=${EXIFTOOL_VERSION}" \
  --build-arg "EXIFTOOL_SHA256=${EXIFTOOL_SHA256}" \
  -t "localhost/malbox-tool-exiftool:${EXIFTOOL_VERSION}" "$(dirname "$0")"
