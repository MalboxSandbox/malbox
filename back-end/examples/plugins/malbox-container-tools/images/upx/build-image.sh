#!/bin/sh
# Builds the image tool-configs/upx.toml points at.
set -eu
UPX_VERSION="${UPX_VERSION:-5.3.1}"
# Pass UPX_SHA256 along with a different UPX_VERSION.
podman build --build-arg "UPX_VERSION=${UPX_VERSION}" ${UPX_SHA256:+--build-arg "UPX_SHA256=${UPX_SHA256}"} \
  -t "localhost/malbox-tool-upx:${UPX_VERSION}" "$(dirname "$0")"
