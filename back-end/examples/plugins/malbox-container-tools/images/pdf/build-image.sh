#!/bin/sh
# Builds the image tool-configs/pdf.toml points at. The tag is
# <pdfid version>-<pikepdf version>.
set -eu
PDFID_VERSION="${PDFID_VERSION:-1.1.3}"
PIKEPDF_VERSION="${PIKEPDF_VERSION:-10.18.4}"
podman build --build-arg "PDFID_VERSION=${PDFID_VERSION}" \
  --build-arg "PIKEPDF_VERSION=${PIKEPDF_VERSION}" \
  -t "localhost/malbox-tool-pdf:${PDFID_VERSION}-${PIKEPDF_VERSION}" "$(dirname "$0")"
