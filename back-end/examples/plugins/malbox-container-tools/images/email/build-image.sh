#!/bin/sh
# Builds the image tool-configs/email.toml points at.
set -eu
EML_PARSER_VERSION="${EML_PARSER_VERSION:-4.7.2}"
podman build --build-arg "EML_PARSER_VERSION=${EML_PARSER_VERSION}" \
  -t "localhost/malbox-tool-email:${EML_PARSER_VERSION}" "$(dirname "$0")"
