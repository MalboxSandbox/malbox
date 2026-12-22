#!/bin/sh
# Builds the image tool-configs/suricata.toml points at. The tag is the
# Suricata major.minor series the OISF stable PPA ships; rebuild to refresh
# the baked-in ET Open rules.
set -eu
podman build -t "localhost/malbox-tool-suricata:8.0" "$(dirname "$0")"
