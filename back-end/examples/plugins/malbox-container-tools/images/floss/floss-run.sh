#!/bin/sh
# Runs FLOSS on one sample with JSON output.
#
# FLOSS refuses to deobfuscate files larger than 16 MiB (its MAX_FILE_SIZE,
# 0x1000000 bytes) unless given --large-file, and vivisect's analysis of such a
# file would not finish within the analysis timeout anyway. Those samples get
# static (and Go/Rust language) strings only.
set -eu
max_size=16777216
if [ "$(stat -c %s -- "$1")" -gt "$max_size" ]; then
  exec floss -j -q --only static -- "$1"
fi
exec floss -j -q -- "$1"
