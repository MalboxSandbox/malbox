#!/usr/bin/env bash
# Populate a guest plugin's `assets/` directory from its `assets.lock`.
#
# Usage: fetch-plugin-assets.sh <plugin-dir>
#
# `assets.lock` holds one tab-separated line per asset:
#
#   kind  url  sha256  member  dest
#
# kind   file   download `url` to assets/<dest>
#        zip    download, extract the single file `member` to assets/<dest>
#        targz  download, extract the directory `member` to assets/<dest>/
#        local  copy <plugin-dir>/<member> to assets/<dest>; url and sha256 are `-`
#
# Lines starting with `#` and blank lines are ignored. Every download is
# checked against its sha256. `assets/` is recreated from scratch, so it holds
# exactly what the lock file lists.
set -euo pipefail

die() {
    echo "fetch-plugin-assets: $*" >&2
    exit 1
}

[[ $# -eq 1 ]] || die "usage: $0 <plugin-dir>"
plugin_dir=$(cd "$1" && pwd)
lock="$plugin_dir/assets.lock"
[[ -f $lock ]] || die "$lock not found"

assets="$plugin_dir/assets"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

rm -rf "$assets"
mkdir -p "$assets"

# Download `url` into the work directory and check its sha256; print the path.
fetch() {
    local url=$1 sha=$2 file
    file="$work/$(printf '%s' "$url" | sha256sum | cut -c1-16)"
    curl -fsSL --retry 3 -o "$file" "$url" || die "download failed: $url"
    printf '%s  %s\n' "$sha" "$file" | sha256sum -c --status - 2>/dev/null \
        || die "checksum mismatch for $url"
    printf '%s' "$file"
}

line_no=0
while IFS= read -r line || [[ -n $line ]]; do
    line_no=$((line_no + 1))
    [[ -z ${line//[[:space:]]/} || $line == \#* ]] && continue
    IFS=$'\t' read -r kind url sha member dest extra <<<"$line"
    [[ -n ${dest:-} && -z ${extra:-} ]] || die "$lock:$line_no: expected 5 tab-separated fields"
    case $dest in
        /* | ../* | */../* | .. | */..) die "$lock:$line_no: dest must stay inside assets/" ;;
    esac
    target="$assets/$dest"

    case $kind in
        file)
            src=$(fetch "$url" "$sha")
            mkdir -p "$(dirname "$target")"
            cp "$src" "$target"
            ;;
        zip)
            src=$(fetch "$url" "$sha")
            mkdir -p "$(dirname "$target")"
            unzip -p "$src" "$member" >"$target" || die "$url: member $member not found"
            [[ -s $target ]] || die "$url: member $member is empty or missing"
            ;;
        targz)
            src=$(fetch "$url" "$sha")
            unpack="$work/unpack-$line_no"
            mkdir -p "$unpack"
            tar -xzf "$src" -C "$unpack" "$member" || die "$url: member $member not found"
            mkdir -p "$(dirname "$target")"
            rm -rf "$target"
            mv "$unpack/$member" "$target"
            ;;
        local)
            [[ -e $plugin_dir/$member ]] || die "$lock:$line_no: $member not found"
            mkdir -p "$(dirname "$target")"
            cp -R "$plugin_dir/$member" "$target"
            ;;
        *)
            die "$lock:$line_no: unknown kind $kind"
            ;;
    esac
    echo "assets/$dest"
done <"$lock"
