#!/usr/bin/env bash
# Copies one TA's subtree, or a named subset of CAs, out of a populated rpki-client 9.7 cache.
#
#   capture.sh <cache_dir> <out_dir> <ta> [<ca_dir>...]
#
# <ta> is the directory name under <cache_dir>/ta (for example "ripe"). Without CA arguments the TA's whole
# tree is copied (every host directory the TA's manifests lead to; use only for small TAs). With CA arguments
# (publication point directories relative to <cache_dir>, for example
# "rpki.ripe.net/repository/DEFAULT/2b/81fd1a-47a7-45d8-be74-3ac9e56c3089/1") only those directories are
# copied in full, plus, for every one of them, the chain up to the TA: each ancestor's certificate and the
# files of its publication point (without subdirectories, so the manifest still verifies). The ancestors'
# manifests then also list child CAs whose directories are absent; rpki-client skips those.
#
# The cache is only read. The chain is found from the Authority Information Access of each manifest and
# certificate, as printed by `rpki-client -f`. Needs rpki-client in PATH. Run once against the live RPKI
# first, for example:
#   rpki-client -j -d /var/tmp/rpki-oracle-cache -t /etc/tals/ripe.tal /var/tmp/rpki-oracle-out
set -euo pipefail

[ $# -ge 3 ] || { sed -n '2,3p' "$0" >&2; exit 2; }
cache=${1%/}; out=${2%/}; ta=$3; shift 3

[ -d "$cache/ta/$ta" ] || { echo "no $cache/ta/$ta" >&2; exit 1; }
mkdir -p "$out/ta"
cp -a "$cache/ta/$ta" "$out/ta/"

copy_file() { # relative path
    mkdir -p "$out/$(dirname "$1")"
    cp -a "$cache/$1" "$out/$1"
}

# Prints the local path of the Authority Information Access target of a cache file.
aia_of() {
    rpki-client -d "$cache" -f "$cache/$1" 2>/dev/null |
        sed -n 's|^Authority info access: *rsync://||p' | head -n1
}

copy_ancestors() { # a publication point directory
    local dir=$1 mft aia
    while :; do
        mft=$(ls "$cache/$dir"/*.mft 2>/dev/null | head -n1) || true
        [ -n "$mft" ] || { echo "no manifest in $dir" >&2; exit 1; }
        mft=${mft#"$cache"/}
        # Every file of an ancestor's publication point (not its subdirectories): rpki-client rejects a
        # manifest unless all the files it lists are present and match.
        mkdir -p "$out/$dir"
        find "$cache/$dir" -maxdepth 1 -type f -exec cp -a -t "$out/$dir/" {} +
        aia=$(aia_of "$mft")
        # The TA's own manifest points at the TA certificate, which is not under a host directory.
        [ -n "$aia" ] && [ -f "$cache/$aia" ] || return 0
        copy_file "$aia"
        dir=$(dirname "$aia")
    done
}

if [ $# -eq 0 ]; then
    # The whole TA: every non-hidden host directory in the cache is a candidate; keep what the TA reaches.
    echo "whole-TA capture: copying every host directory in the cache" >&2
    for d in "$cache"/*/; do
        n=$(basename "$d")
        [ "$n" = ta ] || cp -a "$d" "$out/$n"
    done
else
    for ca in "$@"; do
        [ -d "$cache/$ca" ] || { echo "no $cache/$ca" >&2; exit 1; }
        mkdir -p "$out/$ca"
        cp -a "$cache/$ca/." "$out/$ca/"
        copy_ancestors "$ca"
    done
fi
