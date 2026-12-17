#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --help ]]; then
    printf '%s\n' 'Usage: bash dev-harness/run.sh [new-workspace]' \
        'Runs synthetic fixtures with isolated clamscan, including a chunked oversized leaf. Report only.' \
        'Requires ClamAV 1.5.4, libarchive.so.13, bubblewrap, Python 3 and a terminal.' \
        'Set PORTSTAMP_CLAMSCAN and PORTSTAMP_LIB_DIR for a non-system tool installation; a pinned build cached by scripts/preflight.sh in ~/.local/share/portstamp-clamav is found automatically.'
    exit 0
fi

root=${1:-$(mktemp -d /tmp/portstamp-dev.XXXXXXXX)}
mkdir -p -m 700 -- "$root"
root=$(realpath -- "$root")
if [[ -n $(ls -A -- "$root") ]]; then
    printf 'Select an empty workspace: %s\n' "$root" >&2
    exit 1
fi
python3 -B dev-harness/fixtures.py "$root"
scan=${PORTSTAMP_CLAMSCAN:-}
lib=${PORTSTAMP_LIB_DIR:-}
if [[ -z $scan ]]; then
    pinned=${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local
    if [[ -x $pinned/bin/clamscan && -d $pinned/lib ]]; then
        scan=$pinned/bin/clamscan
        lib=${lib:-$pinned/lib}
    fi
fi
scan=${scan:-/usr/bin/clamscan}
extra=()
if [[ -n $lib ]]; then
    extra+=(--lib-dir "$lib")
fi

bin=${CARGO_TARGET_DIR:-target}/debug
"$bin/portstamp-jobd" --socket "$root/jobd.sock" --intake "$root/intake" \
    --state "$root/state" --definitions "$root/definitions" --clamscan "$scan" \
    --scan-backend clamscan --scan-limit 65536 --chunk-size 65536 --chunk-overlap 1024 \
    "${extra[@]}" >"$root/jobd.log" 2>&1 &
jobd=$!
stop() {
    kill "$jobd" 2>/dev/null || true
    wait "$jobd" 2>/dev/null || true
}
trap stop EXIT
for ((attempt = 0; attempt < 100; attempt++)); do
    if [[ -S $root/jobd.sock ]]; then
        break
    fi
    kill -0 "$jobd" 2>/dev/null || break
    sleep 0.05
done
if [[ ! -S $root/jobd.sock ]]; then
    cat "$root/jobd.log" >&2
    exit 1
fi
printf 'Synthetic workspace: %s\n' "$root"
"$bin/portstamp-tui" --socket "$root/jobd.sock"
printf 'Workspace retained at %s. Look for exported receipts under state/receipts.\n' "$root"
