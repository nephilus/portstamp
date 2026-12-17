#!/usr/bin/env bash
# Preflight for a development host (Omarchy/Arch, Fedora, or Ubuntu).
#
# Run from the repository checkout so the checker is the same revision as the code
# it clears. It never uses sudo and never installs packages: it reports PASS/FAIL
# per prerequisite, prints the exact install command for the detected distro, and
# exits non-zero when anything required for `dev-harness/run.sh` is missing.
#
# When ClamAV 1.5.4 is missing it performs the one change CI also performs:
# downloading the pinned upstream ClamAV build (URL + SHA256 identical to
# .github/ci/pinned-tools.sh) into ~/.local/share/portstamp-clamav and printing the
# PORTSTAMP_* exports. dev-harness/run.sh picks up that cached build automatically.
#
# `--check` keeps the run read-only (no network, no files written); `--fix` is
# accepted as an explicit spelling of the default behaviour.
#
# Keep the pin block in sync with .github/ci/pinned-tools.sh when the engine pin moves.
set -euo pipefail

CLAMAV_VERSION=1.5.4
CLAMAV_DEB=clamav-${CLAMAV_VERSION}.linux.x86_64.deb
CLAMAV_DEB_SHA256=28d6efc5b4423e7830c3559339552eb53870a9eac51ac4efb37d60530d329886
CLAMAV_DEB_URL=https://github.com/Cisco-Talos/clamav/releases/download/clamav-${CLAMAV_VERSION}/${CLAMAV_DEB}
CLAMAV_ROOT=${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}

RUST_MINIMUM=1.88

fix=1
[[ ${1:-} == --check ]] && fix=0
if [[ $# -gt 0 && ${1:-} != --fix && ${1:-} != --check ]]; then
    printf 'Usage: bash scripts/preflight.sh [--check|--fix]\n' >&2
    exit 2
fi

failures=0
notes=()

pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }

# --- distro detection for install hints ----------------------------------------
distro=unknown
install_hint() { :; }
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case ${ID-}:${ID_LIKE-} in
        arch:*|*:arch*)
            distro=arch
            install_hint() { printf '  hint: sudo pacman -S --needed %s\n' "$1"; } ;;
        fedora:*|*:fedora*)
            distro=fedora
            install_hint() { printf '  hint: sudo dnf install %s\n' "$1"; } ;;
        ubuntu:*|debian:*|*:debian*)
            distro=debian
            install_hint() { printf '  hint: sudo apt install %s\n' "$1"; } ;;
    esac
fi
# libarchive's runtime package name differs per distro family.
libarchive_pkg=libarchive
[[ $distro == debian ]] && libarchive_pkg=libarchive13t64
printf 'Distro: %s\n\n' "$distro"

# --- rust toolchain -------------------------------------------------------------
if command -v cargo >/dev/null && command -v rustc >/dev/null; then
    rust_version=$(rustc --version | awk '{print $2}')
    if [[ $(printf '%s\n%s\n' "$RUST_MINIMUM" "$rust_version" | sort -V | head -1) == "$RUST_MINIMUM" ]]; then
        pass "rustc $rust_version (>= $RUST_MINIMUM) and cargo"
    else
        fail "rustc $rust_version is older than $RUST_MINIMUM"
        printf '  hint: rustup update stable\n'
    fi
else
    fail 'rust toolchain (rustc, cargo)'
    printf '  hint: rustup (https://rustup.rs) — the application pins rust >= %s\n' "$RUST_MINIMUM"
fi

# --- python 3 -------------------------------------------------------------------
if command -v python3 >/dev/null; then
    pass "python3 $(python3 --version | awk '{print $2}')"
else
    fail 'python3'
    install_hint 'python'
fi

# --- bubblewrap (hardcoded /usr/bin/bwrap in src/scan.rs) -----------------------
if [[ -x /usr/bin/bwrap ]]; then
    pass "bubblewrap $(/usr/bin/bwrap --version)"
else
    fail 'bubblewrap at /usr/bin/bwrap'
    install_hint 'bubblewrap'
fi

# --- libarchive.so.13 (soname load in src/bin/extractor/mod.rs) -----------------
found_libarchive=
if [[ -n ${LD_LIBRARY_PATH:-} ]]; then
    IFS=: read -ra ld_dirs <<<"$LD_LIBRARY_PATH"
    for dir in "${ld_dirs[@]}"; do
        [[ -e $dir/libarchive.so.13 ]] && found_libarchive=$dir/libarchive.so.13 && break
    done
fi
if [[ -z $found_libarchive ]]; then
    for dir in /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu /usr/lib; do
        [[ -e $dir/libarchive.so.13 ]] && found_libarchive=$dir/libarchive.so.13 && break
    done
fi
if [[ -n $found_libarchive ]]; then
    pass "libarchive.so.13 ($found_libarchive)"
else
    fail 'libarchive.so.13'
    install_hint "$libarchive_pkg"
fi

# --- ClamAV: pinned 1.5.4, from system, PORTSTAMP_* env, or --fix download ------
check_clamav() {
    local scan=$1 lib=$2
    [[ -x $scan ]] || return 1
    local version
    version=$(LD_LIBRARY_PATH=$lib "$scan" --version 2>/dev/null | awk '{print $2}')
    [[ $version == "$CLAMAV_VERSION" ]]
}

clamav_source=''
if check_clamav "${PORTSTAMP_CLAMSCAN:-/nonexistent}" "${PORTSTAMP_LIB_DIR:-}"; then
    clamav_source="PORTSTAMP_CLAMSCAN (${PORTSTAMP_CLAMSCAN})"
elif [[ -z ${PORTSTAMP_CLAMSCAN:-} ]] && check_clamav /usr/bin/clamscan ''; then
    clamav_source='/usr/bin/clamscan'
fi
if [[ -n $clamav_source ]]; then
    pass "ClamAV $CLAMAV_VERSION ($clamav_source)"
else
    if [[ $fix -eq 1 ]]; then
        if [[ -x $CLAMAV_ROOT/usr/local/bin/clamscan ]] \
            && check_clamav "$CLAMAV_ROOT/usr/local/bin/clamscan" "$CLAMAV_ROOT/usr/local/lib"; then
            clamav_source="$CLAMAV_ROOT (cached)"
        else
            printf '  ... downloading pinned ClamAV %s\n' "$CLAMAV_VERSION"
            tmp=$(mktemp -d)
            trap 'rm -rf "$tmp" "$CLAMAV_ROOT.new"' EXIT
            curl --fail --silent --show-error --location --retry 3 \
                --output "$tmp/$CLAMAV_DEB" "$CLAMAV_DEB_URL"
            printf '%s  %s\n' "$CLAMAV_DEB_SHA256" "$tmp/$CLAMAV_DEB" | sha256sum --check --strict -
            # Extracted into a private staging dir and validated there; an existing
            # CLAMAV_ROOT is replaced only after the new copy proves out.
            mkdir -p "$tmp/stage"
            if command -v dpkg-deb >/dev/null; then
                dpkg-deb --extract "$tmp/$CLAMAV_DEB" "$tmp/stage"
            elif command -v bsdtar >/dev/null; then
                # A deb is an ar archive whose payload is a tar member; bsdtar
                # (libarchive, standard on Arch/Omarchy) reads both layers.
                bsdtar --extract --file "$tmp/$CLAMAV_DEB" --to-stdout data.tar.* \
                    | bsdtar --extract --file - --directory "$tmp/stage"
            else
                fail 'neither dpkg-deb nor bsdtar available to unpack the pinned ClamAV deb'
                exit 1
            fi
            chmod -R u+rwX,go+rX "$tmp/stage"
            if ! check_clamav "$tmp/stage/usr/local/bin/clamscan" "$tmp/stage/usr/local/lib"; then
                fail "downloaded ClamAV does not report version $CLAMAV_VERSION"
                exit 1
            fi
            if [[ ! -x $tmp/stage/usr/local/sbin/clamd ]]; then
                fail 'downloaded ClamAV is missing sbin/clamd'
                exit 1
            fi
            mkdir -p "$(dirname "$CLAMAV_ROOT")"
            rm -rf "$CLAMAV_ROOT.old"
            mv "$tmp/stage" "$CLAMAV_ROOT.new"
            if [[ -d $CLAMAV_ROOT ]]; then
                mv "$CLAMAV_ROOT" "$CLAMAV_ROOT.old"
            fi
            mv "$CLAMAV_ROOT.new" "$CLAMAV_ROOT"
            rm -rf "$CLAMAV_ROOT.old"
        fi
        if check_clamav "$CLAMAV_ROOT/usr/local/bin/clamscan" "$CLAMAV_ROOT/usr/local/lib"; then
            pass "ClamAV $CLAMAV_VERSION ($CLAMAV_ROOT, pinned upstream build)"
            notes+=(
                "export PORTSTAMP_CLAMSCAN=$CLAMAV_ROOT/usr/local/bin/clamscan"
                "export PORTSTAMP_CLAMD=$CLAMAV_ROOT/usr/local/sbin/clamd"
                "export PORTSTAMP_LIB_DIR=$CLAMAV_ROOT/usr/local/lib"
            )
        else
            fail "ClamAV at $CLAMAV_ROOT failed validation"
        fi
    else
        if [[ -n ${PORTSTAMP_CLAMSCAN:-} ]]; then
            fail "ClamAV $CLAMAV_VERSION at PORTSTAMP_CLAMSCAN=$PORTSTAMP_CLAMSCAN"
            printf '  hint: point PORTSTAMP_CLAMSCAN, PORTSTAMP_CLAMD and PORTSTAMP_LIB_DIR at a ClamAV %s install, or unset them and re-run\n' "$CLAMAV_VERSION"
        else
            fail "ClamAV $CLAMAV_VERSION"
            printf '  hint: re-run without --check to download the pinned upstream build into %s\n' "$CLAMAV_ROOT"
        fi
    fi
fi

# --- terminal -------------------------------------------------------------------
if [[ -t 0 ]]; then
    pass 'interactive terminal'
else
    notes+=("note: no tty on stdin - run dev-harness/run.sh from a real terminal for the TUI")
    pass "terminal check skipped (no tty; dev-harness still runs)"
fi

printf '\n'
if [[ $failures -eq 0 ]]; then
    printf 'PREFLIGHT OK\n'
else
    printf 'PREFLIGHT INCOMPLETE: %d missing\n' "$failures"
fi
if ((${#notes[@]})); then
    printf '\nBefore dev-harness/run.sh:\n'
    printf '  %s\n' "${notes[@]}"
fi
[[ $failures -eq 0 ]]
