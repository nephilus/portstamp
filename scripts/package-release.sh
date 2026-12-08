#!/usr/bin/env bash
# Stage one release bundle for an already-built Portstamp tree.
#
#   scripts/package-release.sh VERSION TARGET_DIR OUT_DIR
#
# Run it from anywhere in the repository; it reads Cargo.toml, Cargo.lock, README.md, LICENSE,
# about.toml and about.hbs from the repository root. VERSION must equal the Cargo.toml version.
# TARGET_DIR is a cargo target directory holding a release build of exactly the binaries this
# script allowlists; the script never builds or fetches a crate. OUT_DIR receives, and nothing
# else:
#
#   portstamp-VERSION-linux-x86_64.tar.gz
#   portstamp-VERSION-linux-x86_64.tar.gz.sha256
#
# The archive holds one directory, portstamp-VERSION-linux-x86_64/, with bin/ (the executables
# listed below), README.md, LICENSE and THIRD-PARTY-NOTICES.md. Every member is owned by
# root:root with fixed modes and mtimes, so the same inputs produce the same archive bytes.
#
# The dependency notices are rendered by cargo-about 0.9.3 (install it with
#   cargo install cargo-about --locked --version 0.9.3 --features cli
# or point CARGO_ABOUT at that binary) from the locked graph for x86_64-unknown-linux-gnu.
# Run `cargo fetch --locked` before this script in a fresh checkout: cargo-about does not access
# the network, so its separate frozen metadata pass needs every locked package already unpacked,
# including packages that are not built on Linux (such as Windows-only dependencies).
#
# After writing the archive the script extracts it and checks it without any scanner: the
# extracted binaries must be byte-identical to the staged ones, and each must run and print its
# usage from the extracted tree. It exits non-zero on any failure and leaves no
# partial asset behind.
set -euo pipefail

readonly NAME=portstamp
readonly PLATFORM=linux-x86_64
readonly TARGET_TRIPLE=${PORTSTAMP_TARGET_TRIPLE:-x86_64-unknown-linux-gnu}
readonly CARGO_ABOUT_VERSION=0.9.3
# The release binaries, and nothing else: no development harness, fixtures or tests.
readonly BINARIES=(
    portstamp-audit
    portstamp-import-definitions
    portstamp-jobd
    portstamp-mediad
    portstamp-tui
    portstamp-uploader
    portstamp-waiver
    portstamp-worker-extract
)

usage() {
    printf 'usage: %s VERSION TARGET_DIR OUT_DIR\n' "${0##*/}" >&2
    exit 2
}

die() {
    printf '%s: %s\n' "${0##*/}" "$*" >&2
    exit 1
}

[[ $# -eq 3 ]] || usage
version=$1
target_dir=$2
out_dir=$3

# A version becomes a directory name, a file name and part of a tag: refuse anything that could
# escape the output directory or break a release name.
[[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] ||
    die "VERSION must be a semantic version such as 0.1.0, got '$version'"

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[[ -f $repo/Cargo.toml ]] || die "no Cargo.toml in $repo"
manifest_version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml" | head -n 1)
[[ $manifest_version == "$version" ]] ||
    die "VERSION $version does not match Cargo.toml version '${manifest_version:-<none>}'"

# cargo-about renders THIRD-PARTY-NOTICES.md from crate metadata. It must be the pinned version:
# a different renderer can drop a license or change the notice set.
about_bin=${CARGO_ABOUT:-}
if [[ -z $about_bin ]]; then
    about_bin=$(command -v cargo-about || true)
fi
[[ -n $about_bin && -x $about_bin ]] ||
    die "cargo-about $CARGO_ABOUT_VERSION is required: cargo install cargo-about --locked --version $CARGO_ABOUT_VERSION --features cli"
[[ $("$about_bin" --version) == "cargo-about $CARGO_ABOUT_VERSION" ]] ||
    die "$about_bin is not cargo-about $CARGO_ABOUT_VERSION"

[[ -d $target_dir ]] || die "TARGET_DIR is not a directory: $target_dir"
target_dir=$(cd -- "$target_dir" && pwd)
# An explicit --target directory wins; otherwise the host build under target/release.
release_dir=$target_dir/$TARGET_TRIPLE/release
[[ -d $release_dir ]] || release_dir=$target_dir/release
[[ -d $release_dir ]] || die "no release build in $target_dir (expected $TARGET_TRIPLE/release or release)"

mkdir -p -- "$out_dir"
out_dir=$(cd -- "$out_dir" && pwd)
readonly bundle="$NAME-$version-$PLATFORM"
readonly tarball="$bundle.tar.gz"
readonly checksum="$tarball.sha256"
[[ ! -e $out_dir/$tarball && ! -e $out_dir/$checksum ]] ||
    die "$out_dir already holds $tarball or its sidecar; remove them to repackage"

work=$(mktemp -d "${TMPDIR:-/tmp}/portstamp-package.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
readonly stage="$work/$NAME-$version-$PLATFORM"
mkdir -m 755 -- "$stage" "$stage/bin"

# --- stage ----------------------------------------------------------------------------------

for name in "${BINARIES[@]}"; do
    path=$release_dir/$name
    [[ -f $path && -x $path ]] || die "missing release binary: $path"
    [[ $(head -c 4 -- "$path" | od -An -c | tr -d ' \n') == 177ELF ]] ||
        die "$path is not an ELF executable"
    [[ $(od -An -t u1 -j 4 -N 1 -- "$path" | tr -d ' \n') == 2 ]] ||
        die "$path is not a 64-bit ELF executable"
    # e_machine (offset 18) is little-endian 62 (EM_X86_64) on this target.
    [[ $(od -An -t u1 -j 18 -N 1 -- "$path" | tr -d ' \n') == 62 &&
        $(od -An -t u1 -j 19 -N 1 -- "$path" | tr -d ' \n') == 0 ]] ||
        die "$path is not an x86-64 executable"
    install -m 755 -- "$path" "$stage/bin/$name"
done

install -m 644 -- "$repo/README.md" "$stage/README.md"
[[ -f $repo/LICENSE ]] || die "LICENSE is missing from $repo"
install -m 644 -- "$repo/LICENSE" "$stage/LICENSE"

# cargo-about resolves the locked graph through the registry sources already unpacked under
# CARGO_HOME; it must not reach the network, so the run is locked and frozen. `cargo fetch
# --locked` warms the entire graph for this separate frozen metadata pass; without it a package
# the Linux build never downloads is missing and the pass fails.
(
    cd -- "$repo"
    "$about_bin" generate --locked --frozen --fail --config about.toml \
        --output-file "$stage/THIRD-PARTY-NOTICES.md" about.hbs
)
notices=$stage/THIRD-PARTY-NOTICES.md
[[ -s $notices ]] || die "cargo-about wrote no notices"
grep -qx 'Crates' "$notices" || die "generated notices have no crate list"
grep -qx 'License texts' "$notices" || die "generated notices have no license texts"
[[ $(grep -c '^- ' "$notices") -gt 0 ]] || die "generated notices list no crates"
# Every license the graph uses must carry its text, not an empty section.
for heading in 'Apache License 2.0 (Apache-2.0)' 'MIT License (MIT)'; do
    grep -qxF -- "$heading" "$notices" || die "generated notices omit the $heading text"
done
chmod 644 -- "$notices"

# --- archive --------------------------------------------------------------------------------

# Fixed ownership, modes and mtimes keep the archive reproducible; sorted names keep the member
# order stable. The executables are exactly BINARIES, so a staged binary cannot be left out of the
# archive by a second hand-maintained list.
members=("$bundle" "$bundle/bin")
for name in "${BINARIES[@]}"; do
    members+=("$bundle/bin/$name")
done
members+=("$bundle/LICENSE" "$bundle/README.md" "$bundle/THIRD-PARTY-NOTICES.md")
tar --create --file "$work/$bundle.tar" \
    --directory "$work" \
    --owner=0 --group=0 --numeric-owner \
    --mtime=@0 \
    --sort=name \
    --format=gnu \
    --mode='u+rwX,go+rX,go-w' \
    --no-recursion \
    "${members[@]}"
gzip -9 -n -- "$work/$bundle.tar"

# --- verify the written archive -------------------------------------------------------------

expected_members=$(
    printf '%s\n' "$bundle" "$bundle/bin" "${BINARIES[@]/#/$bundle/bin/}" \
        "$bundle/LICENSE" "$bundle/README.md" "$bundle/THIRD-PARTY-NOTICES.md" | LC_ALL=C sort
)
actual_members=$(tar --list --file "$work/$tarball" | sed 's:/$::' | LC_ALL=C sort)
[[ $actual_members == "$expected_members" ]] || die "archive members differ from the release contents"

extract="$work/extract"
mkdir -m 700 -- "$extract"
tar --extract --file "$work/$tarball" --directory "$extract" \
    --no-same-owner --no-same-permissions --no-overwrite-dir
for name in "${BINARIES[@]}"; do
    cmp -s -- "$stage/bin/$name" "$extract/$bundle/bin/$name" ||
        die "extracted $name differs from the staged binary"
    [[ -x $extract/$bundle/bin/$name ]] || die "extracted $name is not executable"
done
for doc in README.md LICENSE THIRD-PARTY-NOTICES.md; do
    cmp -s -- "$stage/$doc" "$extract/$bundle/$doc" || die "extracted $doc differs from the staged file"
done

# Each extracted binary must run on its own and print its usage. This needs no scanner, spool
# or configuration: it proves the shipped files execute from the shipped tree.
for name in "${BINARIES[@]}"; do
    if [[ $name == portstamp-worker-extract ]]; then
        # The worker has no option parser; without its three arguments it prints usage and exits 2.
        usage_text=$("$extract/$bundle/bin/$name" 2>&1) || [[ $? -eq 2 ]] ||
            die "extracted $name failed to print its usage"
        grep -qF -- 'usage: portstamp-worker-extract' <<<"$usage_text" ||
            die "extracted $name did not print its usage"
    else
        usage_text=$("$extract/$bundle/bin/$name" --help 2>&1) ||
            die "extracted $name --help failed: $usage_text"
        case $name in
            portstamp-audit | portstamp-tui | portstamp-waiver) grep -qF -- '--socket' <<<"$usage_text" ;;
            portstamp-uploader) grep -qF -- '--jobd-socket' <<<"$usage_text" ;;
            portstamp-jobd) grep -qF -- '--intake' <<<"$usage_text" ;;
            portstamp-mediad) grep -qF -- '--allowlist' <<<"$usage_text" ;;
            portstamp-import-definitions) grep -qF -- '--bundle' <<<"$usage_text" ;;
            *) die "no --help assertion for $name; add one for every allowlisted binary" ;;
        esac || die "extracted $name --help does not describe itself"
    fi
done

# --- publish --------------------------------------------------------------------------------

install -m 644 -- "$work/$tarball" "$out_dir/$tarball"
(cd -- "$out_dir" && sha256sum -- "$tarball" | sed 's/  / /' >"$checksum")
[[ $(wc -l <"$out_dir/$checksum") -eq 1 ]] || die "checksum sidecar is malformed"
(cd -- "$out_dir" && sha256sum --quiet --check --status "$checksum") ||
    { rm -f -- "$out_dir/$tarball" "$out_dir/$checksum"; die "checksum sidecar does not verify"; }
printf '%s\n' "$out_dir/$tarball" "$out_dir/$checksum"
