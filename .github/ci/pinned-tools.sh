# Sourced by ci.yml and release.yml: the exact tool inputs both workflows share.
#
# The ClamAV package is Cisco's own upstream build for the pinned engine, not a distribution
# package, so the proof runs the same 1.5.4 the application pins. Its binaries link only libc and
# the libraries shipped beside them, and the application mounts that directory at /libs for every
# isolated tool, so nothing else has to be installed for it.

CLAMAV_VERSION=1.5.4
CLAMAV_DEB=clamav-${CLAMAV_VERSION}.linux.x86_64.deb
CLAMAV_DEB_SHA256=28d6efc5b4423e7830c3559339552eb53870a9eac51ac4efb37d60530d329886
CLAMAV_DEB_URL=https://github.com/Cisco-Talos/clamav/releases/download/clamav-${CLAMAV_VERSION}/${CLAMAV_DEB}

CARGO_ABOUT_VERSION=0.9.3
CARGO_ABOUT_TARBALL=cargo-about-${CARGO_ABOUT_VERSION}-x86_64-unknown-linux-musl.tar.gz
CARGO_ABOUT_SHA256=3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4
CARGO_ABOUT_URL=https://github.com/EmbarkStudios/cargo-about/releases/download/${CARGO_ABOUT_VERSION}/${CARGO_ABOUT_TARBALL}

# Ubuntu packages needed by the synthetic integration tests.
APT_TOOLS=(bubblewrap tmux openssl libarchive13t64)

# Downloads one release asset, checks the digest pinned above, and leaves it at $2.
fetch_pinned() {
    local url=$1 sha256=$2 out=$3
    curl --fail --silent --show-error --location --retry 3 --output "$out" "$url"
    echo "$sha256  $out" | sha256sum --check --strict -
}

# Unpack the pinned package without installing a daemon or a definitions updater.
install_clamav() {
    local root=$1 deb=$RUNNER_TEMP/$CLAMAV_DEB
    fetch_pinned "$CLAMAV_DEB_URL" "$CLAMAV_DEB_SHA256" "$deb"
    mkdir -p "$root"
    dpkg-deb --extract "$deb" "$root"
    chmod -R a+rX "$root"
    local lib=$root/usr/local/lib
    [[ $(LD_LIBRARY_PATH=$lib "$root/usr/local/bin/clamscan" --version) == "ClamAV $CLAMAV_VERSION" ]]
    [[ $(LD_LIBRARY_PATH=$lib "$root/usr/local/sbin/clamd" --config-file=/dev/null --version \
        | tail -n 1) == "ClamAV $CLAMAV_VERSION" ]]
    # The proofs read these from the environment; later steps get them through GITHUB_ENV.
    export PORTSTAMP_CLAMSCAN=$root/usr/local/bin/clamscan
    export PORTSTAMP_CLAMD=$root/usr/local/sbin/clamd
    export PORTSTAMP_LIB_DIR=$lib
    {
        echo "PORTSTAMP_CLAMSCAN=$PORTSTAMP_CLAMSCAN"
        echo "PORTSTAMP_CLAMD=$PORTSTAMP_CLAMD"
        echo "PORTSTAMP_LIB_DIR=$PORTSTAMP_LIB_DIR"
    } >>"$GITHUB_ENV"
}

# Install the notice generator into Cargo's usual bin directory.
install_cargo_about() {
    local tarball=$RUNNER_TEMP/$CARGO_ABOUT_TARBALL
    fetch_pinned "$CARGO_ABOUT_URL" "$CARGO_ABOUT_SHA256" "$tarball"
    tar --extract --gzip --file "$tarball" --directory "$RUNNER_TEMP"
    install -D -m 0755 "$RUNNER_TEMP/cargo-about-$CARGO_ABOUT_VERSION-x86_64-unknown-linux-musl/cargo-about" \
        "${CARGO_HOME:-$HOME/.cargo}/bin/cargo-about"
    [[ $(cargo about --version) == "cargo-about $CARGO_ABOUT_VERSION" ]]
}
