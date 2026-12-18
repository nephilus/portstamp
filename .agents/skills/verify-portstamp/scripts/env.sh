# Sourced by the verify-portstamp wrappers. Any proof that scans must export the pinned
# ClamAV 1.5.4 tools and their private library directory. Prefer an existing legacy tree;
# otherwise use the cache written by scripts/preflight.sh (PORTSTAMP_PREFLIGHT_ROOT or
# ~/.local/share/portstamp-clamav).
if [[ -x /var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local/bin/clamscan ]]; then
    PINNED_CLAMAV_ROOT=/var/tmp/portstamp-pinned-tools/clamav-1.5.4/usr/local
else
    PINNED_CLAMAV_ROOT=${PORTSTAMP_PREFLIGHT_ROOT:-$HOME/.local/share/portstamp-clamav}/usr/local
fi

export PORTSTAMP_CLAMSCAN="${PORTSTAMP_CLAMSCAN:-$PINNED_CLAMAV_ROOT/bin/clamscan}"
export PORTSTAMP_CLAMD="${PORTSTAMP_CLAMD:-$PINNED_CLAMAV_ROOT/sbin/clamd}"
export PORTSTAMP_LIB_DIR="${PORTSTAMP_LIB_DIR:-$PINNED_CLAMAV_ROOT/lib}"
export LD_LIBRARY_PATH="$PORTSTAMP_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
