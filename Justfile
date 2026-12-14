dev:
    cargo build --locked --bins
    bash dev-harness/run.sh

check:
    cargo fmt --all --check
    cargo clippy --locked --all-targets -- -D warnings

test-fast:
    cargo test --locked --lib --bins

test-integration:
    cargo build --locked --bins
    python3 -B tests/pipeline.py
    python3 -B tests/audit.py
    python3 -B tests/waiver.py
    python3 -B tests/release.py
    python3 -B tests/oci.py
    python3 -B tests/s3.py
    python3 -B tests/approval.py
    python3 -B tests/usb.py

package version:
    cargo fetch --locked
    cargo build --locked --release --bins
    bash scripts/package-release.sh {{quote(version)}} target dist
