# Portstamp

Portstamp stages files from a local intake directory, extracts supported archives under resource limits, and scans the originals and derived files with ClamAV. The Linux console shows coverage, disposition, and receipts. Portstamp does not encrypt its own storage; provision the quarantine volume separately.

**Report only.** A scan is not a malware-free certification. A signed waiver records a decision but does not change scan coverage or release a held job. Portstamp has no upload or delivery workflow.

## Linux release

[GitHub Releases](https://github.com/nephilus/portstamp/releases) publishes an application-only tarball for x86-64 Linux, built on Ubuntu 24.04. It contains jobd, the operator and approver TUI, the extraction worker, the waiver CLI, the definitions importer, and license notices. It does not include an OS image, scanner, definitions, account setup, or service units.

Verify and unpack the two downloaded assets together:

```sh
sha256sum --check portstamp-0.1.1-linux-x86_64.tar.gz.sha256
tar -xzf portstamp-0.1.1-linux-x86_64.tar.gz
```

The checksum detects corruption; it does not authenticate an offline update. Establish the source of the expected checksum before moving the package to a disconnected host.

### Runtime requirements

- Linux x86-64 with glibc compatible with Ubuntu 24.04, user namespaces, and `/usr/bin/bwrap`.
- `libarchive.so.13` and ClamAV 1.5.4. jobd uses `clamscan` and defaults to the `clamd` backend. Use `--clamscan`, `--clamd` and `--lib-dir` if the pinned scanner is installed outside the system paths.
- `/usr/bin/openssl` for signed definitions and waiver operations. Bring a compatible definitions set separately; Portstamp does not download it. `portstamp-import-definitions --help` describes the signed offline import.
- An 80×24 or larger terminal. Launch the operator console with `portstamp-tui --socket PATH`. For a two-account test, configure jobd with `--operator-uid`, `--approver-uid` and `--waiver-trust`, and launch the approver console as the separate account with `portstamp-tui --socket PATH --approver-key PATH`. See `portstamp-jobd --help` for the socket directory and intake permissions.

## Develop and test

Use Rust 1.88 or newer, Python 3.10 or newer, and tmux. Run with synthetic fixtures only. `just dev` opens the development console; `just check`, `just test-fast` and `just test-integration` run the local checks. The integration tests read `PORTSTAMP_CLAMSCAN`, `PORTSTAMP_CLAMD` and `PORTSTAMP_LIB_DIR` when the pinned scanner is not at the default paths.

On a disposable Linux test host with root access, `sudo --preserve-env=PORTSTAMP_CLAMSCAN,PORTSTAMP_LIB_DIR unshare --net python3 -B tests/approval.py --roles` runs the synthetic waiver flow under three distinct numeric UIDs. Build debug binaries first. The proof does not create accounts or configure login services. It is not a substitute for testing the actual laptop.

## Build and publish

Install [cargo-about 0.9.3](https://github.com/EmbarkStudios/cargo-about/releases/tag/0.9.3), then run:

```sh
cargo fetch --locked
cargo build --locked --release --bins
scripts/package-release.sh 0.1.1 target dist
```

`cargo fetch --locked` resolves the whole lockfile, including packages that are not built on Linux, because the offline license collection reads every locked package. Use the version in `Cargo.toml`. The script packages the five executables and notices, then checks the archive and runs the extracted binaries without requiring a scanner. For GitHub publishing, push an annotated tag such as `v0.1.1` on a commit reachable from `main`. The release workflow checks the tag against `Cargo.toml`, runs CI, and publishes the archive and checksum only after the checks pass.

Portstamp is licensed under [Apache-2.0](LICENSE). The archive also includes notices for bundled dependencies.
