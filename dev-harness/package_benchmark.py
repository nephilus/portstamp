"""Build the offline benchmark bundle: one self-contained Python zipapp.

`python3 dev-harness/package_benchmark.py --out DIR` writes `DIR/benchmark.pyz`, an executable
zipapp holding `benchmark.py`, `benchmark_cases.py` and `jobd_client.py`. It runs with the target
machine's own Python 3 standard library (`python3 benchmark.pyz ...` or `./benchmark.pyz ...`):
no network, no package index, no installation, no third-party module. The builder itself needs
only the Python 3 standard library and the three sources next to it, and it refuses to build
from anything but those three files.

Bundle prerequisites on the offline machine:

- Python 3.11 or newer, standard library only.
- The portstamp release binaries under `--bins`: `portstamp-jobd` and `portstamp-worker-extract`
  (plus `portstamp-import-definitions` when a signed definitions bundle is imported first).
- A pinned ClamAV 1.5.4 installation: `clamscan` (and `clamd` for the default backend), plus the
  bundled libarchive when `--lib-dir` is used.
- Bubblewrap (`/usr/bin/bwrap`), which jobd uses for every isolated worker.
- Signature-verified definitions: either a directory of `.cvd`/`.ndb` files passed with
  `--definitions`, or an activated offline store passed with `--definitions-store`. Nothing in
  the bundle fetches or updates definitions; import them with the release's
  `portstamp-import-definitions` before the run.
- A dedicated benign intake directory and a workspace on the spool disk under test, with room
  for the originals, the expansion allowance, one chunk of scan scratch and headroom.

Reproducible command (same sources, same output bytes):

    python3 dev-harness/package_benchmark.py --out build/offline-benchmark

Then, on the disconnected machine:

    ./benchmark.pyz prepare sql-csv --intake /srv/bench/intake --bytes 10000000000
    ./benchmark.pyz baseline --intake /srv/bench/intake --workspace /srv/bench/spool
    ./benchmark.pyz run --intake /srv/bench/intake --workspace /srv/bench/spool \\
        --bins /opt/portstamp/bin --definitions /srv/bench/definitions \\
        --expanded-limit 11000000000 --file-limit 4096 --depth-limit 6 \\
        --worker-timeout-secs 1800 --max-job-secs 86400 --definitions-max-age-secs 31536000 --repeat 1 \\
        > /srv/bench/run.jsonl


`--definitions-max-age-secs` is not optional: jobd defaults to 60 s, and a definitions
set carried to the disconnected machine is older than that by construction, so every
job would hold with an `expired` decision. Pass the agreed freshness window for the
run's evidence policy (the example uses one year, matching the aorus1 100 GB runs).
The quotas above admit the sql-csv corpus: 10,000,000,000 bytes of unpacked payload plus the
archive framing the extractor also charges, 1000 wide members plus the nested leaves, depth 6,
and a worker deadline long enough for a 1.6 GB chunked leaf on the target disk. jobd admission
wants originals + expanded-limit + one chunk + 64 MiB free on the state disk. `--scan-limit`
stays at the engine default (1.5 GB); do not raise it, the chunk path is part of what the run
measures.

The archive is written with fixed member metadata (2018-01-01, mode 0644, no extra fields) and
the members are sorted, so two builds from the same sources are byte-identical.
"""

import argparse
import hashlib
import pathlib
import sys
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
MEMBERS = ('benchmark.py', 'benchmark_cases.py', 'jobd_client.py')
# The zipapp entry point delegates to the same CLI as the source invocation.
MAIN = '__main__.py'
ENTRYPOINT = b'from benchmark import main\n\nraise SystemExit(main())\n'
OUTPUT = 'benchmark.pyz'
FIXED_TIME = (2018, 1, 1, 0, 0, 0)
# zipapp expects a shebang naming an interpreter that exists on the target.
SHEBANG = b'#!/usr/bin/env python3\n'


def build(sources, out):
    """Writes `out` from `sources` (name -> bytes) and returns its SHA-256."""
    out.parent.mkdir(parents=True, exist_ok=True)
    temporary = out.with_suffix(out.suffix + '.tmp')
    with temporary.open('wb') as stream:
        stream.write(SHEBANG)
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in {**sources, MAIN: ENTRYPOINT}.items():
                info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                info.create_system = 3
                archive.writestr(info, data)
    temporary.chmod(0o755)
    temporary.replace(out)
    return hashlib.sha256(out.read_bytes()).hexdigest()


def read_sources():
    sources = {}
    for name in MEMBERS:
        path = HERE / name
        data = path.read_bytes()
        # A byte-compiled cache or a stray module must never slip into the bundle.
        if not data.startswith(b'"""') and not data.startswith(b'#'):
            raise ValueError(f'{path} does not look like a Python source file')
        sources[name] = data
    return sources


def check(path, sources):
    """Reads the built archive back and proves every member is present and intact."""
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if names != list(MEMBERS) + [MAIN]:
            raise ValueError(f'unexpected archive members: {names}')
        for name in MEMBERS:
            if archive.read(name) != sources[name]:
                raise ValueError(f'{name} differs from its source')
        if archive.read(MAIN) != ENTRYPOINT:
            raise ValueError(f'{MAIN} differs from the benchmark entry point')
        if archive.testzip() is not None:
            raise ValueError('archive member failed its CRC check')
    with path.open('rb') as stream:
        if stream.read(len(SHEBANG)) != SHEBANG:
            raise ValueError('archive shebang is missing')


def main():
    app = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    app.add_argument('--out', required=True, type=pathlib.Path,
                     help=f'directory to write {OUTPUT} into')
    app.add_argument('--check-only', action='store_true',
                     help=f'verify an existing {OUTPUT} in --out instead of building it')
    args = app.parse_args()
    target = args.out / OUTPUT
    sources = read_sources()
    if args.check_only:
        check(target, sources)
        print(f'{target}: verified {len(MEMBERS)} members', file=sys.stderr)
        return 0
    digest = build(sources, target)
    check(target, sources)
    print(f'{target} sha256={digest} members={",".join(MEMBERS)}', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
