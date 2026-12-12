"""Benchmark the real report-only job runner on a dedicated benign corpus.

Use prepare to make a synthetic corpus or supply your own flat directory. Put
--workspace on the spool disk under test. Run baseline separately so its I/O
does not warm the same timed run. --cache-label records your procedure; it does
not flush caches. Redirect run's stdout to a JSONL file for comparison.

Job timings use a monotonic clock. clamd startup is measured separately when
it runs, for the whole-file daemon (engine_startup) and the chunk daemon
(chunk_engine_startup); clamscan process startup is included in scan time. Resource peaks are
sampled, and process-tree RSS can count shared pages more than once. Throughput
reports input handled, not bytes proven fully inspected.
Executable hashes are computed before timing; keep the binaries fixed during
the run. This reads the binaries but does not touch the intake payload.

For sql-csv, --bytes sets the total size of final payload files after unpacking,
excluding archive framing and intermediate containers. prepare reports this
separately from the physical intake size. --count sets the number of files for
mixed or payload leaves for nested; sql-csv always writes six originals.

Packaging: `python3 dev-harness/package_benchmark.py` builds a self-contained, offline zipapp
(`benchmark.pyz`) that runs this tool with the target Python 3 standard library only. See the
script's docstring for the bundle prerequisites and the reproducible command.
"""

import argparse
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

from benchmark_cases import SQL_CSV_TOP_LEVEL, prepare, sql_csv_payload_bytes
from jobd_client import call

MIB = 1024 * 1024
PROJECT = Path(__file__).resolve().parents[1]
TERMINAL = {'reported', 'failed', 'cancelled'}
LOG_PREFIX = 'portstamp-benchmark '
SCAN_TIMING_PREFIX = 'portstamp-scan-timings '
# The chunk daemon starts only when a batch has an oversized leaf, so its startup is optional
# like the whole-file daemon's.
OPTIONAL_PHASES = ('engine_startup', 'chunk_engine_startup')
PHASES = ('staging', 'extraction', 'freeze', 'definitions_snapshot', 'engine_startup',
          'chunk_engine_startup', 'scan', 'report_commit')
POLL_SECS = 0.025
SAMPLE_SECS = 0.1
SELECTION_LIMIT = 16  # The job protocol's maximum selections per job.


def emit(row):
    print(json.dumps(row, sort_keys=True, allow_nan=False), flush=True)


def positive(text):
    number = int(text)
    if number <= 0:
        raise argparse.ArgumentTypeError('must be positive')
    return number


def folder(path):
    path = path.resolve(strict=True)
    if not path.is_dir():
        raise ValueError(f'not a directory: {path}')
    return path


def corpus(path):
    files = []
    for entry in sorted(path.iterdir()):
        if entry.name.startswith('.'):
            continue
        info = entry.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f'intake must contain only regular files: {entry.name!r}')
        if not entry.name.isascii() or not entry.name.isprintable() or '\\' in entry.name:
            raise ValueError(f'use printable ASCII fixture names without backslashes: {entry.name!r}')
        files.append((entry.name, info.st_size))
    if not files:
        raise ValueError('intake contains no benchmark files')
    return files


def hosts(intake, workspace):
    model = next((line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines()
                  if line.startswith('model name')), platform.machine())
    return {'kernel': platform.release(), 'architecture': platform.machine(), 'cpu_model': model,
            'logical_cpus': len(os.sched_getaffinity(0)),
            'memory_bytes': os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE'),
            'intake_device': intake.stat().st_dev, 'spool_device': workspace.stat().st_dev}


def reply(socket, command, variant, *, timeout=2, **fields):
    result = call(socket, command, reply_timeout=timeout, **fields)
    if 'Error' in result:
        raise RuntimeError(f'{command}: {result["Error"]}')
    if not isinstance(result, dict) or variant not in result:
        raise RuntimeError(f'{command}: unexpected reply: {result!r}')
    return result[variant]


def until(check, deadline, message, proc=None, interval=POLL_SECS):
    while True:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f'jobd exited with status {proc.returncode}')
        result = check()
        if result is not None:
            return result
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(message)
        time.sleep(min(interval, left))


def selected(sock, files):
    needed = dict(files)
    tokens = {}
    offset = 0
    while True:
        page = reply(sock, 'Intake', 'Intake', offset=offset)
        for row in page['entries']:
            name = row['name']
            if name in needed:
                if row['bytes'] != needed[name]:
                    raise RuntimeError(f'benchmark corpus changed before submission: {name}')
                tokens[name] = row['token']
        if len(tokens) == len(needed):
            return [tokens[name] for name, _ in files]
        if not page['more'] or not page['entries']:
            raise RuntimeError('benchmark corpus changed before submission')
        offset += len(page['entries'])


def descendants_rss(root):
    """Read the process tree from host /proc. Shared pages can be counted more than once."""
    rss = 0
    pending = [root]
    seen = set()
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        proc = Path('/proc') / str(pid)
        try:
            rss += int((proc / 'statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')
        except (OSError, IndexError):  # short-lived subprocess exited during this sample
            continue
        for children in (proc / 'task').glob('*/children'):
            try:
                pending.extend(map(int, children.read_text().split()))
            except OSError:
                continue
    return rss


def scratch_bytes(state):
    size = 0
    for root in state.glob('portstamp-scan-*'):
        for directory, _, files in os.walk(root):
            for name in files:
                try:
                    info = (Path(directory) / name).lstat()
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    size += info.st_size
    return size


@contextmanager
def sample_resources(proc, state):
    # Sampled maxima, not kernel high-water marks.
    done = Event()
    peaks = {'samples': 0, 'sample_interval_ms': int(SAMPLE_SECS * 1000),
             'sampled_peak_tree_rss_bytes': None, 'sampled_peak_scan_scratch_bytes': None}

    def sample():
        while not done.is_set():
            for key, value in [('sampled_peak_tree_rss_bytes', descendants_rss(proc.pid)),
                               ('sampled_peak_scan_scratch_bytes', scratch_bytes(state))]:
                peaks[key] = max(peaks[key] or 0, value)
            peaks['samples'] += 1
            done.wait(SAMPLE_SECS)

    thread = Thread(target=sample, daemon=True)
    thread.start()
    try:
        yield peaks
    finally:
        done.set()
        thread.join()


def job_timings(log, job):
    observed = dict.fromkeys(PHASES)
    scan = None
    with log.open() as stream:
        for line in stream:
            if line.startswith(LOG_PREFIX):
                row = json.loads(line[len(LOG_PREFIX):])
                key = row['phase']
                if row['job'] == job and key in observed:
                    observed[key] = row['elapsed_ns']
            elif line.startswith(SCAN_TIMING_PREFIX):
                row = json.loads(line[len(SCAN_TIMING_PREFIX):])
                if row['job'] == job:
                    scan = row['scan_timings']
    return observed, scan


def receipt_metrics(receipt, files):
    actual = sorted((item['name'], item['bytes']) for item in receipt['originals'])
    if actual != files:
        raise RuntimeError('receipt originals do not match the benchmark batch')
    originals = receipt['originals']
    # Same corpus identity regardless of how the engine dispatched its work.
    if all(item['sha256'] for item in originals):
        members = sorted((item['name'], item['bytes'], item['sha256']) for item in originals)
        digest = hashlib.sha256(json.dumps(members, separators=(',', ':')).encode()).hexdigest()
    else:
        digest = None
    modes = Counter()
    coverage = Counter()
    runs = {'whole_file': Counter(), 'chunked': Counter()}
    run_bytes = dict.fromkeys(runs, 0)
    payload_bytes = payload_objects = 0
    for obj in receipt['objects']:
        modes[obj['scan_mode']] += 1
        coverage[obj['coverage']] += 1
        if obj['kind'] == 'leaf':
            payload_bytes += obj['bytes']
            payload_objects += 1
        evidence = obj['evidence']
        for mode, rows in [('whole_file', evidence['objects']), ('chunked', evidence['chunks'])]:
            for row in rows:
                runs[mode][row['outcome']] += 1
                run_bytes[mode] += row['length']
    derived = receipt['derived']['files']
    return {'corpus_batch_sha256': digest,
            'expanded_files': None if derived is None else len(derived),
            'expanded_bytes': None if derived is None else sum(row['bytes'] for row in derived),
            'payload_leaf_bytes': payload_bytes, 'payload_leaf_objects': payload_objects,
            'objects_by_scan_mode': dict(modes), 'objects_by_coverage': dict(coverage),
            'evidence_runs_by_outcome': runs, 'evidence_range_bytes': run_bytes,
            'objects_with_detection': sum(obj['detection'] for obj in receipt['objects']),
            'extraction_issues': sum(len(row['issues']) for row in receipt['extraction'])}


def command(args, sock, state):
    cmd = [args.jobd, '--extractor', args.extractor, '--socket', sock,
           '--intake', args.intake, '--state', state, '--benchmark-timings',
           '--scan-backend', args.scan_backend, '--clamscan', args.clamscan]
    for option in ('definitions', 'definitions_store', 'clamd', 'lib_dir', 'scan_workers', 'scan_limit',
                   'chunk_size', 'chunk_overlap', 'expanded_limit', 'file_limit', 'depth_limit',
                   'worker_timeout_secs', 'definitions_max_age_secs'):
        value = getattr(args, option)
        if value is not None:
            cmd.extend(['--' + option.replace('_', '-'), str(value)])
    return cmd


def measure(args, root, files, row):
    state, sock, log = (root / name for name in ('state', 'jobd.sock', 'jobd.log'))
    if len(os.fsencode(sock)) >= 108:
        raise ValueError('workspace path is too long for the jobd Unix socket')
    with log.open('wb') as stream, subprocess.Popen(command(args, sock, state), stdout=stream, stderr=stream) as proc:
        try:
            def ready():
                try:
                    reply(sock, 'Active', 'Active')
                except (OSError, EOFError):
                    return None
                return True

            until(ready, time.monotonic() + 15, 'jobd did not start', proc)
            selection = selected(sock, files)
            with sample_resources(proc, state) as peaks:
                row['resources'] = peaks
                started = time.monotonic_ns()
                job = reply(sock, 'Start', 'Accepted', selected=selection)['job']
                row['job'] = job

                def terminal():
                    status = reply(sock, 'Status', 'Status', job=job)
                    if status is not None and status['processing'] in TERMINAL:
                        return status
                    return None

                status = until(terminal, time.monotonic() + args.max_job_secs, 'job did not reach terminal state', proc)
                terminal_at = time.monotonic_ns()
                row.update({key: status[key] for key in ('processing', 'coverage', 'disposition', 'detail')})
                name = reply(sock, 'Export', 'Exported', timeout=args.max_job_secs, job=job)['name']
                exported_at = time.monotonic_ns()
            row['elapsed_ns'] = {'submit_to_terminal_observed': terminal_at - started,
                                 'terminal_observed_to_receipt_exported': exported_at - terminal_at,
                                 'submit_to_receipt_exported': exported_at - started}
            if Path(name).name != name or not name.startswith(f'job-{job}-'):
                raise RuntimeError('unexpected receipt name from jobd')
            receipt = json.loads((state / 'receipts' / name).read_text())
            row['application'] = receipt['application']
            row['scanner'] = receipt['scanner']
            row['decision'] = receipt['decision']
            row['derived_status'] = receipt['derived_status']
            row.update(receipt_metrics(receipt, files))
            # The temp state is removed the moment `measure` returns, so external
            # watchers race the cleanup and lose receipts. Copy the exported
            # receipt out here, durably, while it is guaranteed to exist.
            if args.receipts is not None:
                keep = args.receipts / f"repeat{row['repeat']}-batch{row['batch']}-{name}"
                keep.write_bytes((state / 'receipts' / name).read_bytes())
            if status['processing'] == 'reported':
                def complete_phases():
                    observed, scan = job_timings(log, job)
                    return (observed, scan) if observed['report_commit'] is not None else None

                observed, scan = until(complete_phases, time.monotonic() + 2,
                                       'jobd omitted report_commit timing', proc)
                if any(observed[k] is None for k in PHASES if k not in OPTIONAL_PHASES):
                    raise RuntimeError(f'incomplete jobd timings: {observed}')
                row['phase_elapsed_ns'] = observed
                seconds = (exported_at - started) / 1_000_000_000
                row['workflow_input_mib_per_sec'] = row['input_bytes'] / MIB / seconds
                row['workflow_input_files_per_min'] = len(files) * 60 / seconds
            else:
                row['phase_elapsed_ns'], scan = job_timings(log, job)
            if scan is not None:
                # Backend call durations are cumulative, not a substitute for scan wall time.
                row['scan_timings'] = scan
        except (OSError, EOFError, ValueError, RuntimeError, KeyError) as exc:
            with log.open('rb') as stream:
                stream.seek(max(0, log.stat().st_size - 8192))
                diagnostics = stream.read().decode(errors='replace').strip()
            if 'job' not in row:
                raise RuntimeError(f'{exc}\n{diagnostics}') from exc
            row['runner_error'] = str(exc)
            row['phase_elapsed_ns'], _ = job_timings(log, row['job'])
            if diagnostics:
                print(diagnostics, file=sys.stderr)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def run(args):
    workspace = folder(args.workspace)
    args.bins = folder(args.bins)
    if args.receipts is None:
        args.receipts = workspace / 'receipts'
    args.receipts.mkdir(parents=True, exist_ok=True)
    args.jobd = (args.bins / 'portstamp-jobd').resolve(strict=True)
    args.extractor = (args.bins / 'portstamp-worker-extract').resolve(strict=True)
    if args.scan_backend == 'clamd' and args.clamd is None:
        args.clamd = Path('/usr/sbin/clamd')
    for name in ('definitions', 'definitions_store', 'clamscan', 'clamd', 'lib_dir'):
        path = getattr(args, name)
        if path is not None:
            setattr(args, name, path.resolve(strict=True))
    files = corpus(args.intake)
    if len(files) > SELECTION_LIMIT and args.batch_size is None:
        raise ValueError(f'jobd accepts at most {SELECTION_LIMIT} files per job; set --batch-size to opt into separate jobs')
    batch_size = args.batch_size or SELECTION_LIMIT
    hardware = hosts(args.intake, workspace)
    executables = {'jobd': args.jobd, 'extractor': args.extractor, 'clamscan': args.clamscan}
    if args.scan_backend == 'clamd':
        executables['clamd'] = args.clamd
    binary_sha256 = {}
    for name, path in executables.items():
        with path.open('rb') as binary:
            binary_sha256[name] = hashlib.file_digest(binary, 'sha256').hexdigest()
    for repeat in range(1, args.repeat + 1):
        for offset in range(0, len(files), batch_size):
            batch = files[offset:offset + batch_size]
            row = {'format': 'portstamp-benchmark/1', 'profile': args.profile,
                   'cache_label': args.cache_label, 'hardware': hardware,
                   'binary_sha256': binary_sha256,
                   'scan_backend_requested': args.scan_backend,
                   'definitions_source': 'store' if args.definitions_store else 'directory',
                   'repeat': repeat, 'batch': offset // batch_size + 1,
                   'batch_count': (len(files) + batch_size - 1) // batch_size,
                   'input_files': len(batch), 'input_bytes': sum(size for _, size in batch)}
            with tempfile.TemporaryDirectory(dir=workspace, prefix='.psbench-') as path:
                measure(args, Path(path), batch, row)
            emit(row)
            if 'runner_error' in row or row['processing'] != 'reported':
                return 1
    return 0


def prepare_command(args):
    args.intake.mkdir(parents=True, exist_ok=True)
    if args.intake.is_symlink():
        raise ValueError('prepare requires a real intake directory')
    defaults = {'mixed': (12, MIB), 'nested': (6, MIB), 'oversized': (1, 4 * MIB),
                'sql-csv': (SQL_CSV_TOP_LEVEL, 10_000_000_000)}
    count, size = defaults[args.workload]
    prepare(args.intake, args.workload, count=args.count or count, total_bytes=args.bytes or size)
    files = corpus(args.intake)
    physical = sum(size for _, size in files)
    row = {'format': 'portstamp-benchmark-corpus/1', 'workload': args.workload,
           'input_files': len(files), 'input_bytes': physical}
    if args.workload == 'sql-csv':
        logical = sql_csv_payload_bytes(args.intake)
        if logical != (args.bytes or size):
            raise RuntimeError(f'payload bytes {logical} do not match the requested {args.bytes or size}')
        row['logical_bytes'] = logical
    emit(row)
    return 0


def baseline(args):
    intake, workspace = folder(args.intake), folder(args.workspace)
    files = corpus(intake)
    if shutil.disk_usage(workspace).free < sum(size for _, size in files):
        raise ValueError('insufficient workspace space for the baseline copy')
    buf = bytearray(MIB)
    data = memoryview(buf)
    members = []
    with tempfile.TemporaryDirectory(dir=workspace, prefix='.psbase-') as target:
        started = time.monotonic_ns()
        for name, expected in files:
            digest = hashlib.sha256()
            count = 0
            with (intake / name).open('rb', buffering=0) as src, (Path(target) / name).open('xb') as dst:
                while (n := src.readinto(buf)):
                    dst.write(data[:n])
                    digest.update(data[:n])
                    count += n
                dst.flush()
                os.fsync(dst.fileno())
            if expected != count:
                raise RuntimeError(f'benchmark corpus changed during baseline: {name}')
            members.append((name, count, digest.hexdigest()))
        fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        elapsed = time.monotonic_ns() - started
    size = sum(count for _, count, _ in members)
    emit({'format': 'portstamp-copy-baseline/1', 'cache_label': args.cache_label,
          'hardware': hosts(intake, workspace), 'input_files': len(members), 'input_bytes': size,
          'elapsed_ns': elapsed, 'mib_per_sec': size / MIB / (elapsed / 1_000_000_000),
          'corpus_batch_sha256': hashlib.sha256(json.dumps(members, separators=(',', ':')).encode()).hexdigest()})
    return 0


def parser():
    app = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = app.add_subparsers(dest='command', required=True)
    fixture = sub.add_parser('prepare', help='write a deterministic synthetic corpus into an empty directory')
    fixture.add_argument('workload', choices=['mixed', 'nested', 'oversized', 'sql-csv'])
    fixture.add_argument('--intake', required=True, type=Path)
    fixture.add_argument('--count', type=positive,
                         help='top-level mixed files, payload leaves for nested, or exactly 6 for sql-csv')
    fixture.add_argument('--bytes', type=positive,
                         help='payload size; sql-csv counts unpacked leaves (default: 10 GB)')
    fixture.set_defaults(action=prepare_command)
    speed = sub.add_parser('baseline', help='measure copy, SHA-256, and fsync without invoking jobd')
    bench = sub.add_parser('run', help='run a real jobd and emit one JSON line per accepted job')
    for command_parser in (speed, bench):
        command_parser.add_argument('--intake', required=True, type=Path, help='dedicated benign flat corpus directory')
        command_parser.add_argument('--workspace', required=True, type=Path, help='existing directory on the target spool filesystem')
        command_parser.add_argument('--cache-label', default='unspecified', help='recorded only; the runner does not flush the OS cache')
    speed.set_defaults(action=baseline)
    bench.set_defaults(action=run)
    bench.add_argument('--bins', type=Path, default=PROJECT / 'target' / 'release')
    bench.add_argument('--profile', default='local', help='label the workload and deployment profile')
    bench.add_argument('--scan-backend', choices=['clamd', 'clamscan'], default='clamd')
    bench.add_argument('--clamscan', type=Path, default=Path('/usr/bin/clamscan'))
    bench.add_argument('--clamd', type=Path)
    bench.add_argument('--lib-dir', type=Path)
    definitions = bench.add_mutually_exclusive_group(required=True)
    definitions.add_argument('--definitions', type=Path)
    definitions.add_argument('--definitions-store', type=Path)
    bench.add_argument('--repeat', type=positive, default=1)
    bench.add_argument('--batch-size', type=int, choices=range(1, SELECTION_LIMIT + 1), metavar='1..16',
                       help='split the corpus into separate jobs; not equivalent to one large batch')
    bench.add_argument('--max-job-secs', type=positive, default=900)
    bench.add_argument('--receipts', type=Path,
                       help='copy every exported job receipt here before the per-batch temp state is removed (default: WORKSPACE/receipts)')
    bench.add_argument('--scan-workers', type=int, choices=range(1, 5))
    bench.add_argument('--chunk-overlap', type=int)
    for option in ('scan-limit', 'chunk-size', 'expanded-limit', 'file-limit', 'depth-limit',
                   'worker-timeout-secs', 'definitions-max-age-secs'):
        bench.add_argument('--' + option, type=positive)
    return app


def main():
    app = parser()
    args = app.parse_args()
    try:
        return args.action(args)
    except (OSError, EOFError, RuntimeError, ValueError) as exc:
        app.exit(1, f'benchmark: {exc}\n')


if __name__ == '__main__':
    sys.exit(main())
