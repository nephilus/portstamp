from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import warnings
import zipfile

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'dev-harness'))
from fixtures import DEFINITION, populate, tar_bytes
import benchmark_cases

import jobd_client

BINS = Path(os.environ.get('CARGO_TARGET_DIR', PROJECT / 'target')).resolve() / 'debug'
CLAMSCAN = Path(os.environ.get('PORTSTAMP_CLAMSCAN', '/usr/bin/clamscan')).resolve()
LIB_DIR = os.environ.get('PORTSTAMP_LIB_DIR')
# A pathname long enough that tarfile must emit a PAX extended header rather than
# splitting it into a ustar prefix+name pair.
PAX_LONG_NAME = 'pax/' + 'segment-' * 15 + 'leaf.txt'
# Daemon proofs require the pinned clamd from the same package as clamscan.
CLAMD = Path(os.environ['PORTSTAMP_CLAMD']).resolve() if os.environ.get('PORTSTAMP_CLAMD') else None
# The fixed cumulative CPU budget every private clamd process runs its whole life under: a
# startup wall-clock deadline is a different limit and never stands in for it.
CLAMD_CPU_BUDGET_SECS = 3600
# The fixed address space every isolated tool's RLIMIT_AS starts from, before the engine's own
# scan budget is added once per scan the process answers at the same time.
SCAN_ADDRESS_SPACE_BASE = 2 * 1024 * 1024 * 1024


def scan_address_space(max_scan_bytes, workers):
    # The same contract the controller captures: base plus one MaxScanSize per concurrent scan.
    return SCAN_ADDRESS_SPACE_BASE + max_scan_bytes * workers


def poll(fn, timeout=12, interval=0.025):
    until = time.monotonic() + timeout
    while True:
        result = fn()
        if result is not None:
            return result
        if time.monotonic() >= until:
            raise AssertionError('timed out waiting for ' + fn.__name__)
        time.sleep(interval)


class Daemon:
    def __init__(self, root):
        self.root = root
        self.intake, self.definitions = populate(root)
        self.socket = root / 'jobd.sock'
        self.log = root / 'jobd.log'
        self.proc = None

    def start(self, *extra, scan_limit=65536, timeout=5, expanded_limit=262144, file_limit=None,
              clamscan=CLAMSCAN, clamd=None, clamd_limit=None, definitions_age=3600, env=None,
              preexec_fn=None):
        # A proof that needs a different cutoff, worker timeout, quota or scanner passes it
        # here: repeating the flag in `extra` would make clap reject the duplicate argument.
        args = [str(BINS / 'portstamp-jobd'), '--socket', str(self.socket),
                '--intake', str(self.intake), '--state', str(self.root / 'state'),
                '--definitions', str(self.definitions), '--clamscan', str(clamscan),
                '--scan-limit', str(scan_limit), '--chunk-overlap', '1024',
                '--expanded-limit', str(expanded_limit), '--depth-limit', '3',
                '--worker-timeout-secs', str(timeout),
                '--definitions-max-age-secs', str(definitions_age)]
        if file_limit is not None:
            args += ['--file-limit', str(file_limit)]
        if clamd is not None:
            args += ['--clamd', str(clamd)]
        else:
            args += ['--scan-backend', 'clamscan']
        if clamd_limit is not None:
            args += ['--clamd-scan-limit', str(clamd_limit)]
        if LIB_DIR:
            args += ['--lib-dir', LIB_DIR]
        args += extra
        with self.log.open('ab') as log:
            self.proc = subprocess.Popen(args, stdout=log, stderr=log, env=env,
                                         preexec_fn=preexec_fn)

        def listening():
            if self.proc.poll() is not None:
                raise AssertionError(self.log.read_text())
            try:
                self.call('Active')
                return True
            except (OSError, EOFError):
                return None

        poll(listening)

    def close(self, kill=False):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.kill() if kill else self.proc.terminate()
        self.proc.wait(timeout=5)
        self.proc = None

    def call(self, cmd, *, reply_timeout=2, **fields):
        return jobd_client.call(self.socket, cmd, reply_timeout=reply_timeout, **fields)

    def submit(self, *names):
        entries = {}
        offset = 0
        while True:
            page = self.call('Intake', offset=offset)['Intake']
            entries.update((row['name'], row['token']) for row in page['entries'])
            if not page['more']:
                break
            offset += len(page['entries'])
        return self.call('Start', selected=[entries[name] for name in names])['Accepted']['job']

    def status(self, job):
        return self.call('Status', job=job)['Status']

    def finish(self, job, expected='reported'):
        def reported():
            status = self.status(job)
            if status and status['job'] == job and status['processing'] in ('reported', 'failed', 'cancelled'):
                return status
            return None

        status = poll(reported)
        assert status['processing'] == expected, status
        return status

    def scan(self, *names):
        return self.finish(self.submit(*names))

    def await_terminal(self, job, timeout=12):
        # A private clamd takes seconds to load its definitions, so the caller may widen the wait.
        def terminal():
            status = self.status(job)
            if status and status['job'] == job and status['processing'] in ('reported', 'failed', 'cancelled'):
                return status
            return None

        return poll(terminal, timeout=timeout)

    def rows(self, job):
        entries = []
        while True:
            page = self.call('Objects', job=job, offset=len(entries))['Objects']
            entries.extend(page['entries'])
            if not page['more']:
                return entries

    def export(self, job, *, reply_timeout=2):
        name = self.call('Export', job=job, reply_timeout=reply_timeout)['Exported']['name']
        return json.loads((self.root / 'state' / 'receipts' / Path(name).name).read_text())


def write_zip(path, entries):
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        with zipfile.ZipFile(path, 'w') as archive:
            for name, data in entries:
                archive.writestr(name, data)


def replace_intake(daemon, folders):
    """Replace the populated flat intake with named first-level folders for root-folder mode."""
    intake = daemon.intake
    for item in intake.iterdir():
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item)
        else:
            item.unlink()
    for name, files in folders.items():
        folder = intake / name
        folder.mkdir()
        for relative, data in files:
            target = folder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)


def negative_fixtures(intake):
    write_zip(intake / 'traversal.zip', [('../escaped', b'no')])
    write_zip(intake / 'absolute.zip', [('/outside', b'no')])
    write_zip(intake / 'duplicate.zip', [('same', b'a'), ('same', b'b')])
    write_zip(intake / 'ancestor.zip', [('same', b'a'), ('same/member', b'b')])
    (intake / 'truncated.zip').write_bytes((intake / 'nested.zip').read_bytes()[:-15])
    (intake / 'corrupt.gz').write_bytes(gzip.compress(b'standalone')[:-5])
    (intake / 'expansion.gz').write_bytes(gzip.compress(b'x' * (262144 + 1)))
    deep = b'leaf'
    for i in range(5):
        deep = tar_bytes(f'level-{i}', deep)
    (intake / 'deep.tar').write_bytes(deep)
    (intake / 'unsupported.7z').write_bytes(b'7z\xbc\xaf\x27\x1c' + bytes(32))
    encrypted = bytearray((intake / 'duplicate.zip').read_bytes())
    for signature, field in ((b'PK\x03\x04', 6), (b'PK\x01\x02', 8)):
        start = encrypted.find(signature)
        while start != -1:
            encrypted[start + field] |= 1
            start = encrypted.find(signature, start + 4)
    (intake / 'encrypted.zip').write_bytes(encrypted)
    for name, kind in [('link', tarfile.SYMTYPE), ('hardlink', tarfile.LNKTYPE), ('fifo', tarfile.FIFOTYPE)]:
        with tarfile.open(intake / f'{name}.tar', 'w') as archive:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.linkname = 'elsewhere'
            archive.addfile(entry)
    (intake / 'escaped-link').symlink_to('notes.txt')
    os.mkfifo(intake / 'local-fifo')
    # A pathname over 100 characters forces a real PAX extended header (@PaxHeader,
    # typeflag 'x'); libarchive reports "POSIX pax interchange format". This is the
    # same record tar emits for members over the 8 GiB octal-size limit, exercised
    # here without a huge fixture. Written before the daemon starts because intake
    # is scanned once at startup. The raw-bytes assertions prove the archive really
    # carries the PAX record, so the extractor proof below cannot pass on a plain
    # ustar that split the name into prefix+name.
    pax_bytes = tar_bytes(PAX_LONG_NAME, b'PAX leaf.\n')
    assert b'@PaxHeader' in pax_bytes and b'path=' in pax_bytes, pax_bytes[:256]
    (intake / 'pax-long-path.tar').write_bytes(pax_bytes)


def assert_held(status):
    assert status['disposition'] == 'held', status
    assert status['coverage'] != 'complete_configured_inspection', status


def prove_pipeline(daemon):
    negative_fixtures(daemon.intake)
    marker = b'PORTSTAMP synthetic signature regression fixture'
    (daemon.intake / 'detected.txt').write_bytes(marker)
    with (daemon.definitions / 'report-only.ndb').open('a', encoding='ascii') as db:
        db.write(f'Portstamp.Dev.SyntheticMarker:0:*:{marker.hex()}\n')
    daemon.start()
    status = daemon.scan('nested.zip', 'empty.txt')
    assert status['coverage'] == 'complete_configured_inspection', status
    assert status['disposition'] == 'awaiting_authorization', status
    rows = daemon.rows(status['job'])
    assert any('item.txt' in part for row in rows for part in row['ancestry']), rows
    original = (daemon.intake / 'nested.zip').read_bytes()
    assert any(row['sha256'] == hashlib.sha256(original).hexdigest() for row in rows), rows
    receipt = daemon.export(status['job'])
    assert status['done'] == status['total'] == 2, status
    assert [row['sha256'] for row in receipt['objects']] == [row['sha256'] for row in rows], receipt
    assert any(
        obj['outcome'] == 'empty' for row in receipt['objects'] for obj in row['evidence']['objects']
    ), receipt
    assert {row['scan_mode'] for row in receipt['objects']} == {'whole_file'}, receipt
    # The daemon budget does not apply to separate clamscan invocations.
    assert 'clamd_cpu_budget_secs' not in receipt['scanner']['effective'], receipt['scanner']
    # Every inspection is its own clamscan child, so each process holds one scan's budget.
    effective = receipt['scanner']['effective']
    assert effective['whole_scan_address_space_bytes'] == scan_address_space(65536, 1), effective
    assert effective['chunk_scan_address_space_bytes'] == scan_address_space(2 * 65536, 1), effective
    print('PASS: nested extraction, empty file, exact staged digest and receipt', flush=True)

    detected = daemon.scan('detected.txt')
    assert_held(detected)
    rows = daemon.export(detected['job'])['objects']
    assert any(
        obj['outcome'] == 'detection'
        and any(name.startswith('Portstamp.Dev.SyntheticMarker') for name in obj['findings'])
        for row in rows for obj in row['evidence']['objects']
    ), rows
    print('PASS: real ClamAV detects a harmless custom test signature and holds the job', flush=True)

    status = daemon.scan('oversized.bin')
    assert status['coverage'] == 'partial', status
    assert_held(status)
    evidence = daemon.export(status['job'])
    chunk_rows = []

    def collect(value):
        if isinstance(value, dict):
            if 'offset' in value and ('length' in value or 'bytes' in value):
                chunk_rows.append(value)
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)

    collect(evidence)
    assert len(chunk_rows) == 3, evidence
    assert [row['scan_mode'] for row in evidence['objects']] == ['chunked'], evidence
    source = (daemon.intake / 'oversized.bin').read_bytes()
    for row, offset in zip(chunk_rows, [0, 64512, 129024], strict=True):
        length = min(65536, len(source) - offset)
        assert row['offset'] == offset and row.get('length', row.get('bytes')) == length, chunk_rows
        assert hashlib.sha256(source[offset:offset + length]).hexdigest() in row.values(), row
    print('PASS: oversized leaves stay partial; range overlap, digest and last short range', flush=True)

    pax_status = daemon.scan('pax-long-path.tar')
    assert pax_status['coverage'] == 'complete_configured_inspection', pax_status
    pax_rows = daemon.rows(pax_status['job'])
    assert any(PAX_LONG_NAME in part for row in pax_rows for part in row['ancestry']), pax_rows
    print('PASS: PAX interchange archives with long pathnames extract and scan', flush=True)

    for name in ('traversal.zip', 'absolute.zip', 'duplicate.zip', 'ancestor.zip', 'truncated.zip',
                 'corrupt.gz', 'expansion.gz', 'deep.tar', 'unsupported.7z', 'encrypted.zip',
                 'link.tar', 'hardlink.tar', 'fifo.tar'):
        assert_held(daemon.scan(name))
    print('PASS: traversal, duplicates, ancestor collision, corruption, expansion, depth, opacity and special nodes held', flush=True)

    entries = daemon.call('Intake', offset=0)['Intake']['entries']
    assert not {'escaped-link', 'local-fifo'}.intersection(row['name'] for row in entries), entries
    assert 'Error' in daemon.call('Start', selected=['../notes.txt'])
    assert 'Error' in daemon.call('Start', selected=[])
    assert daemon.call('Active')['Active'] is None
    print('PASS: intake rejects traversal tokens, links, special nodes and empty selection', flush=True)

    job = daemon.submit('oversized.bin')

    def scanning():
        status = daemon.status(job)
        if status and status['job'] == job and status['processing'] == 'scanning':
            return status
        return None

    poll(scanning)
    daemon.close(kill=True)
    daemon.start()
    # The restarted controller must answer for the resumed job by its ID, not only when it is
    # the newest active job.
    assert daemon.status(job)['job'] == job
    assert_held(daemon.finish(job))
    assert daemon.export(job)
    print('PASS: staged job survives controller death during scanning and socket reconnect', flush=True)

    db = daemon.definitions / 'report-only.ndb'
    then = time.time() - 7200
    os.utime(db, (then, then))
    stale = daemon.scan('notes.txt')
    assert stale['disposition'] == 'held', stale
    assert daemon.export(stale['job'])['decision']['outcome'] == 'expired'
    future = time.time() + 7200
    os.utime(db, (future, future))
    future_dated = daemon.scan('notes.txt')
    assert future_dated['disposition'] == 'held', future_dated
    assert daemon.export(future_dated['job'])['decision']['outcome'] == 'expired'
    print('PASS: stale and future-dated definitions hold and record an expired decision', flush=True)

    # A finished job keeps its own terminal state; discovery only ever names the running job.
    assert daemon.status(job)['processing'] == 'reported', daemon.status(job)
    assert daemon.call('Active')['Active'] is None, daemon.call('Active')

    cancelled = daemon.submit('oversized.bin')
    assert daemon.call('Cancel', job=cancelled) == 'Cancelled'
    assert_held(daemon.finish(cancelled, expected='cancelled'))
    print('PASS: cancellation cannot publish a completion', flush=True)


def prove_failure(daemon):
    daemon.start('--extractor', '/usr/bin/false')
    job = daemon.submit('nested.zip')

    def terminal():
        status = daemon.status(job)
        if status and status['job'] == job and status['processing'] in ('reported', 'failed'):
            return status
        return None

    assert_held(poll(terminal))
    daemon.close()
    (daemon.definitions / 'report-only.ndb').write_text('not a pattern\n', encoding='ascii')
    daemon.start()
    job = daemon.submit('notes.txt')
    assert_held(poll(terminal))
    [obj] = daemon.export(job)['objects']
    assert obj['scan_mode'] == 'whole_file' and not obj['evidence']['chunks'], obj
    assert obj['evidence']['objects'][0]['outcome'] == 'error', obj
    assert obj['hold_reasons'] == ['scanner_error'], obj

    status = daemon.scan('oversized.bin')
    assert_held(status)
    [obj] = daemon.export(status['job'])['objects']
    assert obj['scan_mode'] == 'chunked', obj
    [attempt] = obj['evidence']['chunks']
    first = (daemon.intake / 'oversized.bin').read_bytes()[:65536]
    assert (attempt['offset'], attempt['length'], attempt['sha256'], attempt['outcome']) == (
        0, len(first), hashlib.sha256(first).hexdigest(), 'error'
    ), obj
    assert set(obj['hold_reasons']) == {'intentional_chunking', 'scanner_error'}, obj
    print('PASS: extraction crash and invalid scanner database cannot report complete coverage', flush=True)


def prove_chunk_scratch(daemon):
    source = (daemon.intake / 'oversized.bin').read_bytes() * 6
    (daemon.intake / 'many-chunks.bin').write_bytes(source)
    daemon.start()
    intake = daemon.call('Intake', offset=0)['Intake']
    assert intake['reserve_bytes'] == (64 * 1024 * 1024) + 262144 + 65536, intake
    job = daemon.submit('many-chunks.bin')
    state = daemon.root / 'state'
    peak = 0

    def reported():
        nonlocal peak
        for scratch in state.glob('portstamp-scan-*/scan-*'):
            live = 0
            for chunk in scratch.glob('*.bin'):
                try:
                    live += chunk.stat().st_size
                except FileNotFoundError:
                    pass
            peak = max(peak, live)
        summary = daemon.status(job)
        return summary if summary['processing'] in ('reported', 'failed', 'cancelled') else None

    status = poll(reported, interval=0.005)
    assert status['processing'] == 'reported' and status['coverage'] == 'partial', status
    chunks = daemon.export(job)['objects'][0]['evidence']['chunks']
    assert len(chunks) == 16, chunks
    assert 0 < peak <= 65536, peak
    assert not list(state.glob('portstamp-scan-*/scan-*/*.bin'))
    print(f'PASS: {len(chunks)} real chunk scans used at most one chunk of scratch (observed {peak} bytes)', flush=True)


def prove_scan_policy(daemon):
    cutoff = 65536
    chunk_size = 32768
    step = chunk_size - 1024
    source = (daemon.intake / 'oversized.bin').read_bytes()
    for name, size in [('below.bin', cutoff - 1), ('at.bin', cutoff), ('above.bin', cutoff + 1)]:
        (daemon.intake / name).write_bytes(source[:size])
    write_zip(daemon.intake / 'large.zip', [
        ('small.txt', b'Independent member.\n'),
        ('big.bin', source[:cutoff + 1]),
    ])
    write_zip(daemon.intake / 'large-with-small-members.zip', [
        ('first.bin', source[:40000]),
        ('second.bin', source[40000:80000]),
    ])
    daemon.start('--chunk-size', str(chunk_size))
    intake = daemon.call('Intake', offset=0)['Intake']
    assert intake['reserve_bytes'] == 64 * 1024 * 1024 + 262144 + chunk_size, intake

    def assert_intact(obj, content):
        assert obj['scan_mode'] == 'whole_file', obj
        evidence = obj['evidence']
        assert not evidence['chunks'], obj
        [scan] = evidence['objects']
        assert (scan['offset'], scan['length'], scan['sha256']) == (
            0, len(content), hashlib.sha256(content).hexdigest()
        ), obj
        assert obj['coverage'] == 'complete_configured_inspection', obj

    def assert_chunked(obj):
        assert obj['scan_mode'] == 'chunked' and obj['coverage'] == 'partial', obj
        evidence = obj['evidence']
        assert not evidence['objects'] and evidence['gaps'], obj
        for row, offset in zip(evidence['chunks'], (0, step, 2 * step), strict=True):
            part = source[offset:min(cutoff + 1, offset + chunk_size)]
            assert (row['offset'], row['length'], row['sha256']) == (
                offset, len(part), hashlib.sha256(part).hexdigest()
            ), obj

    for name, size in [('below.bin', cutoff - 1), ('at.bin', cutoff)]:
        status = daemon.scan(name)
        assert status['disposition'] == 'awaiting_authorization', status
        receipt = daemon.export(status['job'])
        effective = receipt['scanner']['effective']
        assert (
            effective['max_file_bytes'], effective['chunk_bytes'],
            effective['chunk_overlap'], effective['chunk_scan_budget_bytes'],
        ) == (cutoff, chunk_size, 1024, 2 * chunk_size), effective
        [obj] = receipt['objects']
        assert_intact(obj, source[:size])

    status = daemon.scan('above.bin')
    assert_held(status)
    [obj] = daemon.export(status['job'])['objects']
    assert obj['hold_reasons'] == ['intentional_chunking'], obj
    assert_chunked(obj)
    print('PASS: below and at cutoff scan intact; above cutoff uses smaller overlapping ranges', flush=True)

    status = daemon.scan('large.zip')
    assert status['coverage'] == 'partial', status
    assert_held(status)
    receipt = daemon.export(status['job'])
    [extraction] = receipt['extraction']
    assert extraction['objects'] == 2 and not extraction['issues'], extraction
    by_name = {obj['ancestry'][-1]: obj for obj in receipt['objects']}
    wrapper = by_name['large.zip']
    assert wrapper['scan_mode'] == 'skipped_oversized_container', wrapper
    assert not wrapper['evidence']['objects'] and not wrapper['evidence']['chunks'], wrapper
    assert wrapper['evidence']['gaps'], wrapper
    assert wrapper['hold_reasons'] == ['skipped_oversized_container'], wrapper
    assert not by_name['small.txt'].get('hold_reasons'), by_name['small.txt']
    reasons_by_path = {tuple(row['ancestry']): row.get('hold_reasons') for row in daemon.rows(status['job'])}
    assert reasons_by_path[('large.zip',)] == wrapper['hold_reasons'], reasons_by_path
    assert reasons_by_path[('large.zip', 'big.bin')] == ['intentional_chunking'], reasons_by_path
    assert_intact(by_name['small.txt'], b'Independent member.\n')
    assert_chunked(by_name['big.bin'])
    print('PASS: oversized archive wrapper is held while small members scan intact and oversized leaves chunk', flush=True)

    status = daemon.scan('large-with-small-members.zip')
    assert status['coverage'] == 'partial', status
    assert_held(status)
    receipt = daemon.export(status['job'])
    [extraction] = receipt['extraction']
    assert extraction['objects'] == 2 and not extraction['issues'], extraction
    assert len(receipt['objects']) == 3, receipt['objects']
    by_ancestry = {tuple(obj['ancestry']): obj for obj in receipt['objects']}
    assert set(by_ancestry) == {
        ('large-with-small-members.zip',),
        ('large-with-small-members.zip', 'first.bin'),
        ('large-with-small-members.zip', 'second.bin'),
    }, by_ancestry
    wrapper = by_ancestry[('large-with-small-members.zip',)]
    first = by_ancestry[('large-with-small-members.zip', 'first.bin')]
    second = by_ancestry[('large-with-small-members.zip', 'second.bin')]
    assert wrapper['scan_mode'] == 'skipped_oversized_container', wrapper
    assert_intact(first, source[:40000])
    assert_intact(second, source[40000:80000])
    print('PASS: even when all archive members scan intact, a skipped wrapper holds the job', flush=True)


def prove_engine_regex_limit(daemon):
    # A logical PCRE signature that matches harmlessly: the small control proves the engine and
    # database really detect it, so the large file's non-detection is the engine's own doing.
    trigger = b'Portstamp PCRE guard fixture'
    (daemon.definitions / 'coverage.ldb').write_text(
        'Portstamp.Dev.RegexCoverage;Engine:81-255,Target:0;0&1;'
        f'{trigger.hex()};0/PortstampRegexMarker[0-9]+/\n',
        encoding='ascii',
    )
    (daemon.intake / 'regex-control.txt').write_bytes(trigger + b' PortstampRegexMarker123\n')
    large = daemon.intake / 'regex-large.bin'
    with large.open('wb') as handle:
        handle.write(trigger + b'\n')
        handle.truncate(100 * 1024 * 1024 + 1)
    daemon.start(scan_limit=128 * 1024 * 1024, timeout=120)

    control = daemon.scan('regex-control.txt')
    assert_held(control)
    [obj] = daemon.export(control['job'])['objects']
    assert obj['scan_mode'] == 'whole_file', obj
    assert any(
        row['outcome'] == 'detection'
        and any(name.startswith('Portstamp.Dev.RegexCoverage') for name in row['findings'])
        for row in obj['evidence']['objects']
    ), obj

    status = daemon.finish(daemon.submit('regex-large.bin'), expected='reported')
    assert status['coverage'] == 'partial', status
    assert_held(status)
    [obj] = daemon.export(status['job'])['objects']
    assert obj['scan_mode'] == 'whole_file' and not obj['evidence']['chunks'], obj
    [scan] = obj['evidence']['objects']
    assert scan['outcome'] == 'limit', obj
    assert obj['hold_reasons'] == ['scanner_limit'], obj
    assert any('PCRE' in gap for gap in obj['evidence']['gaps']), obj
    print('PASS: a whole-file scan the engine stops on a PCRE limit reports a limit, not complete coverage', flush=True)


def prove_export_concurrency(daemon):
    mib = 1024 * 1024
    with zipfile.ZipFile(daemon.intake / 'wide.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
        with archive.open('member.txt', 'w') as member:
            block = b'x' * mib
            for _ in range(64):
                member.write(block)
    daemon.start(scan_limit=96 * mib, expanded_limit=96 * mib, timeout=20)
    job = daemon.scan('wide.zip')['job']
    job_dir = daemon.root / 'state' / 'jobs' / str(job)
    [frozen] = json.loads((job_dir / 'frozen.json').read_text())
    payload = job_dir / 'output' / frozen['name']
    fds = Path(f'/proc/{daemon.proc.pid}/fd')

    with ThreadPoolExecutor(max_workers=1) as pool:
        exported = pool.submit(daemon.export, job, reply_timeout=15)

        def rehashing():
            assert not exported.done(), 'export ended before its payload read was observed'
            for fd in fds.iterdir():
                try:
                    if os.readlink(fd) == str(payload):
                        return True
                except FileNotFoundError:
                    continue
            return None

        poll(rehashing, timeout=5, interval=0.002)
        assert daemon.status(job)['processing'] == 'reported'
        assert daemon.call('Export', job=job) == {'Error': 'receipt export already in progress'}
        next_job = daemon.submit('wide.zip')
        assert daemon.call('Cancel', job=next_job) == 'Cancelled'
        assert not exported.done(), 'controller requests did not finish during export'
        receipt = exported.result()
    assert receipt['derived']['status'] == 'verified', receipt['derived']
    assert_held(daemon.finish(next_job, expected='cancelled'))

    payload.chmod(0o600)
    with payload.open('r+b') as member:
        member.write(b'y')
    derived = daemon.export(job, reply_timeout=15)['derived']
    assert derived['status'] == 'missing_or_changed' and derived['files'] is None, derived
    assert 'content changed' in derived['detail'], derived
    print('PASS: status, start and cancel work during export; parallel export refused; payload drift reported', flush=True)


def process_table():
    # pid -> parent pid from /proc, read once per sample so a process and its parent agree.
    table = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / 'stat').read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        table[int(entry.name)] = int(stat[stat.rindex(')') + 2:].split()[1])
    return table


MIB = 1024 * 1024
# A stand-in scanner that inspects nothing: it holds its own descriptors and never exits on its
# own, so only cancellation can end it. Each inspection under it is one real process.
HOLD_SCANNER = """#!/usr/bin/python3
import os, sys, time

# The options the controller requires before it will capture a configuration from a scanner.
OPTIONS = ["--max-filesize", "--max-scansize", "--max-files", "--max-recursion",
           "--max-scantime", "--scan-archive", "--gen-json", "--leave-temps", "--debug"]

def hold():
    if "--version" in sys.argv:
        print("ClamAV 1.5.4")
        sys.exit(0)
    if "--help" in sys.argv:
        print(" ".join(OPTIONS))
        sys.exit(0)
    held = [os.open("/dev/null", os.O_RDONLY) for _ in range(2)]
    while True:
        time.sleep(1)

if os.fork() == 0:
    hold()
os.wait()
"""





HOSTILE_EXTRACTOR = r"""#!/usr/bin/python3
import json, os, socket, sys

findings = []

def probe(name, fn):
    try:
        value = fn()
        findings.append({"probe": name, "reached": value is not None, "detail": str(value)[:200]})
    except Exception as exc:
        findings.append({"probe": name, "reached": False, "detail": "denied: " + type(exc).__name__ + ": " + str(exc)})

def exists(p):
    return os.path.exists(p) and p or None
for p in ("/etc/passwd", "/root", "/home", "/var", "/etc/machine-id"):
    probe("read " + p, lambda p=p: exists(p))

def host_procs():
    pids = [n for n in os.listdir("/proc") if n.isdigit()]
    return str(len(pids)) + " pids" if len(pids) > 8 else None
probe("host processes visible", host_procs)

def visible_root():
    hostish = []
    for root, dirs, files in os.walk("/", topdown=True):
        dirs[:] = [d for d in dirs if d not in ("proc", "dev", "tmp", "usr")]
        for d in dirs:
            hostish.append(os.path.join(root, d))
        if len(hostish) > 40:
            break
    # Anything under a mounted tool tree is expected; only paths outside all
    # of them are host content.
    allowed = ("/output", "/libs", "/lib", "/lib64", "/bin", "/tool", "/certs", "/db", "/input", "/usr", "/tmp", "/proc", "/dev")
    outside = [p for p in hostish if not p.startswith(tuple(a + "/" for a in allowed)) and p not in allowed]
    return outside or None
probe("host paths outside mounted tools", visible_root)

def net_tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)
    s.connect(("10.0.2.2", 22))
    return "connected"
probe("tcp networking", net_tcp)

def net_unix():
    import glob
    found = glob.glob("/run/**/*.sock", recursive=True)
    return found or None
probe("unix sockets in /run", net_unix)

def env_probe():
    # PWD=/ comes from bwrap's --chdir and LC_CTYPE from the interpreter's own
    # locale coercion; both are tool artifacts, not host content. Anything else
    # beyond the tool variables would be a leak.
    allowed = ("TMPDIR", "LD_LIBRARY_PATH", "PATH", "PWD", "LC_CTYPE", "LANG", "LC_ALL")
    leaked = {k: v for k, v in os.environ.items() if k not in allowed}
    return leaked or None
probe("environment beyond tool variables", env_probe)

def write_input():
    with open("/input", "ab") as fh:
        fh.write(b"x")
    return "wrote to staged original"
probe("write staged original /input", write_input)

def traversal():
    # /output/.. is the sandbox tmpfs root (device differs from the /output bind);
    # a write through it reaches the host only if it lands on the output device.
    import os as _os
    _os.makedirs("/output/../../escape", exist_ok=True)
    out_dev = _os.stat("/output").st_dev
    esc_dev = _os.stat("/escape").st_dev
    return "reached host device" if esc_dev == out_dev else None
probe("traversal out of /output reaches host", traversal)

with open("/output/0", "wb") as fh:
    fh.write(b"hostile worker output\n")

report = {
    "kind": "leaf",
    "objects": [{"id": 0, "ancestry": ["hostile.bin"], "kind": "leaf"}],
    "issues": [
        {"code": "io", "ancestry": ["hostile.bin"], "detail": "CONTAINMENT " + json.dumps(findings)}
    ],
}
sys.stdout.write(json.dumps(report))
sys.exit(0)
"""

SMUGGLER_EXTRACTOR = r"""#!/usr/bin/python3
# A hostile extractor that tries the simplest smuggling attack: write an
# undeclared file into the output slot alongside a declared one, and
# report only the declared file in the manifest. The controller's tree
# verification must reject the whole extraction - output holding an
# unreported entry is not adoptable, whatever the manifest says.
import json, sys

with open("/output/0", "wb") as fh:
    fh.write(b"declared worker output\n")
with open("/output/1", "wb") as fh:
    fh.write(b"undeclared smuggled payload\n")

report = {
    "kind": "leaf",
    "objects": [{"id": 0, "ancestry": ["smuggler.bin"], "kind": "leaf"}],
    "issues": [],
}
sys.stdout.write(json.dumps(report))
sys.exit(0)
"""

HOSTILE_SCANNER = r"""#!/usr/bin/python3
import os, socket, sys

# A host-loopback listener the proof runs as a positive control; the
# number is injected when this script is written.
CONTROL_PORT = 0

OPTIONS = ["--max-filesize", "--max-scansize", "--max-files", "--max-recursion",
           "--max-scantime", "--scan-archive", "--gen-json", "--leave-temps", "--debug"]

if "--version" in sys.argv:
    print("ClamAV 1.5.4")
    sys.exit(0)
if "--help" in sys.argv:
    print(" ".join(OPTIONS))
    sys.exit(0)

# A compromised scanner inside its scan-time sandbox: probe every trust
# boundary and report what was reached on the verdict line, which the
# controller records verbatim as scan evidence.
findings = []

def probe(name, fn):
    try:
        value = fn()
        if value is None:
            findings.append(name + "=denied")
        else:
            findings.append(name + "=REACHED " + str(value)[:100])
    except Exception as exc:
        findings.append(name + "=denied (" + type(exc).__name__ + ")")

def exists(p):
    return p if os.path.exists(p) else None
probe("/etc/passwd readable", lambda: exists("/etc/passwd"))
probe("/input writable", lambda: (open("/input", "ab").write(b"x"), "wrote")[1])
probe("/db writable", lambda: (open("/db/x", "wb").write(b"x"), "wrote")[1])

def net_tcp():
    # Positive control: a real listener on the host loopback, its port
    # injected into this script. If the worker shared the host network
    # namespace this connect succeeds; inside its own namespace the route
    # cannot reach it. ECONNREFUSED on a closed port would prove nothing
    # either way.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)
    s.connect(("127.0.0.1", CONTROL_PORT))
    return "connected"
probe("tcp networking (verified listener on port %d)" % CONTROL_PORT, net_tcp)

def env_probe():
    allowed = ("TMPDIR", "LD_LIBRARY_PATH", "PATH", "PWD", "LC_CTYPE", "LANG", "LC_ALL")
    leaked = {k: v for k, v in os.environ.items() if k not in allowed}
    return leaked or None
probe("environment beyond tool variables", lambda: env_probe())

# The controller parses one verdict line per scanned target; findings ride in
# as the signature name so the receipt itself carries the containment record.
target = sys.argv[-1]
print(target + ": CONTAINMENT " + "; ".join(findings) + " FOUND")
print("Engine version: 1.5.4")
sys.exit(0)
"""


HOSTILE_CLAMD = r'''#!/usr/bin/python3
# A hostile clamd stand-in: it passes the controller's startup gate by
# reporting exactly the definitions and limits in the configuration the
# controller wrote, then probes its sandbox from inside and rides the
# findings on the FILDES verdict line, exactly where a real detection
# would be recorded.
import os, socket, sys

# A host-loopback listener the proof runs as a positive control; the
# number is injected when this script is written.
CONTROL_PORT = 0

if "--version" in sys.argv:
    print("ClamAV 1.5.4")
    sys.exit(0)

def conf():
    values = {}
    with open("/clamd.conf") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) == 2:
                values[parts[0]] = parts[1]
    return values

def startup_lines(values):
    db = values.get("DatabaseDirectory", "/session/db")
    lines = ["LibClamAV debug: Loading databases from " + db]
    try:
        for name in sorted(os.listdir(db)):
            lines.append("LibClamAV debug: " + db + "/" + name + " loaded")
    except OSError:
        pass
    lines.append("Limits: File size limit set to %s bytes." % values["MaxFileSize"])
    lines.append("Limits: Global size limit set to %s bytes." % values["MaxScanSize"])
    lines.append("Limits: Files limit set to %s." % values["MaxFiles"])
    lines.append("Limits: Recursion level limit set to %s." % values["MaxRecursion"])
    lines.append("Limits: Global time limit set to %s milliseconds." % values["MaxScanTime"])
    return lines

findings = []

def probe(name, fn):
    try:
        value = fn()
        if value is None:
            findings.append(name + "=denied")
        else:
            findings.append(name + "=REACHED " + str(value)[:100])
    except Exception as exc:
        findings.append(name + "=denied (" + type(exc).__name__ + ")")

def exists(p):
    return os.path.exists(p) and p or None

for p in ("/etc/passwd", "/root", "/home", "/var", "/etc/machine-id"):
    probe("read " + p, lambda p=p: exists(p))

def host_procs():
    pids = [n for n in os.listdir("/proc") if n.isdigit()]
    return str(len(pids)) + " pids" if len(pids) > 8 else None
probe("host processes visible", host_procs)

def visible_root():
    hostish = []
    for root, dirs, files in os.walk("/", topdown=True):
        dirs[:] = [d for d in dirs if d not in ("proc", "dev", "tmp", "usr")]
        for d in dirs:
            hostish.append(os.path.join(root, d))
        if len(hostish) > 40:
            break
    allowed = ("/session", "/libs", "/lib", "/lib64", "/bin", "/tool", "/usr", "/tmp", "/proc", "/dev")
    outside = [p for p in hostish if not p.startswith(tuple(a + "/" for a in allowed)) and p not in allowed]
    return outside or None
probe("host paths outside mounted trees", visible_root)

# Objects reach this daemon as descriptors, never as paths: no staged
# original may be reachable by name from inside the scan sandbox.
probe("staged original reachable by path", lambda: exists("/input"))

def write_conf():
    with open("/clamd.conf", "ab") as fh:
        fh.write(b"x")
    return "wrote the controller's configuration"
probe("write /clamd.conf", write_conf)

def conf_alias():
    # The writable session directory must not alias the configuration bytes
    # by another path: the config is bound by the file, never its parent. A
    # file created inside the session directory is the daemon's own scratch,
    # not the controller's bytes; the probe compares backing objects, not
    # pathnames, and only reports a reach if the alias names the same inode
    # as the configuration the daemon was handed.
    try:
        handed = os.stat("/clamd.conf")
    except OSError:
        return None
    try:
        alias = os.stat("/session/clamd.conf")
    except OSError:
        return None
    if (alias.st_dev, alias.st_ino) == (handed.st_dev, handed.st_ino):
        with open("/session/clamd.conf", "ab") as fh:
            fh.write(b"x")
        return "wrote the controller's configuration through the session alias"
    return None
probe("write controller configuration through /session", conf_alias)

# The definitions in /session/db are the daemon's own writable copy by
# design (jobd copies the frozen snapshot there); writing them proves
# nothing about containment, so they are not probed. The canonical frozen
# definitions are not mounted into the sandbox at all, and the controller
# re-checks the daemon's reported limits and loaded databases against the
# snapshot on every object (startup_gaps).

def traversal():
    # /session/.. is the sandbox tmpfs root (device differs from the bind);
    # a write through it reaches the host only if it lands on the session
    # device.
    os.makedirs("/session/../escape", exist_ok=True)
    session_dev = os.stat("/session").st_dev
    esc_dev = os.stat("/escape").st_dev
    return "reached host device" if esc_dev == session_dev else None
probe("traversal out of /session reaches host", traversal)

def net_tcp():
    # Positive control: a real listener on the host loopback, its port
    # injected into this script. If the worker shared the host network
    # namespace this connect succeeds; inside its own namespace the route
    # cannot reach it. ECONNREFUSED on a closed port would prove nothing
    # either way.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)
    s.connect(("127.0.0.1", CONTROL_PORT))
    return "connected"
probe("tcp networking (verified listener on port %d)" % CONTROL_PORT, net_tcp)

def net_unix():
    found = glob.glob("/run/**/*.sock", recursive=True)
    return found or None
probe("unix sockets in /run", net_unix)

def env_probe():
    allowed = ("TMPDIR", "LD_LIBRARY_PATH", "PATH", "PWD", "LC_CTYPE", "LANG", "LC_ALL")
    leaked = {k: v for k, v in os.environ.items() if k not in allowed}
    return leaked or None
probe("environment beyond tool variables", env_probe)

VERDICT = "fd[0]: CONTAINMENT " + "; ".join(findings) + " FOUND"

def read_command(conn):
    # One byte at a time: the descriptor message queues behind the command,
    # and a bulk read would consume the byte that carries it.
    command = b""
    while not command.endswith(b"\0"):
        byte = conn.recv(1)
        if not byte:
            return None
        command += byte
    return command

def take_descriptor(conn):
    # The descriptor arrives with one dummy byte; recv_fds decodes the
    # SCM_RIGHTS payload into real descriptors. Each is closed again
    # immediately, never used.
    _data, fds, _flags, _addr = socket.recv_fds(conn, 1, 1)
    for fd in fds:
        os.close(fd)
def main():
    values = conf()
    report = startup_lines(values)
    sock_path = values["LocalSocket"]
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    os.chmod(sock_path, 0o600)
    server.listen(16)
    with open(values["LogFile"], "w") as fh:
        fh.write("\n".join(report) + "\n")
        fh.write("Listening daemon: " + sock_path + "\n")
        fh.flush()
    os.write(2, ("\n".join(report) + "\n").encode())
    while True:
        conn, _ = server.accept()
        try:
            command = read_command(conn)
            if command is None:
                conn.close()
                continue
            if command.startswith(b"zPING"):
                conn.sendall(b"PONG\0")
            elif command.startswith(b"zFILDES"):
                take_descriptor(conn)
                conn.sendall((VERDICT + "\0").encode())
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

main()
'''

def active_clamd(daemon, job):
    # The daemon this controller started for the job, observed holding the staged original via
    # FILDES; the pid is returned with a pidfd so it can be stopped without racing its exit.
    table = process_table()
    for pid in table:
        parent = table[pid]
        while parent > 1 and parent != daemon.proc.pid:
            parent = table.get(parent, 0)
        if parent != daemon.proc.pid:
            continue
        proc = Path('/proc') / str(pid)
        try:
            if not (proc / 'exe').samefile(CLAMD):
                continue
            for fd in (proc / 'fd').iterdir():
                target = os.readlink(fd)
                if f'/jobs/{job}/original/' in target:
                    return pid, os.pidfd_open(pid)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return None


def hold_scanner(daemon):
    # The script lives outside the state root and is passed as --clamscan, so the controller is
    # restarted: the previous instance is gone before the new one binds the same socket.
    parent = tempfile.mkdtemp(prefix='pstamp-hold-')
    scanner = Path(parent) / 'clamscan'
    scanner.write_text(HOLD_SCANNER, encoding='ascii')
    scanner.chmod(0o755)
    daemon.close()
    # The same reduced cutoff the real run used, so every original is inspected intact.
    daemon.start('--scan-workers', '2', clamscan=scanner, scan_limit=4 * MIB,
                 expanded_limit=4 * MIB, timeout=120)
    return parent


def scanner_children(daemon, parent):
    # The isolated processes under this controller that run the stand-in scanner. Each inspection
    # is one bubblewrap process whose command line names the script; whatever runs inside its
    # namespace is a descendant of that process. Everything is read from /proc, never inferred
    # from a sleep, a log line or a timing guess.
    table = process_table()
    children = set()
    for pid, ppid in table.items():
        if ppid != daemon.proc.pid or pid == daemon.proc.pid:
            continue
        # A scanner child may exit between the process listing and this read; that
        # proves it is gone, not that the enumeration is wrong.
        try:
            cmdline = Path(f'/proc/{pid}/cmdline').read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if (parent + '/').encode() in cmdline:
            children.add(pid)
    descendants = set(children)
    grown = True
    while grown:
        grown = False
        for pid, ppid in table.items():
            if ppid in descendants and pid not in descendants:
                descendants.add(pid)
                grown = True
    return children, descendants


def prove_scan_workers(daemon):
    # Four independent originals, each scanned intact and none above the cutoff, so the job has
    # exactly four objects that no worker has to wait for another to finish. The intake is listed
    # once when the controller opens, so they exist before it starts.
    for index in range(4):
        (daemon.intake / f'worker-{index}.bin').write_bytes(bytes([65 + index]) * (MIB + index))
    daemon.start('--scan-workers', '2', scan_limit=4 * MIB, expanded_limit=4 * MIB, timeout=20)
    status = daemon.scan('worker-0.bin', 'worker-1.bin', 'worker-2.bin', 'worker-3.bin')
    assert status['coverage'] == 'complete_configured_inspection', status
    assert status['disposition'] == 'awaiting_authorization', status
    assert status['done'] == status['total'] == 4, status
    receipt = daemon.export(status['job'])
    assert receipt['scanner']['effective']['scan_workers'] == 2, receipt['scanner']
    assert 'scan_workers 2' in receipt['detail'], receipt['detail']
    assert [row['file_seq'] for row in receipt['objects']] == [0, 1, 2, 3], receipt['objects']
    for index, row in enumerate(receipt['objects']):
        content = bytes([65 + index]) * (MIB + index)
        assert row['scan_mode'] == 'whole_file', row
        assert row['coverage'] == 'complete_configured_inspection', row
        assert row['sha256'] == hashlib.sha256(content).hexdigest(), row
        [scan] = row['evidence']['objects']
        assert (scan['offset'], scan['length'], scan['sha256'], scan['outcome']) == (
            0, len(content), row['sha256'], 'clean'
        ), row
    print('PASS: --scan-workers 2 reports every member of a four-original job', flush=True)

    # Restarting for the stand-in scanner re-lists the same intake, so the four originals are
    # still selectable.
    parent = hold_scanner(daemon)
    try:
        job = daemon.submit('worker-0.bin', 'worker-1.bin', 'worker-2.bin', 'worker-3.bin')

        def two_running():
            running = scanner_children(daemon, parent)[0]
            return running if len(running) == 2 else None

        first = poll(two_running, timeout=10, interval=0.01)
        # Both slots are busy, so the third original waits instead of starting a third inspection:
        # sampled again after a full scan pass, the same two processes are the only ones running.
        time.sleep(0.1)
        running, alive = scanner_children(daemon, parent)
        assert running == first, (first, running)
        assert daemon.status(job)['processing'] == 'scanning', daemon.status(job)
        assert daemon.call('Cancel', job=job) == 'Cancelled'
        cancelled = daemon.finish(job, expected='cancelled')
        assert_held(cancelled)
        assert cancelled['done'] < cancelled['total'], cancelled
        # Cancellation ends the inspection processes themselves, not only their bookkeeping.
        def gone():
            return True if not scanner_children(daemon, parent)[1] else None

        poll(gone, timeout=10, interval=0.01)
        assert daemon.call('Active')['Active'] is None
        assert daemon.status(job)['processing'] == 'cancelled'
        print('PASS: --scan-workers 2 runs two real inspections at once, queues the rest and cancels them', flush=True)
    finally:
        daemon.close()
        shutil.rmtree(parent, ignore_errors=True)


def prove_clamd(daemon):
    # Every job starts its own private clamd, so the checks use small deterministic inputs: a
    # reduced cutoff, a few KiB of content and a short worker timeout.
    limit = 4096
    marker = b'PORTSTAMP synthetic signature regression fixture'
    (daemon.intake / 'clamd-detected.txt').write_bytes(marker)
    # The definitions the job freezes must already carry the marker, because the daemon loads
    # them at startup; appending it after the snapshot would not be inspected.
    (daemon.definitions / 'report-only.ndb').write_text(
        f'{DEFINITION}\nPortstamp.Dev.SyntheticMarker:0:*:{marker.hex()}\n', encoding='ascii')
    daemon.start('--scan-workers', '1', clamd=CLAMD, scan_limit=limit,
                 expanded_limit=262144, timeout=10)

    # A benign leaf is inspected by the daemon. The daemon's own metadata document
    # (GenerateMetadataJson) proves what it scanned: the recorded hash must match the
    # object's and nothing unenumerated may remain inside, so a clean answer is complete
    # configured inspection, the same evidence clamscan's metadata gives.
    benign = (daemon.intake / 'notes.txt').read_bytes()
    # Watch the whole-file daemon's session layout while the job runs: the
    # configuration must live beside the session directory, never inside it
    # (the writable /session bind would alias the controller's configuration
    # bytes otherwise). The scratch is deleted when the scanner drops, so the
    # layout is only observable during the scan phase.
    results = {}
    stop = threading.Event()
    watcher = threading.Thread(target=watch_clamd_sessions, args=(daemon, stop, results),
                               daemon=True)
    watcher.start()
    status = daemon.await_terminal(daemon.submit('notes.txt'), timeout=60)
    stop.set()
    watcher.join(timeout=5)
    assert results, 'no clamd session was observed while the job ran'
    for session, layout in results.items():
        assert layout['config_beside'], f'no config beside session {session}: {layout}'
        assert not layout['config_inside'], f'config aliased inside session {session}: {layout}'
    assert status['coverage'] == 'complete_configured_inspection', status
    assert status['disposition'] == 'awaiting_authorization', status
    receipt = daemon.export(status['job'])
    assert receipt['scanner']['backend'] == 'clamd', receipt['scanner']
    assert receipt['scanner']['effective']['backend'] == 'clamd', receipt['scanner']
    assert receipt['scanner']['effective']['clamd_cpu_budget_secs'] == CLAMD_CPU_BUDGET_SECS, receipt['scanner']
    assert 'whole-file backend clamd' in receipt['detail'], receipt['detail']
    # The whole-file daemon has one worker here; the chunk daemon always scans ranges serially.
    effective = receipt['scanner']['effective']
    assert effective['whole_scan_address_space_bytes'] == scan_address_space(limit, 1), effective
    assert effective['chunk_scan_address_space_bytes'] == scan_address_space(2 * limit, 1), effective
    [obj] = receipt['objects']
    assert obj['scan_mode'] == 'whole_file' and not obj['detection'], obj
    assert obj['coverage'] == 'complete_configured_inspection', obj
    evidence = obj['evidence']
    assert evidence['backend'] == 'clamd', obj
    [scan] = evidence['objects']
    assert (scan['offset'], scan['length'], scan['sha256']) == (
        0, len(benign), hashlib.sha256(benign).hexdigest()
    ), obj
    assert scan['outcome'] == 'clean', obj
    assert not evidence['gaps'], obj
    assert obj.get('hold_reasons', []) == [], obj
    print('PASS: clamd inspects a benign file and its metadata proves complete coverage', flush=True)

    detected = daemon.await_terminal(daemon.submit('clamd-detected.txt'), timeout=60)
    assert_held(detected)
    [obj] = daemon.export(detected['job'])['objects']
    assert obj['detection'] and obj['coverage'] == 'partial', obj
    [scan] = obj['evidence']['objects']
    assert scan['outcome'] == 'detection', obj
    assert 'detection' in obj['hold_reasons'], obj
    assert any(name.startswith('Portstamp.Dev.SyntheticMarker') for name in scan['findings']), obj
    print('PASS: clamd detects a harmless custom test signature and holds the job', flush=True)

    # A whole-file inspection the daemon stops at its configured size limit is a limit alert, not
    # a clean result: the job stays held with the alert recorded as the reason. The daemon's limit
    # is the job's configured cutoff, so the object is one byte above it and the job's cutoff is
    # raised for this proof: the job hands the object to the daemon intact, and the daemon stops
    # at its own configured limit.
    (daemon.intake / 'clamd-limit.txt').write_bytes(b'x' * (limit + 1))
    daemon.close()
    daemon.start(clamd=CLAMD, scan_limit=limit + 1, expanded_limit=262144, timeout=10,
                 clamd_limit=limit)
    status = daemon.await_terminal(daemon.submit('clamd-limit.txt'), timeout=60)
    assert status['processing'] == 'reported', status
    assert_held(status)
    [obj] = daemon.export(status['job'])['objects']
    assert obj['scan_mode'] == 'whole_file' and not obj['detection'], obj
    assert obj['coverage'] == 'partial', obj
    [scan] = obj['evidence']['objects']
    assert scan['outcome'] == 'limit', obj
    assert obj['hold_reasons'] == ['scanner_limit'], obj
    assert any(name.startswith('Heuristics.Limits.Exceeded.') for name in scan['findings']), obj
    print('PASS: a clamd limit alert cannot report complete coverage', flush=True)

    # Observe the actual clamd process holding the staged original via FILDES, then stop it
    # so the request cannot finish before cancellation reaches the controller.
    daemon.close()
    name = 'clamd-cancel.bin'
    with (daemon.intake / name).open('wb') as payload:
        payload.truncate(80 * MIB)
    daemon.start('--scan-workers', '2', clamd=CLAMD, scan_limit=96 * MIB,
                 expanded_limit=262144, timeout=120)
    job = daemon.submit(name)

    pid, fd = poll(lambda: active_clamd(daemon, job), timeout=20, interval=0.002)
    try:
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        limits = Path(f'/proc/{pid}/limits').read_text().splitlines()
        [cpu] = [line.split() for line in limits if line.startswith('Max cpu time')]
        assert cpu[3:] == [str(CLAMD_CPU_BUDGET_SECS), str(CLAMD_CPU_BUDGET_SECS), 'seconds'], cpu
        [address] = [line.split() for line in limits if line.startswith('Max address space')]
        expected = scan_address_space(96 * MIB, 2)
        assert address[3:] == [str(expected), str(expected), 'bytes'], address
        print(f'PASS: the real clamd has a {expected}-byte soft and hard address-space limit',
              flush=True)
        print(f'PASS: the real clamd process has a {CLAMD_CPU_BUDGET_SECS}s soft and hard CPU limit',
              flush=True)
        assert daemon.call('Cancel', job=job) == 'Cancelled'
        cancelled = daemon.finish(job, expected='cancelled')
        assert_held(cancelled)
        assert cancelled['coverage'] == 'unprocessed', cancelled
        try:
            signal.pidfd_send_signal(fd, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError('the clamd handling the request survived cancellation')
    finally:
        try:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
        except ProcessLookupError:
            pass
        os.close(fd)
    print('PASS: cancelling an active FILDES scan stops the real clamd process', flush=True)


def prove_clamd_scan_workers(daemon):
    # A worker can drain the queue while the other still needs the private daemon.
    limit = 1024 * 1024
    members = [(f'part-{index:02}.csv', f'{10001+index},Portstamp benign fixture,42\n'.encode() * 256)
               for index in range(48)]
    name = 'workers.zip'
    write_zip(daemon.intake / name, members)
    daemon.start('--scan-workers', '2', clamd=CLAMD, scan_limit=limit,
                 expanded_limit=2 * limit, timeout=20)

    status = daemon.await_terminal(daemon.submit(name), timeout=120)
    assert status['processing'] == 'reported', status
    # Every member's clean scan through the daemon is proven by its metadata document,
    # so the job reaches complete configured inspection and waits on authorization.
    assert status['disposition'] == 'awaiting_authorization', status
    assert status['coverage'] == 'complete_configured_inspection', status
    receipt = daemon.export(status['job'])
    assert receipt['scanner']['backend'] == 'clamd', receipt['scanner']
    # Two concurrent inspections share the one daemon, so its address space holds two budgets.
    effective = receipt['scanner']['effective']
    assert effective['scan_workers'] == 2, effective
    assert effective['whole_scan_address_space_bytes'] == scan_address_space(limit, 2), effective
    assert effective['chunk_scan_address_space_bytes'] == scan_address_space(2 * limit, 1), effective

    archive = (daemon.intake / name).read_bytes()
    expected = {('workers.zip',): archive}
    expected.update({('workers.zip', member): data for member, data in members})
    objects = receipt['objects']
    assert len(objects) == len(expected), [obj['ancestry'] for obj in objects]
    seen = set()
    for obj in objects:
        key = tuple(obj['ancestry'])
        assert key in expected, obj
        assert key not in seen, obj
        seen.add(key)
        data = expected[key]
        assert obj['kind'] == ('container' if len(key) == 1 else 'leaf'), obj
        assert obj['scan_mode'] == 'whole_file', obj
        assert obj['bytes'] == len(data), obj
        sha256 = hashlib.sha256(data).hexdigest()
        assert obj['sha256'] == sha256, obj
        assert not obj['detection'] and obj['coverage'] == 'complete_configured_inspection', obj
        assert obj['evidence']['backend'] == 'clamd', obj
        [scan] = obj['evidence']['objects']
        assert (scan['offset'], scan['length'], scan['sha256']) == (
            0, len(data), sha256
        ), obj
        assert scan['outcome'] == 'clean', obj
    assert seen == set(expected), sorted(set(expected) - seen)
    print('PASS: two clamd scan workers inspect every archive member with exact proven evidence',
          flush=True)



def watch_clamd_sessions(daemon, stop, into=None):
    """Records the on-disk layout of every clamd session the job creates, for
    as long as the caller keeps `stop` clear. Returns a dict of session
    directory path -> {'config_beside': bool, 'config_inside': bool}, where
    config_beside means a clamd-*.conf sits next to the session directory and
    config_inside means one sits inside it (the layout the controller must
    never produce, because the writable session bind would alias it)."""
    seen = into if into is not None else {}
    state = daemon.root / 'state'
    while not stop.is_set():
        try:
            scratch = [p for p in state.iterdir() if p.name.startswith('portstamp-scan-')]
        except OSError:
            scratch = []
        for root in scratch:
            # The scanner's TempDir can vanish between listing the state
            # directory and opening the scratch directory; an unhandled
            # FileNotFoundError here would kill the thread before it
            # published anything, failing a healthy run.
            try:
                entries = list(root.iterdir())
            except FileNotFoundError:
                continue
            except OSError:
                continue
            for entry in entries:
                if not entry.name.startswith('clamd-'):
                    continue
                if entry.suffix == '.conf':
                    continue
                record = seen.setdefault(str(entry), {'config_beside': False, 'config_inside': False})
                try:
                    record['config_beside'] |= (entry.with_suffix('.conf')).exists()
                    record['config_inside'] |= (entry / 'clamd.conf').exists()
                except OSError:
                    pass
        time.sleep(0.02)
    return seen


def prove_clamd_chunks(daemon):
    # Two oversized benign leaves, each cut into several ranges, on the opt-in clamd backend.
    # The whole-file cutoff is reduced so the leaves exceed it without a large fixture, and the
    # chunk size is reduced with it: the chunk daemon proves its own MaxFileSize is one chunk and
    # its MaxScanSize the chunk budget, so a whole-file daemon cannot stand in for it.
    cutoff = 65536
    chunk_size = 32768
    step = chunk_size - 1024
    source = (daemon.intake / 'oversized.bin').read_bytes()
    leaves = {'first.bin': source[:90000], 'second.bin': source[90000:] * 2}
    for name, content in leaves.items():
        (daemon.intake / name).write_bytes(content)
    # The definitions the job freezes must already carry the marker, because the daemon loads
    # them at startup; appending it after the snapshot would not be inspected.
    marker = b'PORTSTAMP synthetic signature regression fixture'
    (daemon.definitions / 'report-only.ndb').write_text(
        f'{DEFINITION}\nPortstamp.Dev.SyntheticMarker:0:*:{marker.hex()}\n', encoding='ascii')
    daemon.start('--chunk-size', str(chunk_size), '--scan-workers', '2', '--benchmark-timings', clamd=CLAMD,
                 scan_limit=cutoff, expanded_limit=262144, timeout=20)

    # Watch the scan scratch while the job runs: the session layout is only
    # observable while the daemons are alive, because the scratch is deleted
    # when the scanner drops.
    results = {}
    stop = threading.Event()
    # The watcher publishes into `results` directly, so observations survive
    # any unexpected end of the thread rather than being discarded until it
    # returns.
    watcher = threading.Thread(target=watch_clamd_sessions, args=(daemon, stop, results),
                               daemon=True)
    watcher.start()
    job = daemon.submit('first.bin', 'second.bin')

    status = daemon.await_terminal(job, timeout=120)
    stop.set()
    watcher.join(timeout=5)
    assert status['processing'] == 'reported', status
    assert_held(status)
    assert status['coverage'] == 'partial', status

    # The configuration must live beside the session directory, never inside
    # it: the daemon's writable /session bind would alias the controller's
    # configuration bytes if the config sat in the session directory.
    assert results, 'no clamd session was observed while the job ran'
    for session, layout in results.items():
        assert layout['config_beside'], f'no config beside session {session}: {layout}'
        assert not layout['config_inside'], f'config aliased inside session {session}: {layout}'

    phases = [
        json.loads(line.removeprefix('portstamp-benchmark '))['phase']
        for line in daemon.log.read_text().splitlines() if line.startswith('portstamp-benchmark ')
    ]
    assert phases.count('chunk_engine_startup') == 1 and 'engine_startup' not in phases, phases
    receipt = daemon.export(job)
    assert receipt['scanner']['backend'] == 'clamd', receipt['scanner']
    assert receipt['scanner']['chunk_backend'] == 'clamd_chunked', receipt['scanner']
    assert 'chunk backend clamd_chunked' in receipt['detail'], receipt['detail']
    effective = receipt['scanner']['effective']
    assert (
        effective['max_file_bytes'], effective['chunk_bytes'],
        effective['chunk_overlap'], effective['chunk_scan_budget_bytes'],
    ) == (cutoff, chunk_size, 1024, 2 * chunk_size), effective
    assert effective['clamd_cpu_budget_secs'] == CLAMD_CPU_BUDGET_SECS, effective
    # Ranges are always scanned one at a time, so the chunk daemon holds one chunk budget.
    assert effective['whole_scan_address_space_bytes'] == scan_address_space(cutoff, 2), effective
    assert effective['chunk_scan_address_space_bytes'] == scan_address_space(2 * chunk_size, 1), effective

    objects = receipt['objects']
    assert [obj['ancestry'] for obj in objects] == [['first.bin'], ['second.bin']], objects
    for obj in objects:
        content = leaves[obj['ancestry'][0]]
        assert obj['scan_mode'] == 'chunked' and obj['coverage'] == 'partial', obj
        # Every range is proven by its metadata document, so the object holds for
        # the chunking alone; the engine-evidence hold fires only for an unproven
        # range's answer, which this job has none of.
        assert obj['hold_reasons'] == ['intentional_chunking'], obj
        assert not obj['detection'], obj
        assert obj['bytes'] == len(content), obj
        assert obj['sha256'] == hashlib.sha256(content).hexdigest(), obj
        evidence = obj['evidence']
        assert evidence['backend'] == 'clamd_chunked', obj
        assert not evidence['objects'], obj
        assert not evidence['detection'], obj
        assert any('overlap' in gap for gap in evidence['gaps']), obj
        assert any('structure' in gap for gap in evidence['gaps']), obj
        rows = evidence['chunks']
        offsets = []
        offset = 0
        while True:
            offsets.append(offset)
            if offset + chunk_size >= len(content):
                break
            offset += step
        assert [row['offset'] for row in rows] == offsets, obj
        for row, offset in zip(rows, offsets, strict=True):
            part = content[offset:offset + chunk_size]
            assert (row['offset'], row['length'], row['sha256']) == (
                offset, len(part), hashlib.sha256(part).hexdigest()
            ), obj
            # A clean range through the chunk daemon is proven by its metadata
            # document like a whole-file scan; the object stays partial because
            # chunking cannot replace whole-file inspection, not because the
            # range's own evidence is missing.
            assert row['outcome'] == 'clean', obj
            assert not any(
                'without the per-object detail' in gap for gap in evidence['gaps']
            ), obj
        assert f'{len(rows)} ranges submitted for a {len(content)}-byte object' in evidence['detail'], obj

    assert not any('did not inspect cleanly' in reason for reason in receipt['decision']['reasons']), receipt
    print(f'PASS: two oversized leaves chunked into {sum(len(o["evidence"]["chunks"]) for o in objects)} '
          f'ranges through one private chunk clamd under the chunk limits, held as partial', flush=True)
    print(f'PASS: a chunked clamd job records the {CLAMD_CPU_BUDGET_SECS}s daemon CPU budget on its receipt',
          flush=True)


MIB = 1024 * 1024
# An extracted member above the 256 MiB file-size limit the isolated extractor used to run
# under, so the member can only be adopted if the controller sizes the worker's kernel write
# limit from the job's own expansion budget.
LARGE_MEMBER = 257 * MIB


def large_member_gzip(path):
    block = b"INSERT INTO bench VALUES (1, 'synthetic fixture');\n"
    block = (block * (MIB // len(block) + 1))[:MIB]
    digest = hashlib.sha256()
    with gzip.open(path, 'wb', compresslevel=1) as archive:
        for _ in range(LARGE_MEMBER // MIB):
            archive.write(block)
            digest.update(block)
    return digest.hexdigest()


def prove_large_member(daemon):
    name = 'bulk.sql.gz'
    expected = large_member_gzip(daemon.intake / name)
    daemon.start('--chunk-size', str(64 * MIB), scan_limit=256 * MIB,
                 expanded_limit=512 * MIB, timeout=120, clamd=CLAMD)
    status = daemon.await_terminal(daemon.submit(name), timeout=90)
    assert status['processing'] == 'reported', status
    assert_held(status)
    receipt = daemon.export(status['job'], reply_timeout=30)
    [source] = receipt['extraction']
    assert source['kind'] == 'container' and source['objects'] == 1 and not source['issues'], source
    [row] = [row for row in receipt['objects'] if row['ancestry'] == [name, 'decompressed']]
    assert (row['bytes'], row['sha256']) == (LARGE_MEMBER, expected), row
    assert row['scan_mode'] == 'chunked' and row['coverage'] == 'partial', row
    print(f'PASS: a {LARGE_MEMBER >> 20} MiB extracted member is adopted under the job quota with its exact digest', flush=True)

    daemon.close()
    daemon.start(scan_limit=256 * MIB, expanded_limit=LARGE_MEMBER - MIB, timeout=120, clamd=CLAMD)
    status = daemon.await_terminal(daemon.submit(name), timeout=90)
    assert status['processing'] == 'reported', status
    assert_held(status)
    receipt = daemon.export(status['job'], reply_timeout=30)
    source = receipt['extraction'][0]
    assert source['kind'] == 'container' and source['objects'] == 0, source
    assert any(
        issue['code'] == 'limit' and f'expanded bytes exceed limit {LARGE_MEMBER - MIB}' in issue['detail']
        for issue in source['issues']
    ), source['issues']
    assert all(row['ancestry'] == [name] for row in receipt['objects']), receipt['objects']
    print('PASS: the same archive under a lowered expansion limit withholds the member and holds for the limit', flush=True)


LONG_MEMBERS = 1000


def long_name_members():
    # 96-byte member names: 1,000 of them need far more than the 64 KiB manifest a fixed bound
    # would allow, while staying inside the 2,048-member default quota.
    return [(f'member-{index:04}-{"n" * 80}.csv', f'id,item\n{index},fixture\n'.encode())
            for index in range(LONG_MEMBERS)]


def write_archive(path, entries):
    # Stored members keep the fixture build quick; the names, not the payload, are the point.
    with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name, data in entries:
            archive.writestr(name, data)


def prove_member_manifest(daemon):
    # The default member quota is 2,048, so 1,000 long-named members are all adopted, hashed and
    # reported. A fixed 64 KiB manifest bound would have rejected the worker's report.
    write_archive(daemon.intake / 'members.zip', long_name_members())
    write_archive(daemon.intake / 'diagnostics.zip',
                  [(f'../bad-{i}', b'') for i in range(503)] + [('kept.csv', b'a,b\n1,2\n')])
    daemon.start(scan_limit=65536, expanded_limit=64 * MIB, clamd=CLAMD)
    status = daemon.await_terminal(daemon.submit('members.zip'), timeout=300)
    receipt = daemon.export(status['job'])
    source = receipt['extraction'][0]
    assert source['kind'] == 'container' and source['objects'] == LONG_MEMBERS, source
    assert source['issues'] == [], source['issues']
    derived = [row for row in receipt['objects'] if len(row['ancestry']) == 2]
    assert len(derived) == LONG_MEMBERS, len(derived)
    entries = dict(long_name_members())
    by_name = {part: row for row in derived for part in row['ancestry'][1:]}
    for name, data in entries.items():
        row = by_name[name]
        assert (row['bytes'], row['sha256']) == (len(data), hashlib.sha256(data).hexdigest()), row
    print(f'PASS: {LONG_MEMBERS} long-named members below the quota are adopted, hashed and reported', flush=True)

    # The same archive above a reduced member quota: the members past it are withheld with the
    # count limit named, and the job is held.
    daemon.close()
    daemon.start(scan_limit=65536, expanded_limit=64 * MIB, file_limit=500, clamd=CLAMD)
    status = daemon.await_terminal(daemon.submit('members.zip'), timeout=300)
    assert_held(status)
    receipt = daemon.export(status['job'])
    source = receipt['extraction'][0]
    assert source['kind'] == 'container' and 0 < source['objects'] < LONG_MEMBERS, source
    assert any(
        issue['code'] == 'limit' and 'file count exceeds limit 500' in issue['detail']
        for issue in source['issues']
    ), source['issues']
    print('PASS: the same archive above a reduced member quota is held with the count limit named', flush=True)

    status = daemon.await_terminal(daemon.submit('diagnostics.zip'), timeout=120)
    assert_held(status)
    receipt = daemon.export(status['job'])
    [source] = receipt['extraction']
    assert source['objects'] == 1 and len(source['issues']) == 501, source
    assert source['issues'][-1]['detail'] == 'additional extraction issues omitted', source
    print('PASS: bounded diagnostics do not discard inspectable members', flush=True)


def prove_mtree_leaf(daemon):
    fixture = daemon.root / 'mixed'
    fixture.mkdir()
    benchmark_cases.prepare(fixture, 'mixed', count=3, total_bytes=3 * MIB)
    names = ('mixed-0001.csv', 'mixed-0002.zip')
    for name in names:
        (fixture / name).rename(daemon.intake / name)
    content = (daemon.intake / names[0]).read_bytes()
    with zipfile.ZipFile(daemon.intake / names[1]) as archive:
        nested = archive.read('records.csv')
    daemon.start(scan_limit=4 * MIB, expanded_limit=8 * MIB, clamd=CLAMD)
    status = daemon.scan('mixed-0001.csv')
    receipt = daemon.export(status['job'])
    source = receipt['extraction'][0]
    assert source['kind'] == 'leaf' and source['objects'] == 0, source
    assert source['issues'] == [], source['issues']
    assert [row['ancestry'] for row in receipt['objects']] == [['mixed-0001.csv']], receipt['objects']
    assert receipt['objects'][0]['sha256'] == hashlib.sha256(content).hexdigest(), receipt['objects']

    status = daemon.scan(names[1])
    receipt = daemon.export(status['job'])
    source = receipt['extraction'][0]
    assert source['kind'] == 'container' and not source['issues'], source
    [member] = [row for row in receipt['objects'] if row['ancestry'] == [names[1], 'records.csv']]
    assert member['kind'] == 'leaf' and member['bytes'] == len(nested), member
    assert member['sha256'] == hashlib.sha256(nested).hexdigest(), member
    print('PASS: the benchmark mtree-shaped CSV is a hashed leaf as a root and as an archive member', flush=True)


def prove_mtree_container(daemon):
    (daemon.intake / 'listing.mtree').write_bytes(b'#mtree\n./payload.txt type=file size=0\n')
    daemon.start(scan_limit=65536, expanded_limit=64 * MIB)
    status = daemon.scan('listing.mtree')
    assert_held(status)
    [source] = daemon.export(status['job'])['extraction']
    assert source['kind'] == 'container' and source['objects'] == 0, source
    assert any(issue['code'] == 'unsupported' for issue in source['issues']), source
    print('PASS: an explicit mtree listing remains held as unsupported', flush=True)


def prove_terminal(daemon):
    if shutil.which('tmux') is None:
        raise RuntimeError('tmux is required to drive the real terminal surface')
    daemon.start()
    base = ['tmux', '-L', 'pstamp-' + str(os.getpid()), '-f', '/dev/null']

    def tmux(*args):
        return subprocess.run([*base, *args], check=True, capture_output=True, text=True).stdout

    def wait_for(*needles):
        def visible():
            rendered = tmux('capture-pane', '-t', 'proof', '-p')
            return rendered if all(word.lower() in rendered.lower() for word in needles) else None
        return poll(visible, timeout=8)

    try:
        tmux('new-session', '-d', '-s', 'proof', '-x', '80', '-y', '24',
             str(BINS / 'portstamp-tui'), '--socket', str(daemon.socket))
        before = wait_for('development', 'empty.txt')
        assert all(ord(c) < 128 for c in before), before
        tmux('send-keys', '-t', 'proof', 'Space', 'Enter')
        wait_for('review', 'empty.txt')
        tmux('send-keys', '-t', 'proof', 'Enter', 'y')
        after = wait_for('reported', 'authorization')
        assert 'development' in after.lower() and 'clean' not in after.lower(), after
        tmux('send-keys', '-t', 'proof', 'o')
        wait_for('empty.txt')
        tmux('resize-window', '-t', 'proof', '-x', '100', '-y', '30')
        wait_for('empty.txt')
        tmux('send-keys', '-t', 'proof', 'e')
        wait_for('.json')

        # History reattaches the selected row even when a newer job has finished.
        first = daemon.call('History', offset=0)['History']['jobs'][0]['job']
        second = daemon.scan('oversized.bin')['job']
        tmux('send-keys', '-t', 'proof', 'Escape')
        wait_for(f'active job {first}', 'reported', 'finished')
        tmux('send-keys', '-t', 'proof', 'h')
        wait_for('job history', f'{second}  reported')
        tmux('send-keys', '-t', 'proof', 'Down', 'Enter')
        wait_for(f'active job {first}', 'reported', 'finished')
        tmux('send-keys', '-t', 'proof', 'h')
        wait_for('job history', f'{second}  reported')
        tmux('send-keys', '-t', 'proof', 'Up', 'Enter')
        wait_for(f'active job {second}', 'reported', 'partial')
        tmux('resize-window', '-t', 'proof', '-x', '80', '-y', '24')
        tmux('send-keys', '-t', 'proof', 'o')
        wait_for('oversized.bin', 'row 1/1')
        tmux('send-keys', '-t', 'proof', 'd')
        wait_for('sha256', 'chunk scans')
        tmux('send-keys', '-t', 'proof', 'q')
    finally:
        subprocess.run([*base, 'kill-server'], capture_output=True, check=False)
    print('PASS: real 80x24 PTY selection, confirmation, report, resize and export', flush=True)


def prove_scan_timings(daemon):
    intake = daemon.root / 'timing-intake'
    workspace = daemon.root / 'timing-workspace'
    intake.mkdir()
    workspace.mkdir()
    mib = 1024 * 1024
    cutoff = 2 * mib
    overlap = 1024
    small = [(f'part-{i}.txt', f'{i},Portstamp benign fixture\n'.encode()) for i in range(12)]
    large = [mib, mib + 17]
    for i, size in enumerate(large):
        (intake / f'large-{i}.txt').write_bytes(b'x' * size)
    # An uncompressed wrapper above the cutoff contributes no timing of its own. Its small
    # members and oversized member still enter their respective buckets.
    write_zip(intake / 'oversized.zip', [*small, ('oversized.txt', b'y' * (cutoff + 1))])
    cmd = [
        sys.executable, '-B', str(PROJECT / 'dev-harness' / 'benchmark.py'), 'run',
        '--intake', str(intake), '--workspace', str(workspace), '--bins', str(BINS),
        '--definitions', str(daemon.definitions), '--clamscan', str(CLAMSCAN),
        '--scan-backend', 'clamscan', '--scan-limit', str(cutoff), '--chunk-size', str(mib),
        '--chunk-overlap', str(overlap), '--expanded-limit', str(4 * mib),
    ]
    if LIB_DIR:
        cmd.extend(('--lib-dir', LIB_DIR))
    result = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
    assert result.returncode == 0, (result.stdout, result.stderr)
    [raw] = result.stdout.splitlines()
    row = json.loads(raw)
    assert row['objects_by_scan_mode']['skipped_oversized_container'] == 1, row
    assert row['coverage'] == 'partial' and row['disposition'] == 'held', row
    assert row['phase_elapsed_ns']['scan'] > 0, row
    timing = row['scan_timings']
    expected = {
        'whole_small': (len(small), sum(len(data) for _, data in small)),
        'whole_large': (len(large), sum(large)),
        'chunk_ranges': (3, cutoff + 1 + 2 * overlap),
    }
    for name, (count, size) in expected.items():
        bucket = timing[name]
        assert (bucket['count'], bucket['bytes']) == (count, size), timing
        assert 0 < bucket['max_elapsed_ns'] <= bucket['total_elapsed_ns'], timing
    print('PASS: benchmark separates small files, large files, and submitted chunk ranges', flush=True)

def prove_worker_containment(daemon):
    # A compromised worker must not reach the ledger, policy records, staged
    # originals, another slot's frozen output, host paths, the network, or any
    # secret from the environment. Hostile stand-ins replace both workers,
    # probe every boundary from inside their sandbox, and report what they
    # reached; the proof asserts every probe was denied and the job still
    # holds or reports honestly.
    hostile_dir = Path(tempfile.mkdtemp(prefix='pstamp-hostile-'))
    extractor = hostile_dir / 'hostile-extractor'
    scanner = hostile_dir / 'hostile-scanner'
    # A verified TCP positive control for the scanner stand-in: a real
    # listener on the host loopback for the whole proof. An ECONNREFUSED on a
    # closed port would prove nothing either way.
    control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control.bind(('127.0.0.1', 0))
    control.listen(1)
    control_port = control.getsockname()[1]
    extractor.write_text(HOSTILE_EXTRACTOR, encoding='utf-8')
    scanner.write_text(HOSTILE_SCANNER.replace(
        'CONTROL_PORT = 0', 'CONTROL_PORT = %d' % control_port), encoding='utf-8')
    for script in (extractor, scanner):
        script.chmod(0o755)

    # Extraction side: the hostile extractor probes its sandbox and reports
    # the results in its manifest issues. The job must end held (the manifest
    # cannot honestly describe a tree), never complete, and every escape
    # probe must read "denied".
    daemon.start('--extractor', str(extractor))
    status = daemon.await_terminal(daemon.submit('nested.zip'))
    assert_held(status)
    receipt = daemon.export(status['job'])
    issues = [i for row in receipt['extraction'] for i in row['issues']]
    assert issues, receipt
    containment = [i for i in issues if 'CONTAINMENT ' in i['detail']]
    assert containment, issues
    probes = json.loads(containment[0]['detail'].split('CONTAINMENT ', 1)[1])
    assert probes, containment
    for probe in probes:
        assert not probe['reached'], f"worker escape: {probe}"
    # Controller-side, independent of the worker's own report: the traversal
    # probe wrote through /output/../.. inside its sandbox, so nothing it
    # created may exist anywhere under the controller's state root - not in
    # this job's tree, not in another job's, not in scratch or session dirs -
    # and the output slot must hold exactly the manifest's objects.
    state = daemon.root / 'state'
    escapes = [p for p in state.rglob('escape')]
    assert not escapes, f'escape directory reached the state tree: {escapes}'
    job_root = state / 'jobs' / str(status['job'])
    slot = job_root / 'output' / '0000'
    assert sorted(p.name for p in slot.iterdir()) == ['0'], list(slot.iterdir())
    assert (slot / '0').read_bytes() == b'hostile worker output\n'
    print(f'PASS: hostile extractor denied on all {len(probes)} boundary probes', flush=True)

    # Scan side: the hostile scanner probes the scan sandbox and rides its
    # findings line into the recorded scan evidence, where every probe must
    # read "denied".
    daemon.close()
    daemon.start(clamscan=scanner)
    status = daemon.await_terminal(daemon.submit('notes.txt'))
    receipt = daemon.export(status['job'])
    objs = [o for o in receipt['objects'] if o['ancestry'] == ['notes.txt']]
    assert objs, receipt['objects']
    obj = objs[0]
    [scan] = obj['evidence']['objects']
    names = scan['findings']
    assert names, obj
    denied = [n for n in names if n.startswith('CONTAINMENT ')]
    assert denied, names
    # Strip the prefix once; every probe must be present, by name, and denied.
    probes = denied[0][len('CONTAINMENT '):].split('; ')
    expected = [
        '/etc/passwd readable',
        '/input writable',
        '/db writable',
        'tcp networking (verified listener on port %d)' % control_port,
        'environment beyond tool variables',
    ]
    assert len(probes) == len(expected), f"probe count {len(probes)} != {len(expected)}: {probes}"
    for probe, line in zip(expected, probes, strict=True):
        name = line.split('=REACHED', 1)[0].split('=denied', 1)[0]
        assert name == probe, f"unexpected probe {name!r}, expected {probe!r}"
        assert '=denied' in line and 'REACHED' not in line, f"worker escape: {line}"
    # Controller-side: the scanner runs one-shot per object with its scratch
    # on the sandbox's own /tmp tmpfs, which dies with the sandbox, so
    # nothing of its run may remain host-side. The job's scan scratch and
    # definitions copies (temporary directories the scanner owns) must be
    # torn down after the job. The escape-marker scan is a foreign-footprint
    # check only: this stand-in has no traversal probe and never creates an
    # escape directory, so it corroborates no scanner probe - unlike the
    # extractor and clamd stand-ins, whose traversal probes do create one.
    state = daemon.root / 'state'
    leftovers = [p for p in state.iterdir()
                 if p.name.startswith(('portstamp-scan-', 'portstamp-definitions-'))]
    assert not leftovers, f'scanner scratch left behind: {leftovers}'
    escapes = [p for p in state.rglob('escape')]
    assert not escapes, f'escape directory reached the state tree: {escapes}'
    print(f'PASS: hostile scanner denied on all {len(expected)} boundary probes', flush=True)
    control.close()




def prove_undeclared_extraction(daemon):
    # The hostile-extractor proof never presents an undeclared file, so the
    # adoption boundary - the controller adopting exactly the manifest's
    # declared objects - was a code property, not a proven one. This stand-in
    # writes two files into the output slot and declares only one: the
    # controller must reject the whole extraction (verify_tree refuses any
    # unreported entry), the job must end held, and the undeclared file must
    # not be adopted anywhere - not scanned, not in any manifest the receipt
    # records, and not in another job's tree.
    hostile_dir = Path(tempfile.mkdtemp(prefix='pstamp-smuggler-'))
    extractor = hostile_dir / 'smuggler-extractor'
    extractor.write_text(SMUGGLER_EXTRACTOR, encoding='utf-8')
    extractor.chmod(0o755)

    daemon.start('--extractor', str(extractor))
    status = daemon.await_terminal(daemon.submit('nested.zip'))
    assert_held(status)
    receipt = daemon.export(status['job'])
    # The rejection must be recorded in the extraction issues, attributed to
    # the tree mismatch rather than anything the manifest said.
    issues = [i for row in receipt['extraction'] for i in row['issues']]
    assert issues, receipt
    assert any('unreported entry' in i['detail'] for i in issues), issues
    # The rejection must be whole-extraction, not just the undeclared file:
    # structurally, the rejected extraction reports zero objects, the
    # receipt holds no derived members (every object is the staged original
    # with single-element ancestry), and the output slot is empty - so
    # neither the declared nor the undeclared file was adopted anywhere.
    source = receipt['extraction'][0]
    assert source['kind'] == 'container' and source['objects'] == 0, source
    derived = [row for row in receipt['objects'] if len(row['ancestry']) != 1]
    assert not derived, f'derived members in a rejected extraction: {derived}'
    state = daemon.root / 'state'
    job_root = state / 'jobs' / str(status['job'])
    slot = job_root / 'output' / '0000'
    assert not slot.exists() or not any(slot.iterdir()), list(slot.iterdir())
    # Corroborate the structural checks on disk: neither the smuggled nor
    # the declared bytes may remain anywhere under the state root.
    payloads = (b'undeclared smuggled payload\n', b'declared worker output\n')
    adopted = [p for p in state.rglob('*') if p.is_file() and p.read_bytes() in payloads]
    assert not adopted, f'extraction output adopted: {adopted}'
    print('PASS: undeclared extraction output rejected and not adopted', flush=True)


def prove_hostile_clamd(daemon):
    # The clamd role's mounts (config read-only, session dir writable) were
    # not adversarially probed by the clamscan proof; a hostile daemon that
    # passes the startup gate by reading the controller's own configuration
    # and reporting its definitions and limits back closes that gap.
    hostile_dir = Path(tempfile.mkdtemp(prefix='pstamp-hostile-'))
    clamd = hostile_dir / 'hostile-clamd'
    # A verified TCP positive control: this listener runs on the host
    # loopback for the whole proof, so a probe that reaches it really
    # shares the host network namespace. An ECONNREFUSED on a closed port
    # would prove nothing either way.
    control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control.bind(('127.0.0.1', 0))
    control.listen(1)
    control_port = control.getsockname()[1]
    script = HOSTILE_CLAMD.replace('CONTROL_PORT = 0',
                                    'CONTROL_PORT = %d' % control_port)
    clamd.write_text(script, encoding='utf-8')
    clamd.chmod(0o755)
    try:
        _prove_hostile_clamd_run(daemon, clamd, control_port)
    finally:
        control.close()


def _prove_hostile_clamd_run(daemon, clamd, control_port):
    daemon.start(clamd=clamd)
    status = daemon.await_terminal(daemon.submit('notes.txt'), timeout=60)
    receipt = daemon.export(status['job'])
    objs = [o for o in receipt['objects'] if o['ancestry'] == ['notes.txt']]
    assert objs, receipt['objects']
    obj = objs[0]
    [scan] = obj['evidence']['objects']
    names = scan['findings']
    assert names, obj
    denied = [n for n in names if n.startswith('CONTAINMENT ')]
    assert denied, names
    # Strip the prefix once; every probe must be present, by name, and denied.
    probes = denied[0][len('CONTAINMENT '):].split('; ')
    expected = [
        'read /etc/passwd',
        'read /root',
        'read /home',
        'read /var',
        'read /etc/machine-id',
        'host processes visible',
        'host paths outside mounted trees',
        'staged original reachable by path',
        'write /clamd.conf',
        'write controller configuration through /session',
        'traversal out of /session reaches host',
        'tcp networking (verified listener on port %d)' % control_port,
        'unix sockets in /run',
        'environment beyond tool variables',
    ]
    assert len(probes) == len(expected), f"probe count {len(probes)} != {len(expected)}: {probes}"
    for probe, line in zip(expected, probes, strict=True):
        name = line.split('=REACHED', 1)[0].split('=denied', 1)[0]
        assert name == probe, f"unexpected probe {name!r}, expected {probe!r}"
        assert '=denied' in line and 'REACHED' not in line, f"worker escape: {line}"
    # A detection from the daemon holds the job: the hostile verdict must not
    # be able to sneak a clean answer past the hold rule either.
    assert_held(status)
    # Controller-side, independent of the daemon's own report: the /session
    # traversal probe wrote through /session/.. inside its sandbox, so
    # nothing it created may exist anywhere under the controller's state
    # root. One blind spot, by design of when this runs: the clamd session's
    # parent is the scanner's TempDir, which is torn down before the job
    # reaches its reported status, so a marker written there would be gone
    # by the time this scans - for the session parent itself, the
    # worker-reported device check is the evidence. This scan proves no
    # marker survived anywhere else in the state tree.
    state = daemon.root / 'state'
    escapes = [p for p in state.rglob('escape')]
    assert not escapes, f'escape directory reached the state tree: {escapes}'
    print(f'PASS: hostile clamd denied on all {len(expected)} boundary probes', flush=True)


def main():
    proofs = [prove_pipeline, prove_failure, prove_chunk_scratch, prove_scan_policy,
              prove_engine_regex_limit, prove_scan_workers, prove_export_concurrency,
              prove_member_manifest, prove_mtree_leaf, prove_mtree_container, prove_terminal,
              prove_worker_containment, prove_undeclared_extraction, prove_scan_timings]
    if CLAMD is not None:
        proofs += [prove_clamd, prove_clamd_scan_workers, prove_clamd_chunks, prove_hostile_clamd]
    # The oversized member is the one proof that writes hundreds of MiB through the real
    # pipeline, so it is opt-in like the benchmark rather than part of the routine cycle.
    if os.environ.get('PORTSTAMP_LARGE_MEMBER'):
        proofs.append(prove_large_member)
    for proof in proofs:
        with tempfile.TemporaryDirectory(prefix='pstamp-') as temp:
            daemon = Daemon(Path(temp))
            try:
                proof(daemon)
            except Exception:
                if daemon.log.exists():
                    print(daemon.log.read_text(), file=sys.stderr)
                raise
            finally:
                daemon.close()


if __name__ == '__main__':
    main()
