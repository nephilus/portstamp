"""Root-folder intake, job-boundary capacity gate and root-run sequencing proofs.

Each proof runs the real jobd on a temporary root with pinned ClamAV. Root-folder mode lists
first-level folders, each becoming one child job in a durable run; loose files at the root are
refused at startup. A child whose boundary formula fails is recorded as a durable held job, stops
the run, and moves only on an operator Retry after the formula passes or closes on Cancel. A
denied release or a waiver decision advances the run without delivery and records which outcome.

Run with `python3 -B tests/root.py` after `cargo build --bins`, with PORTSTAMP_CLAMSCAN,
PORTSTAMP_LIB_DIR and PORTSTAMP_CLAMD set for the pinned tools.
"""

from pathlib import Path
import json
import os
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'tests'))
import pipeline
import release
import waiver as waiver_proofs

from pipeline import Daemon, poll

AUDIT_RESERVE = 64 * 1024 * 1024


def ledger_rows(daemon, sql, params=()):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(sql, params)]


def root_children(daemon):
    return ledger_rows(
        daemon,
        'SELECT run, seq, folder, bytes, job, outcome, detail '
        'FROM root_children ORDER BY run, seq',
    )


def root_runs(daemon):
    return ledger_rows(daemon, 'SELECT id, status FROM root_runs ORDER BY id')


def start_root(daemon, names=None, reverse=False):
    entries = daemon.call('Intake', offset=0)['Intake']['entries']
    if names is not None:
        entries = [entry for entry in entries if entry['name'] in names]
    tokens = [entry['token'] for entry in entries]
    if reverse:
        tokens.reverse()
    reply = daemon.call('Start', selected=tokens)
    assert 'Accepted' in reply, reply
    return reply['Accepted']['job'], entries


def refresh(daemon, job):
    reply = daemon.call('Status', job=job)
    assert 'Error' not in reply, reply
    return reply['Status']


def prove_loose_file_refused():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-loose-') as temp:
        daemon = Daemon(Path(temp))
        try:
            raised = None
            try:
                daemon.start('--intake-mode', 'root-folders', definitions_age=3600)
            except AssertionError as error:
                raised = str(error)
            log = daemon.log.read_text() if daemon.log.exists() else ''
            assert raised is not None and 'root-folder intake refuses loose entry' in (
                raised + log
            ), (raised, log)
        finally:
            daemon.close()
    print('PASS: root-folder intake refuses a loose first-level file instead of skipping it',
          flush=True)


def prove_flat_gate_formula():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-flat-') as temp:
        daemon = Daemon(Path(temp))
        try:
            big = 1 << 60
            daemon.start(expanded_limit=big, definitions_age=3600)
            intake = daemon.call('Intake', offset=0)['Intake']
            assert intake['reserve_bytes'] == big + daemon_chunk(daemon) + AUDIT_RESERVE, intake
            entry = next(item for item in intake['entries'] if item['name'] == 'notes.txt')
            reply = daemon.call('Start', selected=[entry['token']])
            assert 'Error' in reply and 'selection refused: insufficient staging capacity' in (
                reply['Error']
            ), reply
            assert 'free space must exceed' in reply['Error'], reply
            assert 'expanded_limit %d' % big in reply['Error'], reply
            assert 'audit_reserve %d' % AUDIT_RESERVE in reply['Error'], reply
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM jobs')[0]['n'] == 0
        finally:
            daemon.close()
    print('PASS: flat Start uses the same strict job-boundary formula and refuses a selection '
          'without creating a job', flush=True)


def daemon_chunk(daemon):
    # Daemon.start defaults scan_limit to 65536 and chunk_size to min(64 MiB, scan_limit).
    return min(64 * 1024 * 1024, daemon_scan_limit())


def daemon_scan_limit():
    return 65536


def prove_capacity_hold_retry_cancel():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-hold-') as temp:
        root = Path(temp)
        daemon = Daemon(root)
        try:
            pipeline.replace_intake(daemon, {
                'alpha': [('a.txt', b'alpha\n')],
                'beta': [('b.txt', b'beta\n')],
            })
            big = 1 << 60
            daemon.start('--intake-mode', 'root-folders', expanded_limit=big,
                         definitions_age=3600)
            page = daemon.call('Intake', offset=0)['Intake']
            assert page['root_folders'] is True, page
            assert [entry['name'] for entry in page['entries']] == ['alpha', 'beta'], page
            free = page['free_bytes']
            original = len(b'alpha\n')
            required = original + big + AUDIT_RESERVE + min(64 * 1024 * 1024, 65536)
            assert free <= required, (free, required)

            first, entries = start_root(daemon, reverse=True)
            status = refresh(daemon, first)
            assert status['processing'] == 'capacity_held', status
            detail = status['detail']
            assert 'capacity hold:' in detail and 'insufficient staging capacity' in detail, detail
            assert 'original %d' % original in detail, detail
            assert 'expanded_limit %d' % big in detail, detail
            assert 'audit_reserve %d' % AUDIT_RESERVE in detail, detail
            assert 'margin %d' % min(64 * 1024 * 1024, 65536) in detail, detail
            assert not (root / 'state' / 'jobs' / str(first)).exists()

            rows = root_children(daemon)
            assert [(row['folder'], row['outcome'], row['job']) for row in rows] == [
                ('alpha', 'capacity_held', first),
                ('beta', 'pending', None),
            ], rows
            active = daemon.call('Active')['Active']
            assert active and active['job'] == first and active['processing'] == 'capacity_held'

            retry = daemon.call('Retry', job=first)
            assert 'Error' in retry and 'insufficient staging capacity' in retry['Error'], retry
            status = refresh(daemon, first)
            assert status['processing'] == 'capacity_held', status
            rows = root_children(daemon)
            assert rows[1]['job'] is None and rows[1]['outcome'] == 'pending', rows

            assert daemon.call('Cancel', job=first) == 'Cancelled'
            rows = poll(
                lambda: (lambda current: current if current[0]['outcome'] == 'cancelled'
                         and current[1]['job'] is not None else None)(root_children(daemon)),
                timeout=10,
            )
            assert rows[0]['folder'] == 'alpha' and rows[0]['outcome'] == 'cancelled', rows
            second = rows[1]['job']
            assert rows[1]['folder'] == 'beta' and rows[1]['outcome'] == 'capacity_held', rows
            assert not (root / 'state' / 'jobs' / str(second)).exists()
            second_status = refresh(daemon, second)
            assert second_status['processing'] == 'capacity_held', second_status

            assert daemon.call('Cancel', job=second) == 'Cancelled'
            runs = poll(
                lambda: (lambda current: current if current and current[0]['status'] == 'complete'
                         else None)(root_runs(daemon)),
                timeout=10,
            )
            assert runs[0]['status'] == 'complete', runs
            outcomes = [row['outcome'] for row in root_children(daemon)]
            assert outcomes == ['cancelled', 'cancelled'], outcomes
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM jobs')[0]['n'] == 2
        finally:
            daemon.close()
    print('PASS: a root child refused by the strict boundary formula is a durable held job, '
          'Retry rechecks the formula, and Cancel closes it and advances only after cancel',
          flush=True)


def prove_capacity_retry_after_restart():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-retry-') as temp:
        root = Path(temp)
        daemon = Daemon(root)
        try:
            pipeline.replace_intake(daemon, {
                'alpha': [('notes.txt', b'Synthetic root child notes.\n')],
            })
            big = 1 << 60
            daemon.start('--intake-mode', 'root-folders', expanded_limit=big,
                         definitions_age=3600)
            job, _ = start_root(daemon)
            status = refresh(daemon, job)
            assert status['processing'] == 'capacity_held', status
            daemon.close()

            daemon.start('--intake-mode', 'root-folders', definitions_age=3600)
            status = refresh(daemon, job)
            assert status['processing'] == 'capacity_held', status
            assert not (root / 'state' / 'jobs' / str(job)).exists()
            rows = root_children(daemon)
            assert rows[0]['outcome'] == 'capacity_held', rows

            reply = daemon.call('Retry', job=job)
            assert 'Error' not in reply, reply
            status = daemon.finish(job)
            assert status['processing'] == 'reported', status
            assert (root / 'state' / 'jobs' / str(job)).exists()
            rows = root_children(daemon)
            assert rows[0]['outcome'] == 'active' and rows[0]['job'] == job, rows
        finally:
            daemon.close()
    print('PASS: a held root child stays held across restart with no automatic retry, and an '
          'operator Retry moves it after the formula passes', flush=True)


def prove_cancel_split_state_reconciled():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-split-') as temp:
        root = Path(temp)
        daemon = Daemon(root)
        try:
            pipeline.replace_intake(daemon, {
                'alpha': [('a.txt', b'alpha\n')],
                'beta': [('b.txt', b'beta\n')],
            })
            big = 1 << 60
            daemon.start('--intake-mode', 'root-folders', expanded_limit=big,
                         definitions_age=3600)
            first, _ = start_root(daemon)
            assert refresh(daemon, first)['processing'] == 'capacity_held'
            daemon.close()

            # Simulate the crash window between recording the job's terminal cancellation and
            # updating its root child row.
            with sqlite3.connect(root / 'state' / 'ledger.sqlite3') as db:
                db.execute(
                    "UPDATE jobs SET processing = 'cancelled', detail = ? WHERE job = ?",
                    ('cancelled by operator while held at the job-boundary capacity gate',
                     first),
                )
            rows = root_children(daemon)
            assert rows[0]['outcome'] == 'capacity_held' and rows[0]['job'] == first, rows
            assert rows[1]['outcome'] == 'pending' and rows[1]['job'] is None, rows

            daemon.start('--intake-mode', 'root-folders', expanded_limit=big,
                         definitions_age=3600)
            rows = root_children(daemon)
            assert rows[0]['outcome'] == 'cancelled' and rows[0]['job'] == first, rows
            second = rows[1]['job']
            assert second is not None and second != first, rows
            assert rows[1]['outcome'] == 'capacity_held', rows
            assert refresh(daemon, second)['processing'] == 'capacity_held'

            assert daemon.call('Cancel', job=second) == 'Cancelled'
            poll(
                lambda: (lambda current: current if current and current[0]['status'] == 'complete'
                         else None)(root_runs(daemon)),
                timeout=10,
            )
            rows = root_children(daemon)
            assert [row['outcome'] for row in rows] == ['cancelled', 'cancelled'], rows
            assert refresh(daemon, second)['processing'] == 'cancelled'
        finally:
            daemon.close()
    print('PASS: a restart reconciles a capacity_held child whose job was already cancelled, '
          'advances the root run, and a fresh held cancel commits the job and child atomically',
          flush=True)


def prove_release_denied_advances():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-denied-') as temp:
        root = Path(temp)
        uploader = release.FakeUploader(root)
        daemon = release.ReleaseDaemon(root, uploader)
        keys = release.Keys(root)
        try:
            pipeline.replace_intake(daemon, {
                'alpha': [('notes.txt', b'alpha child\n')],
                'beta': [('notes.txt', b'beta child\n')],
            })
            trust = release.trust_file(root, keys)
            daemon.start('--intake-mode', 'root-folders', '--release-trust', str(trust),
                         definitions_age=release.DEFINITIONS_MAX_AGE)
            first, _ = start_root(daemon)
            assert daemon.finish(first)['processing'] == 'reported'
            rows = root_children(daemon)
            assert rows[0]['folder'] == 'alpha' and rows[1]['job'] is None, rows

            def deny(job):
                record = release.capture_or_fail(daemon, job)
                body = release.decision_body(record, outcome='denied')
                reply = release.import_decision(daemon, body, keys.sign(body))
                assert 'Error' not in reply, reply
                release.poll_state(daemon, job, {'denied'})
                return record

            deny(first)
            rows = poll(
                lambda: (lambda current: current if current[0]['outcome'] == 'denied'
                         and current[1]['job'] is not None else None)(root_children(daemon)),
                timeout=10,
            )
            assert rows[0]['folder'] == 'alpha' and 'denied' in rows[0]['detail'], rows
            second = rows[1]['job']
            assert rows[1]['folder'] == 'beta' and second != first, rows
            assert daemon.finish(second)['processing'] == 'reported'

            deny(second)
            poll(
                lambda: (lambda current: current if current and current[0]['status'] == 'complete'
                         else None)(root_runs(daemon)),
                timeout=10,
            )
            rows = root_children(daemon)
            assert [row['outcome'] for row in rows] == ['denied', 'denied'], rows
            assert [row['folder'] for row in rows] == ['alpha', 'beta'], rows
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM release_deliveries')[0]['n'] == 0
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM release_capabilities')[0]['n'] == 0
        finally:
            daemon.close()
            uploader.close()
    print('PASS: a denied release is a terminal child outcome and advances the root run to the '
          'next child without delivery', flush=True)


def prove_waiver_resolved_advances():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-waiver-') as temp:
        root = Path(temp)
        daemon = Daemon(root)
        keys_dir = root / 'waiver-keys'
        keys_dir.mkdir(mode=0o700)
        keys = waiver_proofs.Keys(keys_dir)
        try:
            source = (daemon.intake / 'oversized.bin').read_bytes()
            pipeline.replace_intake(daemon, {
                'alpha': [('oversized.bin', source)],
                'beta': [('oversized.bin', source)],
            })
            trust = waiver_proofs.trust_file(root, keys)
            daemon.start('--intake-mode', 'root-folders', '--waiver-trust', str(trust),
                         definitions_age=waiver_proofs.DEFINITIONS_MAX_AGE)
            first, _ = start_root(daemon)
            assert daemon.finish(first)['processing'] == 'reported'
            waiver_proofs.held_partial(daemon, first)

            code, record, error = waiver_proofs.request(daemon, first)
            assert code == 0, error
            body = waiver_proofs.decision_body(record, outcome='approved')
            code, imported, error = waiver_proofs.import_decision(
                daemon, root, body, keys.sign(body)
            )
            assert code == 0, error

            def first_advanced():
                refresh(daemon, first)
                current = root_children(daemon)
                if current[0]['outcome'] == 'waived_approved' and current[1]['job'] is not None:
                    return current
                return None

            rows = poll(first_advanced, timeout=10)
            second = rows[1]['job']
            assert rows[0]['folder'] == 'alpha' and second != first, rows
            assert daemon.finish(second)['processing'] == 'reported'
            waiver_proofs.held_partial(daemon, second)

            code, record, error = waiver_proofs.request(daemon, second)
            assert code == 0, error
            body = waiver_proofs.decision_body(record, outcome='denied')
            code, imported, error = waiver_proofs.import_decision(
                daemon, root, body, keys.sign(body)
            )
            assert code == 0, error

            def finished():
                refresh(daemon, second)
                current = root_runs(daemon)
                if current and current[0]['status'] == 'complete':
                    return current
                return None

            poll(finished, timeout=10)
            rows = root_children(daemon)
            assert [row['outcome'] for row in rows] == ['waived_approved', 'waived_denied'], rows
            assert [row['folder'] for row in rows] == ['alpha', 'beta'], rows
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM release_deliveries')[0]['n'] == 0
        finally:
            daemon.close()
    print('PASS: a waiver-resolved child advances the root run without delivery and records '
          'waived_approved versus waived_denied', flush=True)


class BlockingMediaBroker:
    """A minimal mediad socket that accepts Release and holds the reply until unblocked."""

    def __init__(self, root):
        self.directory = root / 'broker'
        self.directory.mkdir()
        os.chmod(self.directory, 0o2750)
        self.socket_path = self.directory / 'mediad.sock'
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.socket_path))
        self.listener.listen(4)
        self.seen = threading.Event()
        self.unblock = threading.Event()
        self.requests = []
        self.closed = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.closed:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                try:
                    length = struct.unpack('>I', exact(connection, 4))[0]
                    frame = json.loads(exact(connection, length))
                    self.requests.append(frame)
                    self.seen.set()
                    self.unblock.wait(30)
                    body = json.dumps({
                        'version': 1,
                        'payload': {'Released': None},
                    }, separators=(',', ':')).encode()
                    connection.sendall(struct.pack('>I', len(body)) + body)
                except (EOFError, OSError, ValueError):
                    pass

    def close(self):
        self.closed = True
        self.unblock.set()
        try:
            self.listener.close()
        except OSError:
            pass
        try:
            self.socket_path.unlink()
        except OSError:
            pass


def exact(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError('short media broker frame')
        data.extend(chunk)
    return bytes(data)


def prove_active_worker_blocks_advance():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-race-') as temp:
        root = Path(temp)
        broker = BlockingMediaBroker(root)
        daemon = Daemon(root)
        try:
            pipeline.replace_intake(daemon, {
                'alpha': [('alpha.bin', b'x' * (16 * 1024 * 1024))],
                'beta': [('notes.txt', b'beta child\n')],
            })
            daemon.start('--intake-mode', 'root-folders',
                         '--mediad-socket', str(broker.socket_path), definitions_age=3600)
            first, _ = start_root(daemon)
            grant_id = 'a' * 64
            with sqlite3.connect(root / 'state' / 'ledger.sqlite3') as db:
                db.execute(
                    "INSERT INTO device_grants "
                    "(id, job, request_id, state, detail, started_unix) "
                    "VALUES (?, ?, 'req-fixture', 'mounted', 'fixture open grant', ?)",
                    (grant_id, first, int(time.time())),
                )
            assert daemon.call('Cancel', job=first) == 'Cancelled'
            assert broker.seen.wait(10), 'the job worker never attempted the media grant release'
            assert any(
                isinstance(frame.get('payload'), dict)
                and frame['payload'].get('Release', {}).get('grant_id') == grant_id
                for frame in broker.requests
            ), broker.requests
            for _ in range(10):
                status = refresh(daemon, first)
                rows = root_children(daemon)
                assert status['processing'] == 'cancelled', status
                assert rows[0]['job'] == first and rows[1]['job'] is None, rows
                time.sleep(0.05)
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM jobs')[0]['n'] == 1

            broker.unblock.set()

            def advanced():
                refresh(daemon, first)
                current = root_children(daemon)
                if current[1]['job'] is not None:
                    return current
                return None

            rows = poll(advanced, timeout=10)
            assert rows[0]['outcome'] == 'cancelled', rows
            second = rows[1]['job']
            assert second is not None and rows[1]['outcome'] == 'active', rows
            assert daemon.finish(second)['processing'] == 'reported'
        finally:
            daemon.close()
            broker.close()
    print('PASS: a worker blocked releasing an open media grant keeps the next root child from '
          'starting until the engine reaps it', flush=True)


def prove_release_refused_advances():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-refused-') as temp:
        root = Path(temp)
        uploader = release.FakeUploader(root)
        daemon = release.ReleaseDaemon(root, uploader)
        keys = release.Keys(root)
        try:
            pipeline.replace_intake(daemon, {
                'alpha': [('notes.txt', b'alpha child\n')],
                'beta': [('notes.txt', b'beta child\n')],
            })
            trust = release.trust_file(root, keys)
            daemon.start('--intake-mode', 'root-folders', '--release-trust', str(trust),
                         definitions_age=release.DEFINITIONS_MAX_AGE)
            first, _ = start_root(daemon)
            assert daemon.finish(first)['processing'] == 'reported'
            record = release.capture_or_fail(daemon, first)
            original = root / 'state' / 'jobs' / str(first) / 'original' / '0000'
            changed = bytearray(original.read_bytes())
            changed[0] ^= 0xFF
            original.write_bytes(bytes(changed))
            body = release.decision_body(record)
            reply = release.import_decision(daemon, body, keys.sign(body))
            assert 'Error' not in reply, reply
            refused_status = release.poll_state(daemon, first, {'refused'})
            assert refused_status['state'] == 'refused', refused_status

            def advanced():
                refresh(daemon, first)
                current = root_children(daemon)
                if current[0]['outcome'] == 'refused' and current[1]['job'] is not None:
                    return current
                return None

            rows = poll(advanced, timeout=10)
            assert rows[0]['folder'] == 'alpha' and 'refused' in rows[0]['detail'], rows
            second = rows[1]['job']
            assert rows[1]['folder'] == 'beta' and second != first, rows
            assert daemon.finish(second)['processing'] == 'reported'
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM release_deliveries')[0]['n'] == 0
        finally:
            daemon.close()
            uploader.close()
    print('PASS: a refused release is a terminal child outcome and advances the root run to the '
          'next child without delivery', flush=True)


def prove_release_expired_advances():
    with tempfile.TemporaryDirectory(prefix='pstamp-root-expired-') as temp:
        root = Path(temp)
        uploader = release.FakeUploader(root)
        daemon = release.ReleaseDaemon(root, uploader)
        keys = release.Keys(root)
        try:
            pipeline.replace_intake(daemon, {
                'alpha': [('notes.txt', b'alpha child\n')],
                'beta': [('notes.txt', b'beta child\n')],
            })
            trust = release.trust_file(root, keys)
            daemon.start('--intake-mode', 'root-folders', '--release-trust', str(trust),
                         definitions_age=release.DEFINITIONS_MAX_AGE)
            first, _ = start_root(daemon)
            assert daemon.finish(first)['processing'] == 'reported'
            record = release.capture_or_fail(daemon, first)
            body = release.decision_body(record)
            reply = release.import_decision(daemon, body, keys.sign(body))
            assert 'Error' not in reply, reply
            release.poll_state(daemon, first, {'issued'})
            with sqlite3.connect(root / 'state' / 'ledger.sqlite3') as db:
                db.execute(
                    'UPDATE release_capabilities SET expires_unix = ? WHERE request_id = ?',
                    (int(time.time()) - 1, record['request']['id']),
                )
            expired_status = release.status(daemon, first)
            assert expired_status['state'] == 'expired', expired_status

            def advanced():
                refresh(daemon, first)
                current = root_children(daemon)
                if current[0]['outcome'] == 'expired' and current[1]['job'] is not None:
                    return current
                return None

            rows = poll(advanced, timeout=10)
            assert rows[0]['folder'] == 'alpha' and 'expired' in rows[0]['detail'], rows
            second = rows[1]['job']
            assert rows[1]['folder'] == 'beta' and second != first, rows
            assert daemon.finish(second)['processing'] == 'reported'
            assert ledger_rows(daemon, 'SELECT COUNT(*) AS n FROM release_deliveries')[0]['n'] == 0
        finally:
            daemon.close()
            uploader.close()
    print('PASS: an expired release is a terminal child outcome and advances the root run to the '
          'next child without delivery', flush=True)


def main():
    proofs = [
        prove_loose_file_refused,
        prove_flat_gate_formula,
        prove_capacity_hold_retry_cancel,
        prove_capacity_retry_after_restart,
        prove_cancel_split_state_reconciled,
        prove_release_denied_advances,
        prove_release_refused_advances,
        prove_release_expired_advances,
        prove_waiver_resolved_advances,
        prove_active_worker_blocks_advance,
    ]
    only = set()
    if '--only' in sys.argv:
        index = sys.argv.index('--only')
        if index + 1 >= len(sys.argv):
            raise SystemExit('--only needs comma-separated proof names')
        only = set(sys.argv[index + 1].split(','))
    for proof in proofs:
        if only and proof.__name__ not in only:
            continue
        proof()


if __name__ == '__main__':
    main()
