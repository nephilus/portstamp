"""Report-only waiver capture and signed-decision import, proved against the real daemon.

Each proof runs the real jobd with a pinned approver key on a temporary root, scans real fixtures
with the configured ClamAV tools, and drives `portstamp-waiver` exactly as an operator would. A
decision is recorded only when its exact bytes verify against the pinned key, and nothing here
changes a job's coverage or disposition: every accepted decision leaves the job partial and held.

Run with `python3 -B tests/waiver.py` after `cargo build --bins`, with PORTSTAMP_CLAMSCAN,
PORTSTAMP_LIB_DIR and PORTSTAMP_CLAMD set for the pinned tools.
"""

import hashlib
import json
import os
from pathlib import Path
import random
import sqlite3
import subprocess
import sys
import tempfile
import time

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'tests'))
import pipeline

from pipeline import Daemon, assert_held

WAIVER = pipeline.BINS / 'portstamp-waiver'
POLICY = 'waiver-policy-1'
APPROVER = 'approver-fixture'
APPROVED_CLASS = 'sql-dump'
UNLISTED_CLASS = 'csv-export'
REQUEST_FORMAT = 'portstamp-waiver-request/1'
DECISION_FORMAT = 'portstamp-waiver-decision/1'
# The daemon's freshness window in these proofs: the fixture definitions are written just now.
DEFINITIONS_MAX_AGE = 3600


class Keys:
    """One Ed25519 key pair per role, generated off the daemon with the fixed system OpenSSL."""

    def __init__(self, root):
        self.root = root
        for name in ('approver', 'impostor'):
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519',
                            '-out', str(root / f'{name}.key')], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            subprocess.run(['openssl', 'pkey', '-in', str(root / f'{name}.key'),
                            '-pubout', '-out', str(root / f'{name}.pem')], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        self.signing = root / 'approver.key'
        self.public = (root / 'approver.pem').read_text(encoding='ascii')
        self.impostor = root / 'impostor.key'

    def sign(self, body, key=None):
        """A raw 64-byte detached Ed25519 signature over exactly `body`."""
        message, signature = self.root / 'message.bin', self.root / 'message.sig'
        message.write_bytes(body)
        subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key or self.signing),
                        '-in', str(message), '-out', str(signature)], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        return signature.read_bytes()


def trust_file(root, keys, *, allow_limited=False):
    path = root / 'waiver-trust.json'
    path.write_text(json.dumps({
        'policy_id': POLICY,
        'approver': APPROVER,
        'public_key_pem': keys.public,
        'file_classes': [APPROVED_CLASS],
        'allow_limited_chunk_evidence': allow_limited,
    }), encoding='utf-8')
    path.chmod(0o600)
    return path


def waiver(*args):
    """Runs the operator command; returns (exit status, parsed stdout or None, stderr)."""
    result = subprocess.run([str(WAIVER), *map(str, args)], stdin=subprocess.DEVNULL,
                            capture_output=True, text=True)
    parsed = None
    if result.returncode == 0 and result.stdout.strip():
        parsed = json.loads(result.stdout)
    return result.returncode, parsed, result.stderr


def request(daemon, job, *, file_class=APPROVED_CLASS):
    return waiver('--socket', daemon.socket, 'request', '--job', job,
                  '--file-class', file_class,
                  '--data-owner', 'Data Owner Fixture',
                  '--recipient', 'Recipient Fixture',
                  '--destination', 'Approved destination fixture',
                  '--business-need', 'Synthetic proof of report-only capture',
                  '--safer-route', 'Whole-file inspection under the real cutoff',
                  '--safeguards', 'Synthetic fixture only; nothing leaves the host')


def decision_body(record, *, request_sha256=None, policy_id=None, issued=None, expires=None,
                  request_id=None, outcome='approved',
                  justification='Synthetic approver fixture decision'):
    now = int(time.time())
    return json.dumps({
        'format': DECISION_FORMAT,
        'request_id': request_id or record['request']['id'],
        'request_sha256': request_sha256 or record['request_sha256'],
        'policy_id': policy_id or POLICY,
        'outcome': outcome,
        'justification': justification,
        'issued_unix': now if issued is None else issued,
        'expires_unix': now + 3600 if expires is None else expires,
    }, separators=(',', ':')).encode()


def import_decision(daemon, root, body, signature):
    decision, sig = root / 'decision.json', root / 'decision.sig'
    decision.write_bytes(body)
    sig.write_bytes(signature)
    return waiver('--socket', daemon.socket, 'import', '--decision', decision, '--signature', sig)


def refused(daemon, root, body, signature, needle):
    code, parsed, error = import_decision(daemon, root, body, signature)
    assert code != 0 and parsed is None, (needle, parsed)
    assert needle in error, (needle, error)


def stored(daemon, request_id):
    """The exact request and signed decision text the ledger holds, with the digest."""
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        return db.execute(
            'SELECT r.request_bytes, r.request_sha256, d.decision_bytes, d.signature_hex '
            'FROM waiver_requests r LEFT JOIN waiver_decisions d ON d.request_id = r.id '
            'WHERE r.id = ?', (request_id,)).fetchone()


def held_partial(daemon, job):
    status = daemon.status(job)
    assert status['processing'] == 'reported', status
    assert status['coverage'] == 'partial', status
    assert_held(status)
    return status


def prove_waiver(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--waiver-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    held_partial(daemon, job)
    source = (daemon.intake / 'oversized.bin').read_bytes()

    code, parsed, error = request(daemon, job, file_class=UNLISTED_CLASS)
    assert code != 0 and parsed is None, (code, parsed)
    assert 'file class' in error, error
    code, listed, error = waiver('--socket', daemon.socket, 'list', '--job', job)
    assert code == 0 and listed == {'ids': [], 'more': False}, (listed, error)
    print('PASS: an unlisted file class is refused and nothing is captured', flush=True)

    complete = daemon.scan('notes.txt')
    assert complete['coverage'] == 'complete_configured_inspection', complete
    code, parsed, error = request(daemon, complete['job'])
    assert code != 0 and parsed is None, (code, parsed)
    assert 'partial' in error and 'held' in error, error
    print('PASS: a complete job is not eligible for a waiver request', flush=True)

    code, record, error = request(daemon, job)
    assert code == 0, error
    assert record['decision'] is None, record
    captured = record['request']
    assert captured['format'] == REQUEST_FORMAT, captured
    assert captured['job'] == job and captured['policy_id'] == POLICY, captured
    assert captured['input']['file_class'] == APPROVED_CLASS, captured
    assert len(captured['id']) == 32 and len(captured['approver_key_sha256']) == 64, captured
    assert [original['sha256'] for original in captured['originals']] == \
        [hashlib.sha256(source).hexdigest()], captured
    assert captured['originals'][0]['hold_reasons'] == ['intentional_chunking'], captured
    # The digest names the exact stored bytes, and the show output is that same record.
    body_text, digest, decision_bytes, signature_hex = stored(daemon, captured['id'])
    assert (digest, decision_bytes, signature_hex) == (record['request_sha256'], None, None)
    assert record['request_json'] == body_text, record
    assert hashlib.sha256(body_text.encode()).hexdigest() == digest, body_text
    assert json.loads(body_text) == captured, body_text
    code, shown, error = waiver('--socket', daemon.socket, 'show', '--id', captured['id'])
    assert code == 0 and shown == record, (shown, error)
    code, listed, error = waiver('--socket', daemon.socket, 'list', '--job', job)
    assert code == 0 and listed == {'ids': [captured['id']], 'more': False}, (listed, error)
    print('PASS: capture records the exact request bytes, their digest and the held original',
          flush=True)

    body = decision_body(record)
    refused(daemon, daemon.root, body, keys.sign(body, keys.impostor), 'signature')
    refused(daemon, daemon.root, body, keys.sign(body)[:-1], '64-byte')
    tampered = body.replace(b'Synthetic approver', b'Synthetic impostor')
    assert tampered != body
    refused(daemon, daemon.root, tampered, keys.sign(body), 'signature')
    for foreign, needle in (
        (decision_body(record, request_sha256='0' * 64), 'digest'),
        (decision_body(record, policy_id='other-policy'), 'policy'),
        (decision_body(record, request_id='f' * 32), 'unknown'),
    ):
        refused(daemon, daemon.root, foreign, keys.sign(foreign), needle)
    now = int(time.time())
    for window in ((now - 7200, now - 3600), (now + 3600, now + 7200)):
        stale = decision_body(record, issued=window[0], expires=window[1])
        refused(daemon, daemon.root, stale, keys.sign(stale), 'expired')
    code, shown, error = waiver('--socket', daemon.socket, 'show', '--id', captured['id'])
    assert code == 0 and shown['decision'] is None, (shown, error)
    print('PASS: wrong key, short signature, tampered body, foreign digest/policy/request and '
          'expired windows are refused and nothing is recorded', flush=True)

    signature = keys.sign(body)
    assert len(signature) == 64
    code, imported, error = import_decision(daemon, daemon.root, body, signature)
    assert code == 0, error
    assert imported['request'] == captured, imported
    assert imported['request_sha256'] == record['request_sha256'], imported
    recorded = imported['decision']
    assert recorded['approver'] == APPROVER, recorded
    assert recorded['decision']['outcome'] == 'approved', recorded
    assert recorded['decision']['request_sha256'] == record['request_sha256'], recorded
    assert recorded['imported_by_uid'] == os.geteuid(), recorded
    _, _, decision_bytes, signature_hex = stored(daemon, captured['id'])
    assert decision_bytes.encode() == body and signature_hex == signature.hex()
    assert recorded['signed_json'].encode() == body, recorded
    assert recorded['signature_hex'] == signature.hex(), recorded
    held_partial(daemon, job)
    print('PASS: a matching signed approval is recorded exactly and the job stays partial and held',
          flush=True)

    refused(daemon, daemon.root, body, signature, 'already')
    daemon.close()
    daemon.start('--waiver-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    refused(daemon, daemon.root, body, signature, 'already')
    code, shown, error = waiver('--socket', daemon.socket, 'show', '--id', captured['id'])
    assert code == 0 and shown == imported, (shown, error)
    _, _, decision_bytes, signature_hex = stored(daemon, captured['id'])
    assert decision_bytes.encode() == body and signature_hex == signature.hex()
    held_partial(daemon, job)
    print('PASS: one immutable decision survives a restart and the audit trail persists',
          flush=True)

    code, pending, error = request(daemon, job)
    assert code == 0, error
    denial = decision_body(pending, outcome='denied')
    denial_sig = keys.sign(denial)
    original = daemon.root / 'state' / 'jobs' / str(job) / 'original' / '0000'
    assert original.read_bytes() == source
    changed = bytearray(source)
    changed[0] ^= 0xFF
    original.write_bytes(bytes(changed))
    code, parsed, error = request(daemon, job)
    assert code != 0 and parsed is None, (code, parsed)
    assert 'digest' in error, error
    refused(daemon, daemon.root, denial, denial_sig, 'digest')
    original.write_bytes(source)
    code, restored, error = import_decision(daemon, daemon.root, denial, denial_sig)
    assert code == 0 and restored['decision']['decision']['outcome'] == 'denied', (restored, error)
    held_partial(daemon, job)
    print('PASS: changed originals block capture and import; a signed denial records after restoration',
          flush=True)


def prove_refusals(daemon):
    # A detection or an archive must never be waived, even beside an eligible oversized leaf: a
    # mixed job cannot omit the original that is not in policy.
    keys = Keys(daemon.root)
    marker = b'PORTSTAMP synthetic waiver detection fixture'
    (daemon.intake / 'detected.txt').write_bytes(marker)
    with (daemon.definitions / 'report-only.ndb').open('a', encoding='ascii') as db:
        db.write(f'Portstamp.Dev.WaiverMarker:0:*:{marker.hex()}\n')
    daemon.start('--waiver-trust', str(trust_file(daemon.root, keys)),
                 definitions_age=DEFINITIONS_MAX_AGE)
    for names, reason in (
        (('detected.txt', 'oversized.bin'), 'detection'),
        (('oversized.bin', 'nested.zip'), 'standalone originals'),
    ):
        status = daemon.scan(*names)
        assert_held(status)
        code, parsed, error = request(daemon, status['job'])
        assert code != 0 and parsed is None, (code, parsed)
        assert reason in error, error
        code, listed, error = waiver('--socket', daemon.socket, 'list', '--job', status['job'])
        assert code == 0 and listed == {'ids': [], 'more': False}, (listed, error)
    print('PASS: a detection or an archive alongside an oversized leaf cannot be waived',
          flush=True)


def prove_stale_scan(daemon):
    # A scan decision taken when the definitions were already past the freshness policy cannot be
    # waived. The real scan is aged afterwards rather than slept through.
    keys = Keys(daemon.root)
    daemon.start('--waiver-trust', str(trust_file(daemon.root, keys)),
                 definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    held_partial(daemon, job)
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        (snapshot,) = db.execute('SELECT snapshot FROM job_scan WHERE job = ?', (job,)).fetchone()
        snapshot = json.loads(snapshot)
        snapshot['definitions']['oldest_unix'] -= DEFINITIONS_MAX_AGE + 60
        db.execute('UPDATE job_scan SET snapshot = ? WHERE job = ?', (json.dumps(snapshot), job))
    code, parsed, error = request(daemon, job)
    assert code != 0 and parsed is None, (code, parsed)
    assert 'fresh' in error, error
    print('PASS: a stale scan decision cannot be waived', flush=True)


def prove_disabled(daemon):
    # Without a provisioned trust file the daemon has no approver to pin, so it refuses.
    daemon.start(definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    held_partial(daemon, job)
    code, parsed, error = request(daemon, job)
    assert code != 0 and parsed is None, (code, parsed)
    assert 'waiver' in error, error
    print('PASS: without a pinned approver key the daemon refuses waiver capture', flush=True)


def prove_limited_evidence(daemon):
    if pipeline.CLAMD is None:
        print('SKIP: limited daemon evidence needs the pinned clamd', flush=True)
        return
    # Only a daemon-backed chunk scan carries limited evidence, so this proof needs the pinned
    # clamd. A strict policy refuses that evidence; one that allows it accepts the same job.
    keys = Keys(daemon.root)
    daemon.start('--waiver-trust', str(trust_file(daemon.root, keys, allow_limited=False)),
                 definitions_age=DEFINITIONS_MAX_AGE, clamd=pipeline.CLAMD, timeout=20)
    job = daemon.submit('oversized.bin')
    status = daemon.await_terminal(job, timeout=120)
    assert status['processing'] == 'reported', status
    held_partial(daemon, job)
    code, parsed, error = request(daemon, job)
    assert code != 0 and parsed is None, (code, parsed)
    assert 'range evidence' in error, error
    daemon.close()

    daemon.start('--waiver-trust', str(trust_file(daemon.root, keys, allow_limited=True)),
                 definitions_age=DEFINITIONS_MAX_AGE, clamd=pipeline.CLAMD, timeout=20)
    code, record, error = request(daemon, job)
    assert code == 0, error
    # The pinned clamd proves every chunk through its own metadata document, so the only
    # residual hold is the intentional chunking itself; limited_engine_evidence appears only
    # when a range answered OK without that proof.
    assert record['request']['originals'][0]['hold_reasons'] == [
        'intentional_chunking'], record
    body = decision_body(record)
    code, imported, error = import_decision(daemon, daemon.root, body, keys.sign(body))
    assert code == 0, error
    assert imported['decision']['decision']['outcome'] == 'approved', imported
    held_partial(daemon, job)
    print('PASS: daemon chunk evidence is refused by a strict policy and accepted by one that '
          'allows it; proven ranges hold for chunking alone, still held and partial', flush=True)


def main():
    proofs = [prove_waiver, prove_refusals, prove_stale_scan, prove_disabled, prove_limited_evidence]
    for proof in proofs:
        with tempfile.TemporaryDirectory(prefix='pstamp-waiver-') as temp:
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
