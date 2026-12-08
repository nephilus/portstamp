"""Audit-health hold and authenticated ST clearance, proved against the real daemon.

The publisher is stood in for by the exact health file it writes: a warning keeps work open, a
critical or stale record records a durable hold, and work is refused while it is open. Recovery
alone never clears it. A pinned Ed25519 ST key must sign a clearance bound to the open hold and
to a fresh `last_record_unix`; the clearance is single-use and a tampered body is refused.

Run with `python3 -B tests/audit.py` after `cargo build --bins`.
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'tests'))
sys.path.insert(0, str(PROJECT / 'dev-harness'))
from pipeline import Daemon, poll  # noqa: E402


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def write_health(path, state, *, reason='', checked=None, record=None):
    now = int(time.time())
    body = {
        'schema': 'portstamp-audit-health/1',
        'boot_id': boot_id(),
        'state': state,
        'reason': reason,
        'checked_unix': now if checked is None else checked,
        'free_bytes': 3 * 1024 ** 3,
        'log_bytes': 512 * 1024 ** 2,
        'last_record_unix': now - 30 if record is None else record,
    }
    path.write_text(json.dumps(body, separators=(',', ':')), encoding='utf-8')
    return body


def st_key(root):
    key = root / 'st.key'
    public = root / 'st.pub'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', key],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(['openssl', 'pkey', '-in', key, '-pubout', '-out', public],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    trust = root / 'audit-trust.json'
    trust.write_text(json.dumps({
        'st': 'ST test account',
        'public_key_pem': public.read_text(encoding='ascii'),
    }), encoding='utf-8')
    return key, trust


def sign(root, key, body):
    payload = root / 'clearance.json'
    signature = root / 'clearance.sig'
    payload.write_bytes(body)
    subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', key,
                    '-in', payload, '-out', signature],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return signature.read_bytes().hex()


def clearance(hold, *, recovery, justification='fresh audit record seen on disk, boot current'):
    now = int(time.time())
    return json.dumps({
        'format': 'portstamp-audit-clearance/1',
        'hold_id': hold['id'],
        'boot_id': boot_id(),
        'recovery_last_record_unix': recovery,
        'issued_unix': now,
        'expires_unix': now + 600,
        'justification': justification,
    }, separators=(',', ':')).encode()


def intake_token(daemon, name):
    page = daemon.call('Intake', offset=0)['Intake']
    for row in page['entries']:
        if row['name'] == name:
            return row['token']
    raise AssertionError(f'{name} missing from intake: {page}')


def prove_audit_hold_and_clearance(daemon):
    health = daemon.root / 'health.json'
    write_health(health, 'warning', reason='audit free space is below the early threshold')
    key, trust = st_key(daemon.root)
    daemon.start('--audit-health', str(health), '--audit-trust', str(trust),
                 clamscan='/bin/true')

    status = daemon.call('Audit')['Audit']
    assert status['monitored'] is True, status
    assert status['state'] == 'warning' and status['fresh'] is True, status
    assert status['hold'] is None, 'a warning must not record a hold'
    assert status['free_bytes'] == 3 * 1024 ** 3, status

    # The publisher's critical record is consumed without a restart and records a durable hold.
    write_health(health, 'critical', reason='audit logging suspended: disk full')
    status = poll(lambda: (lambda s: s if s.get('hold') else None)(daemon.call('Audit')['Audit']))
    assert status['state'] == 'critical', status
    hold = status['hold']
    assert hold['id'].startswith('hold-'), hold
    assert hold['reason'].startswith('audit logging suspended'), hold

    token = intake_token(daemon, 'notes.txt')
    refused = daemon.call('Start', selected=[token])
    assert 'Error' in refused and 'audit hold' in refused['Error'], refused
    # The publication gate is on the real uploader path, not only the console: capability
    # verification and receipt export both refuse while the hold is open.
    verify = daemon.call('DeliveryVerify', capability='0' * 64)
    assert 'Error' in verify and 'audit hold' in verify['Error'], verify
    export = daemon.call('Export', job=1)
    assert 'Error' in export and 'audit hold' in export['Error'], export

    # Recovery alone: a healthy fresh probe leaves the hold open, and a stale probe fails closed.
    recovered = write_health(health, 'ok', checked=int(time.time()) + 1,
                             record=hold['detected_unix'] + 1)
    status = daemon.call('Audit')['Audit']
    assert status['state'] == 'ok' and status['fresh'] is True, status
    assert status['hold'] and status['hold']['id'] == hold['id'], status
    refused = daemon.call('Start', selected=[token])
    assert 'Error' in refused and 'audit hold' in refused['Error'], refused

    # A tampered signed body cannot clear the hold.
    valid = clearance(hold, recovery=recovered['last_record_unix'])
    tampered = clearance(hold, recovery=recovered['last_record_unix'],
                         justification='a different claim that was never signed')
    signature = sign(daemon.root, key, valid)
    bad = daemon.call('AuditClearanceImport', clearance=tampered.decode(),
                      signature=signature)
    assert 'Error' in bad, bad
    status = daemon.call('Audit')['Audit']
    assert status['hold'] and status['hold']['id'] == hold['id'], status

    # A valid clearance records the live recovery proof, closes the hold, and unblocks start.
    cleared = daemon.call('AuditClearanceImport', clearance=valid.decode(),
                          signature=signature)
    assert 'AuditCleared' in cleared, cleared
    assert cleared['AuditCleared']['hold_id'] == hold['id'], cleared
    status = daemon.call('Audit')['Audit']
    assert status['hold'] is None, status
    assert status['state'] == 'ok' and status['fresh'] is True, status

    # Replay is refused: one clearance closes exactly one hold.
    replay = daemon.call('AuditClearanceImport', clearance=valid.decode(),
                         signature=signature)
    assert 'Error' in replay, replay

    accepted = daemon.call('Start', selected=[token])
    assert 'Accepted' in accepted, accepted


def prove_stale_source_fails_closed(daemon):
    health = daemon.root / 'health.json'
    now = int(time.time())
    write_health(health, 'ok', checked=now - 120, record=now - 1)
    daemon.start('--audit-health', str(health), clamscan='/bin/true')
    status = poll(lambda: (lambda s: s if s.get('hold') else None)(daemon.call('Audit')['Audit']))
    assert status['fresh'] is False, status
    assert status['state'] == 'critical', status
    assert status['hold'], status
    token = intake_token(daemon, 'notes.txt')
    refused = daemon.call('Start', selected=[token])
    assert 'Error' in refused and 'audit hold' in refused['Error'], refused


def main():
    proofs = [prove_audit_hold_and_clearance, prove_stale_source_fails_closed]
    for proof in proofs:
        with tempfile.TemporaryDirectory(prefix='pstamp-audit-') as temp:
            daemon = Daemon(Path(temp))
            try:
                proof(daemon)
            except Exception:
                if daemon.log.exists():
                    print(daemon.log.read_text(), file=sys.stderr)
                raise
            finally:
                daemon.close()
    print('PASS: audit hold is durable, fail-closed, and cleared only by a signed fresh proof',
          flush=True)


if __name__ == '__main__':
    main()
