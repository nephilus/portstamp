"""Release-authorization records proved against the real daemon.

Each proof runs the real jobd with a pinned release approver key on a temporary root and scans
real fixtures. Capture records the canonical manifest digest without rehashing the payload; an
imported decision records the durable intent and a background worker rehashes custody before an
issuance. Every accepted authorization is an evidence record: it does not change coverage, does
not deliver content, and a refused verification issues no capability.

Run with `python3 -B tests/release.py` after `cargo build --bins`, with PORTSTAMP_CLAMSCAN,
PORTSTAMP_LIB_DIR and PORTSTAMP_CLAMD set for the pinned tools; that runs the single-account
proofs and prints SKIP for the two-account proof. The two-account proof is
`python3 -B tests/release.py --roles` (the role proof alone) under root in a user namespace that
maps three uids, like `tests/approval.py --roles`; CI runs it with three numeric UIDs under sudo
and `unshare --net`.

This slice keeps the single-account development mode available exactly as waiver capture does:
the daemon account may import a signed decision, because the signature by the pinned key is the
authorization and nothing is delivered. The role proof shows the two-account rule, where only
the approver account may import.
"""

import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'tests'))
import pipeline

from pipeline import Daemon, poll

POLICY = 'release-policy-1'
APPROVER = 'release-approver-fixture'
DESTINATION = 's3://approved-release-fixture/releases'
OCI_DESTINATION = 'oci+http://127.0.0.1:5000/approved/repo'
NFS_DESTINATION = 'nfs:///srv/export/portstamp'
REQUEST_FORMAT = 'portstamp-release-request/1'
DECISION_FORMAT = 'portstamp-release-decision/2'
LEGACY_DECISION_FORMAT = 'portstamp-release-decision/1'
DEFINITIONS_MAX_AGE = 3600
PROFILE = 'lab-s3'
AUTO = object()
OMIT = object()


def destination_scheme(destination):
    if destination.startswith(('oci://', 'oci+http://')):
        return 'oci'
    return destination.split(':', 1)[0]


class FakeUploader:
    """A test-only uploader socket: advertises one profile and answers preflights.

    It is not the product and never ships. It proves jobd's ordering, the recorded attempt and
    the queue rules; the real uploader's own scheme checks are proved in tests/oci.py and
    tests/s3.py and the NFS mount-verification unit tests.
    """

    def __init__(self, root, *, gid=None, profile=PROFILE, destination=DESTINATION):
        self.root = root
        self.dir = root / 'uploader'
        self.dir.mkdir(exist_ok=True)
        self.dir.chmod(0o2750)
        if gid is not None:
            os.chown(self.dir, os.geteuid(), gid)
        self.socket = self.dir / 'uploader.sock'
        self.destination = destination
        self.profile = profile
        self.refuse = set()
        self.refuse_profiles = False
        self.refuse_preflight = False
        self.profile_delay = 0.0
        self.preflight_lag = 0
        self.connections = 0
        self.requests = []
        self.nonces = set()
        self.closed = False
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(os.fspath(self.socket))
        self.listener.listen(8)
        self.socket.chmod(0o660)
        if gid is not None:
            os.chown(self.socket, os.geteuid(), gid)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.closed:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                self.connections += 1
                try:
                    frame = receive(connection)
                    self.answer(connection, frame)
                except (OSError, EOFError, ValueError):
                    pass

    def answer(self, connection, frame):
        if frame == 'Profiles':
            if self.profile_delay:
                time.sleep(self.profile_delay)
            if self.refuse_profiles:
                send(connection, {'Refused': {'detail': 'fixture profile list unavailable'}})
                return
            send(connection, {'ProfilesList': {'profiles': [self.summary()]}})
            return
        if isinstance(frame, dict) and 'Preflight' in frame:
            if self.refuse_preflight:
                send(connection, {'Refused': {'detail': 'fixture preflight unavailable'}})
                return
            request = frame['Preflight']
            self.requests.append(request)
            now = int(time.time())
            refused = (request['destination'] in self.refuse
                       or request['profile'] != self.profile
                       or request['destination'] != self.destination
                       or request['nonce'] in self.nonces)
            self.nonces.add(request['nonce'])
            scheme = destination_scheme(self.destination)
            evidence = json.dumps({
                'scheme': scheme, 'destination': request['destination'],
                'check': {'s3': 'list_objects_v2', 'oci': 'head_manifest',
                          'nfs': 'stat_and_directory_read'}[scheme],
                'status': 200,
            }, separators=(',', ':'))
            observed = max(0, now - self.preflight_lag)
            outcome = {
                'nonce': request['nonce'],
                'profile': request['profile'],
                'scheme': scheme,
                'destination': request['destination'],
                'verdict': 'refused' if refused else 'pass',
                'detail': 'fixture refused' if refused else '',
                'evidence': evidence,
                'evidence_sha256': hashlib.sha256(evidence.encode()).hexdigest(),
                'observed_unix': observed,
                'expires_unix': observed + 900,
                'uploader_uid': os.geteuid(),
            }
            send(connection, {'PreflightResult': outcome})
            return
        send(connection, {'Refused': {'detail': 'fixture uploader answers profiles and preflight only'}})

    def summary(self):
        return {
            'name': self.profile,
            'scheme': destination_scheme(self.destination),
            'destination': self.destination,
        }

    def close(self):
        self.closed = True
        try:
            self.socket.unlink()
        except OSError:
            pass
        self.listener.close()


def send(connection, message):
    body = json.dumps(message).encode()
    connection.sendall(struct.pack('>I', len(body)) + body)


def receive(connection):
    length = struct.unpack('>I', read_exact(connection, 4))[0]
    return json.loads(read_exact(connection, length))


def read_exact(connection, size):
    data = b''
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError('short frame')
        data += chunk
    return data


class ReleaseDaemon(Daemon):
    """pipeline.Daemon that always points jobd at this root's fake uploader."""

    def __init__(self, root, uploader):
        super().__init__(root)
        self.uploader = uploader

    def start(self, *extra, **options):
        return super().start('--uploader-socket', str(self.uploader.socket), *extra, **options)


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


def trust_file(root, keys, destinations=(DESTINATION,)):
    path = root / 'release-trust.json'
    path.write_text(json.dumps({
        'policy_id': POLICY,
        'approver': APPROVER,
        'public_key_pem': keys.public,
        'destinations': list(destinations),
    }), encoding='utf-8')
    path.chmod(0o600)
    return path


def capture(daemon, job, *, destination=DESTINATION, profile=PROFILE,
            justification='Synthetic release authorization proof'):
    return daemon.call('ReleaseRequest', job=job, input={
        'destination': destination,
        'justification': justification,
    }, profile=profile, reply_timeout=30)


def capture_or_fail(daemon, job, **options):
    reply = capture(daemon, job, **options)
    assert 'Error' not in reply, reply
    return reply['ReleaseRecord']


def insert_decision_and_restart(daemon, trust, record, body, signature):
    """Simulate a durable decision whose worker verification starts on a fresh daemon."""
    request = record['request']
    daemon.close()
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute(
            'INSERT INTO release_decisions (request_id, request_sha256, decision_bytes, '
            'signature_hex, approver, key_sha256, imported_by_uid, imported_unix) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            (request['id'], record['request_sha256'], body.decode(), signature.hex(),
             APPROVER, request['approver_key_sha256'], os.geteuid(), int(time.time())))
        db.execute("UPDATE release_attempts SET state = 'verifying', "
                   "detail = 'decision recorded; release verification starts' "
                   'WHERE request_id = ?', (request['id'],))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)


def decision_body(record, *, request_sha256=None, policy_id=None, issued=None, expires=None,
                  request_id=None, outcome='approved', destination=None,
                  justification='Synthetic release approver fixture decision',
                  format=DECISION_FORMAT, scheme=AUTO, acknowledged_scheme=AUTO):
    now = int(time.time())
    destination = (destination if destination is not None
                   else record['request']['input']['destination'])
    if scheme is AUTO:
        scheme = destination_scheme(destination)
    if acknowledged_scheme is AUTO:
        acknowledged_scheme = (
            scheme if outcome == 'approved' and scheme in ('s3', 'nfs') else None
        )
    document = {
        'format': format,
        'request_id': request_id or record['request']['id'],
        'request_sha256': request_sha256 or record['request_sha256'],
        'policy_id': policy_id or POLICY,
        'outcome': outcome,
        'destination': destination,
    }
    if scheme is not OMIT:
        document['scheme'] = scheme
    if acknowledged_scheme is not OMIT:
        document['acknowledged_scheme'] = acknowledged_scheme
    document.update({
        'justification': justification,
        'issued_unix': now if issued is None else issued,
        'expires_unix': now + 3600 if expires is None else expires,
    })
    return json.dumps(document, separators=(',', ':')).encode()


def import_decision(daemon, body, signature):
    return daemon.call('ReleaseImport', decision=body.decode('utf-8'),
                       signature=signature.hex(), reply_timeout=120)


def refused(daemon, body, signature, needle):
    reply = import_decision(daemon, body, signature)
    assert 'Error' in reply and needle in reply['Error'], (needle, reply)


def status(daemon, job):
    reply = daemon.call('ReleaseStatus', job=job)
    assert 'Error' not in reply, reply
    return reply['ReleaseStatus']


def poll_state(daemon, job, wanted, timeout=30):
    def current():
        found = status(daemon, job)
        if found and found['state'] in wanted:
            return found
        return None

    return poll(current, timeout=timeout, interval=0.05)


def stored(daemon, request_id):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        return db.execute(
            'SELECT r.request_bytes, r.request_sha256, d.decision_bytes, d.signature_hex '
            'FROM release_requests r LEFT JOIN release_decisions d ON d.request_id = r.id '
            'WHERE r.id = ?', (request_id,)).fetchone()


def attempt(daemon, request_id):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        return db.execute(
            'SELECT state, detail FROM release_attempts WHERE request_id = ?',
            (request_id,)).fetchone()


def capability(daemon, request_id):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        return db.execute(
            'SELECT id, job, manifest_sha256, destination, issued_unix, expires_unix '
            'FROM release_capabilities WHERE request_id = ?', (request_id,)).fetchone()


def prove_disabled(daemon):
    # Without a provisioned release trust file there is no approver to pin, so capture refuses.
    daemon.start(definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    reply = capture(daemon, job)
    assert 'Error' in reply and 'release' in reply['Error'], reply
    print('PASS: without --release-trust the daemon refuses release capture', flush=True)


def prove_capture_and_import(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    scanned = daemon.status(job)
    assert scanned['processing'] == 'reported', scanned

    reply = capture(daemon, job, destination='s3://not-approved')
    assert 'Error' in reply and 'estination' in reply['Error'], reply
    print('PASS: a destination the release policy does not list is refused', flush=True)

    record = capture_or_fail(daemon, job)
    request = record['request']
    source = (daemon.intake / 'oversized.bin').read_bytes()
    assert request['format'] == REQUEST_FORMAT, request
    assert request['job'] == job and request['policy_id'] == POLICY, request
    assert request['scheme'] == 's3', request
    assert request['input'] == {'destination': DESTINATION,
                                'justification': 'Synthetic release authorization proof'}, request
    assert len(request['id']) == 64 and len(request['approver_key_sha256']) == 64, request
    for field in ('manifest_sha256', 'scan_sha256', 'definitions_digest'):
        assert len(request[field]) == 64, (field, request)
    assert request['original_count'] == 1 and request['derived_count'] == 0, request
    assert request['coverage'] == scanned['coverage'], request
    assert request['disposition'] == scanned['disposition'], request
    assert request['scan_decision'] == 'fresh', request
    body_text, digest, decision_bytes, signature_hex = stored(daemon, request['id'])
    assert (digest, decision_bytes, signature_hex) == (record['request_sha256'], None, None)
    assert record['request_json'] == body_text, record
    assert hashlib.sha256(body_text.encode()).hexdigest() == digest, body_text
    shown = daemon.call('ReleaseShow', id=request['id'])['ReleaseRecord']
    assert shown == record, shown
    pending = status(daemon, job)
    assert pending['request_id'] == request['id'] and pending['state'] == 'pending', pending
    print('PASS: capture records the exact request bytes, their digest and the manifest digest',
          flush=True)

    body = decision_body(record)
    refused(daemon, body, keys.sign(body, keys.impostor), 'signature')
    refused(daemon, body, keys.sign(body)[:-1], '64 bytes')
    tampered = body.replace(b'Synthetic release approver', b'Synthetic impostor')
    assert tampered != body
    refused(daemon, tampered, keys.sign(body), 'signature')
    for foreign, needle in (
        (decision_body(record, request_sha256='0' * 64), 'digest'),
        (decision_body(record, policy_id='other-policy'), 'policy'),
        (decision_body(record, request_id='f' * 64), 'unknown'),
        (decision_body(record, destination='s3://elsewhere'), 'destination'),
        (decision_body(record, scheme=OMIT), 'requires a scheme'),
        (decision_body(record, scheme='oci'), 'does not match'),
        (decision_body(record, acknowledged_scheme=OMIT), 'requires an acknowledged_scheme field'),
        (decision_body(record, acknowledged_scheme=None), 'acknowledged_scheme'),
        (decision_body(record, acknowledged_scheme='oci'), 'acknowledged_scheme'),
        (decision_body(record, outcome='denied', acknowledged_scheme='s3'), 'denial'),
        (decision_body(record, outcome='denied', acknowledged_scheme=OMIT),
         'requires an acknowledged_scheme field'),
        (decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=OMIT,
                       acknowledged_scheme=OMIT), 'cannot acknowledge'),
        (decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=None,
                       acknowledged_scheme=None), 'cannot carry scheme fields'),
    ):
        refused(daemon, foreign, keys.sign(foreign), needle)
    now = int(time.time())
    for window in ((now - 7200, now - 3600), (now + 3600, now + 7200)):
        stale = decision_body(record, issued=window[0], expires=window[1])
        refused(daemon, stale, keys.sign(stale), 'expired')
    assert status(daemon, job)['state'] == 'pending', status(daemon, job)
    assert stored(daemon, request['id'])[2] is None
    print('PASS: wrong key, short signature, tampered body, foreign digest/policy/request/'
          'destination and expired windows are refused and nothing is recorded', flush=True)

    signature = keys.sign(body)
    imported = import_decision(daemon, body, signature)['ReleaseRecord']
    assert imported['request'] == request, imported
    assert imported['decision']['approver'] == APPROVER, imported
    assert imported['decision']['decision']['outcome'] == 'approved', imported
    assert imported['decision']['decision']['destination'] == DESTINATION, imported
    assert imported['decision']['decision']['scheme'] == 's3', imported
    assert imported['decision']['decision']['acknowledged_scheme'] == 's3', imported
    assert imported['decision']['imported_by_uid'] == os.geteuid(), imported
    assert imported['status']['state'] in ('verifying', 'issued'), imported
    issued = poll_state(daemon, job, {'issued'})
    assert issued['request_id'] == request['id'], issued
    rows = capability(daemon, request['id'])
    assert rows is not None, 'no capability was issued'
    capability_id, capability_job, manifest, destination, _, expires = rows
    assert len(capability_id) == 64 and capability_job == job, rows
    assert manifest == request['manifest_sha256'], rows
    assert destination == DESTINATION, rows
    assert expires == imported['decision']['decision']['expires_unix'], rows
    assert attempt(daemon, request['id'])[0] == 'issued', attempt(daemon, request['id'])
    assert status(daemon, job)['capability_expires_unix'] == expires

    receipt = daemon.export(job)
    release = receipt.get('release')
    assert release is not None, receipt
    assert release['authorization_id'] == request['id'], release
    assert release['capability_state'] == 'issued', release
    assert release['approver'] == APPROVER and release['approver_uid'] == os.geteuid(), release
    assert release['key_sha256'] == request['approver_key_sha256'], release
    assert release['policy_id'] == POLICY, release
    assert release['destination'] == DESTINATION, release
    assert release['scheme'] == 's3', release
    assert release['acknowledged_scheme'] == 's3', release
    assert release['manifest_sha256'] == request['manifest_sha256'], release
    assert release['expires_unix'] == expires, release
    after = daemon.status(job)
    assert after['processing'] == 'reported' and after['coverage'] == scanned['coverage'], after
    print('PASS: a matching signed approval issues one capability, the receipt records it, and '
          'the job state is unchanged', flush=True)

    refused(daemon, body, signature, 'already')
    daemon.close()
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    assert status(daemon, job)['state'] == 'issued', status(daemon, job)
    assert capability(daemon, request['id']) == rows
    refused(daemon, body, signature, 'already')
    print('PASS: one capability survives a restart and a replay is refused', flush=True)


def prove_custody_drift(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job)
    original = daemon.root / 'state' / 'jobs' / str(job) / 'original' / '0000'
    source = bytearray(original.read_bytes())
    source[0] ^= 0xFF
    original.write_bytes(bytes(source))
    body = decision_body(record)
    imported = import_decision(daemon, body, keys.sign(body))['ReleaseRecord']
    assert imported['decision']['decision']['outcome'] == 'approved', imported
    refused_status = poll_state(daemon, job, {'refused'})
    assert 'digest' in refused_status['detail'] or 'original' in refused_status['detail'], \
        refused_status
    assert capability(daemon, record['request']['id']) is None
    assert attempt(daemon, record['request']['id'])[0] == 'refused'
    receipt = daemon.export(job)
    assert receipt['release']['capability_state'] == 'refused', receipt
    print('PASS: changed custody refuses release verification and issues no capability', flush=True)


def prove_derived_drift(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('nested.zip')['job']
    record = capture_or_fail(daemon, job)
    assert record['request']['derived_count'] > 0, record
    frozen = json.loads(
        (daemon.root / 'state' / 'jobs' / str(job) / 'frozen.json').read_text())
    victim = frozen[0]['name']
    (daemon.root / 'state' / 'jobs' / str(job) / 'output' / victim).unlink()
    body = decision_body(record)
    import_decision(daemon, body, keys.sign(body))
    refused_status = poll_state(daemon, job, {'refused'})
    assert 'frozen' in refused_status['detail'] or 'opening' in refused_status['detail'], \
        refused_status
    assert capability(daemon, record['request']['id']) is None
    print('PASS: a missing frozen derived file refuses release verification', flush=True)


def prove_expired(daemon):
    keys = Keys(daemon.root)
    daemon.start('--release-trust', str(trust_file(daemon.root, keys)),
                 definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job)
    for window in ((-7200, -3600), (3600, 7200)):
        now = int(time.time())
        body = decision_body(record, issued=now + window[0], expires=now + window[1])
        refused(daemon, body, keys.sign(body), 'expired')
    assert status(daemon, job)['state'] == 'pending', status(daemon, job)
    assert stored(daemon, record['request']['id'])[2] is None
    print('PASS: an expired or future-dated release decision is refused and not recorded',
          flush=True)


def prove_manifest_binding(daemon):
    keys = Keys(daemon.root)
    daemon.start('--release-trust', str(trust_file(daemon.root, keys)),
                 definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job)
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        (snapshot,) = db.execute('SELECT snapshot FROM job_scan WHERE job = ?', (job,)).fetchone()
        changed = json.loads(snapshot)
        changed['definitions']['digest'] = '0' * 64
        db.execute('UPDATE job_scan SET snapshot = ? WHERE job = ?',
                   (json.dumps(changed), job))
    body = decision_body(record)
    refused(daemon, body, keys.sign(body), 'changed')
    assert stored(daemon, record['request']['id'])[2] is None
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute('UPDATE job_scan SET snapshot = ? WHERE job = ?', (snapshot, job))
    signature = decision_body(record)
    imported = import_decision(daemon, signature, keys.sign(signature))['ReleaseRecord']
    assert imported['decision']['decision']['outcome'] == 'approved', imported
    poll_state(daemon, job, {'issued'})
    print('PASS: changed scan evidence fails the manifest binding, and restoring it lets the '
          'same request issue', flush=True)


def prove_empty_digest(daemon):
    keys = Keys(daemon.root)
    daemon.start('--release-trust', str(trust_file(daemon.root, keys)),
                 definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job)
    source = (daemon.intake / 'oversized.bin').read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute("UPDATE job_files SET sha256 = '' WHERE job = ? AND seq = 0", (job,))
    body = decision_body(record)
    refused(daemon, body, keys.sign(body), 'recorded digest')
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute('UPDATE job_files SET sha256 = ? WHERE job = ? AND seq = 0', (digest, job))
    imported = import_decision(daemon, body, keys.sign(body))['ReleaseRecord']
    assert imported['decision']['decision']['outcome'] == 'approved', imported
    poll_state(daemon, job, {'issued'})
    print('PASS: an original with no recorded digest refuses release, and restoring the digest '
          'lets the same request issue', flush=True)


def prove_worker_rechecks_scheme_acknowledgement(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job)
    request = record['request']
    legacy = decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=OMIT,
                           acknowledged_scheme=OMIT)
    signature = keys.sign(legacy)
    daemon.close()
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute(
            'INSERT INTO release_decisions (request_id, request_sha256, decision_bytes, '
            'signature_hex, approver, key_sha256, imported_by_uid, imported_unix) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            (request['id'], record['request_sha256'], legacy.decode(), signature.hex(),
             APPROVER, request['approver_key_sha256'], os.geteuid(), int(time.time())))
        db.execute("UPDATE release_attempts SET state = 'verifying', "
                   "detail = 'decision recorded; release verification starts' "
                   'WHERE request_id = ?', (request['id'],))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    refused_status = poll_state(daemon, job, {'refused'})
    assert 'acknowledge' in refused_status['detail'] or 'decision/2' in refused_status['detail'], \
        refused_status
    assert capability(daemon, request['id']) is None
    assert attempt(daemon, request['id'])[0] == 'refused'
    print('PASS: the verification worker rechecks the scheme acknowledgement and refuses a /1 '
          's3 decision even when it was inserted durably', flush=True)


def prove_worker_requires_explicit_acknowledgement_field(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys, destinations=(OCI_DESTINATION,)))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    daemon.uploader.destination = OCI_DESTINATION
    daemon.uploader.profile = 'lab-oci'
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    request = record['request']
    body = decision_body(record, acknowledged_scheme=OMIT)
    signature = keys.sign(body)
    insert_decision_and_restart(daemon, trust, record, body, signature)
    refused_status = poll_state(daemon, job, {'refused'})
    assert 'requires an acknowledged_scheme field' in refused_status['detail'], refused_status
    assert capability(daemon, request['id']) is None
    assert attempt(daemon, request['id'])[0] == 'refused'
    print('PASS: the verification worker requires the explicit acknowledged_scheme key even for '
          'OCI approval where null is allowed', flush=True)


def prove_worker_scheme_field_presence_by_version(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys, destinations=(OCI_DESTINATION,)))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    daemon.uploader.destination = OCI_DESTINATION
    daemon.uploader.profile = 'lab-oci'

    # /2 OCI approval with explicit null acknowledgement: durable worker accepts and issues.
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    body = decision_body(record, acknowledged_scheme=None)
    insert_decision_and_restart(daemon, trust, record, body, keys.sign(body))
    poll_state(daemon, job, {'issued'})
    assert capability(daemon, record['request']['id']) is not None

    # /1 with explicit null scheme fields: durable worker refuses both keys.
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    body = decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=None,
                         acknowledged_scheme=None)
    insert_decision_and_restart(daemon, trust, record, body, keys.sign(body))
    refused_status = poll_state(daemon, job, {'refused'})
    assert 'cannot carry scheme fields' in refused_status['detail'], refused_status
    assert capability(daemon, record['request']['id']) is None

    # /1 with both keys absent: durable worker accepts the legacy OCI decision.
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    body = decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=OMIT,
                         acknowledged_scheme=OMIT)
    insert_decision_and_restart(daemon, trust, record, body, keys.sign(body))
    poll_state(daemon, job, {'issued'})
    assert capability(daemon, record['request']['id']) is not None
    print('PASS: durable worker accepts explicit null on /2 OCI, refuses explicit null fields on '
          '/1, and accepts /1 with both keys absent', flush=True)


def prove_restart_reconciliation(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job)
    request = record['request']
    body = decision_body(record)
    signature = keys.sign(body)
    daemon.close()
    # The crash window after the decision and durable `verifying` intent but before the worker
    # ran: the next startup must resume verification from the ledger alone.
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute(
            'INSERT INTO release_decisions (request_id, request_sha256, decision_bytes, '
            'signature_hex, approver, key_sha256, imported_by_uid, imported_unix) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            (request['id'], record['request_sha256'], body.decode(), signature.hex(),
             APPROVER, request['approver_key_sha256'], os.geteuid(), int(time.time())))
        db.execute("UPDATE release_attempts SET state = 'verifying', "
                   "detail = 'decision recorded; release verification starts' "
                   'WHERE request_id = ?', (request['id'],))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    issued = poll_state(daemon, job, {'issued'})
    assert issued['request_id'] == request['id'], issued
    assert capability(daemon, request['id']) is not None
    print('PASS: a durable verifying intent resumes after a restart and issues once', flush=True)


def prove_oci_default_and_legacy_decisions(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys, destinations=(OCI_DESTINATION,)))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    daemon.uploader.destination = OCI_DESTINATION
    daemon.uploader.profile = 'lab-oci'

    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    request = record['request']
    assert request['scheme'] == 'oci', request
    refused(daemon, decision_body(record, scheme=OMIT), keys.sign(
        decision_body(record, scheme=OMIT)), 'requires a scheme')
    refused(daemon, decision_body(record, scheme='s3'), keys.sign(
        decision_body(record, scheme='s3')), 'does not match')
    acked = decision_body(record, acknowledged_scheme='oci')
    refused(daemon, acked, keys.sign(acked), 'OCI release approval')
    omitted = decision_body(record, acknowledged_scheme=OMIT)
    refused(daemon, omitted, keys.sign(omitted), 'requires an acknowledged_scheme field')
    body = decision_body(record)
    imported = import_decision(daemon, body, keys.sign(body))['ReleaseRecord']
    assert imported['decision']['decision']['scheme'] == 'oci', imported
    assert imported['decision']['decision']['acknowledged_scheme'] is None, imported
    poll_state(daemon, job, {'issued'})
    receipt = daemon.export(job)
    assert receipt['release']['scheme'] == 'oci', receipt['release']
    assert 'acknowledged_scheme' not in receipt['release'], receipt['release']
    print('PASS: OCI needs no acknowledgement, rejects a spurious one, and its receipt names '
          'the scheme', flush=True)

    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    legacy = decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=OMIT,
                           acknowledged_scheme=OMIT)
    imported = import_decision(daemon, legacy, keys.sign(legacy))['ReleaseRecord']
    assert imported['decision']['decision']['format'] == LEGACY_DECISION_FORMAT, imported
    assert imported['decision']['decision']['scheme'] is None, imported
    poll_state(daemon, job, {'issued'})

    # /1 with explicit null scheme fields is refused; the same request still accepts /1 omitted.
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    legacy_null = decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=None,
                                acknowledged_scheme=None)
    refused(daemon, legacy_null, keys.sign(legacy_null), 'cannot carry scheme fields')
    assert stored(daemon, record['request']['id'])[2] is None
    legacy = decision_body(record, format=LEGACY_DECISION_FORMAT, scheme=OMIT,
                           acknowledged_scheme=OMIT)
    import_decision(daemon, legacy, keys.sign(legacy))
    poll_state(daemon, job, {'issued'})

    # /2 denial: omitted key refused, explicit null accepted.
    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=OCI_DESTINATION, profile='lab-oci')
    denied_omitted = decision_body(record, outcome='denied', acknowledged_scheme=OMIT)
    refused(daemon, denied_omitted, keys.sign(denied_omitted),
            'requires an acknowledged_scheme field')
    denied_null = decision_body(record, outcome='denied', acknowledged_scheme=None)
    imported = import_decision(daemon, denied_null, keys.sign(denied_null))['ReleaseRecord']
    assert imported['decision']['decision']['outcome'] == 'denied', imported
    assert imported['decision']['decision']['acknowledged_scheme'] is None, imported
    poll_state(daemon, job, {'denied'})
    print('PASS: stored /1 OCI decisions remain valid with fields absent, /1 explicit null fields '
          'are refused, and /2 denial requires an explicit null acknowledgement key', flush=True)


def prove_nfs_requires_acknowledgement(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys, destinations=(NFS_DESTINATION,)))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    daemon.uploader.destination = NFS_DESTINATION
    daemon.uploader.profile = 'lab-nfs'

    job = daemon.scan('oversized.bin')['job']
    record = capture_or_fail(daemon, job, destination=NFS_DESTINATION, profile='lab-nfs')
    assert record['request']['scheme'] == 'nfs', record['request']
    omitted = decision_body(record, acknowledged_scheme=OMIT)
    refused(daemon, omitted, keys.sign(omitted), 'requires an acknowledged_scheme field')
    missing = decision_body(record, acknowledged_scheme=None)
    refused(daemon, missing, keys.sign(missing), 'acknowledged_scheme nfs')
    wrong = decision_body(record, acknowledged_scheme='s3')
    refused(daemon, wrong, keys.sign(wrong), 'acknowledged_scheme nfs')
    body = decision_body(record, acknowledged_scheme='nfs')
    imported = import_decision(daemon, body, keys.sign(body))['ReleaseRecord']
    assert imported['decision']['decision']['scheme'] == 'nfs', imported
    assert imported['decision']['decision']['acknowledged_scheme'] == 'nfs', imported
    poll_state(daemon, job, {'issued'})
    receipt = daemon.export(job)
    assert receipt['release']['scheme'] == 'nfs', receipt['release']
    assert receipt['release']['acknowledged_scheme'] == 'nfs', receipt['release']
    print('PASS: NFS approval requires acknowledged_scheme nfs and carries it into the '
          'decision and receipt', flush=True)


def prove_preflight_ordering_and_refusal(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys,
                           destinations=(DESTINATION, 'ftp://not-supported')))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']
    assert daemon.status(job)['processing'] == 'reported'

    # Ordering: a destination the pinned policy does not list is refused before the uploader is
    # contacted at all.
    before = daemon.uploader.connections
    reply = capture(daemon, job, destination='s3://not-approved')
    assert 'Error' in reply and 'olicy' in reply['Error'], reply
    assert daemon.uploader.connections == before, 'the uploader was contacted before the policy check'
    assert daemon.uploader.requests == [], daemon.uploader.requests
    # A destination the policy lists but whose scheme has no transport is refused by jobd
    # before the uploader is contacted as well.
    reply = capture(daemon, job, destination='ftp://not-supported')
    assert 'Error' in reply and 'scheme' in reply['Error'], reply
    assert daemon.uploader.connections == before, 'the uploader was contacted for an unknown scheme'
    print('PASS: an out-of-policy or unsupported-scheme destination is refused without '
          'contacting the uploader', flush=True)

    # A profile whose advertisement names another destination is refused by jobd after the
    # policy check and before any preflight request is sent to the uploader.
    daemon.uploader.destination = 's3://changed-destination/releases'
    reply = capture(daemon, job)
    assert 'Error' in reply and 'does not advertise' in reply['Error'], reply
    assert daemon.uploader.requests == [], daemon.uploader.requests
    daemon.uploader.destination = DESTINATION
    print('PASS: a profile that does not advertise the requested destination is refused before '
          'a preflight is sent', flush=True)

    # A refused preflight is recorded for audit and never captured or queued.
    daemon.uploader.refuse.add(DESTINATION)
    reply = capture(daemon, job)
    assert 'Error' in reply and 'preflight refused' in reply['Error'], reply
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        rows = db.execute(
            'SELECT verdict, destination, profile, request_id FROM release_preflights'
        ).fetchall()
        requests = db.execute('SELECT COUNT(*) FROM release_requests').fetchone()[0]
    assert len(rows) == 2, rows
    assert all(row[0] == 'refused' and row[1] == DESTINATION and row[2] == PROFILE
               and row[3] is None for row in rows), rows
    assert requests == 0, requests
    queue = daemon.call('ReleaseQueue', offset=0)
    assert 'ReleaseQueue' in queue and queue['ReleaseQueue']['entries'] == [], queue
    print('PASS: a failed preflight is recorded as an attempt and is never captured or queued',
          flush=True)

    # The same destination passes once the uploader accepts it; the request carries the block.
    daemon.uploader.refuse.clear()
    record = capture_or_fail(daemon, job)
    preflight = record['request']['preflight']
    assert preflight['verdict'] == 'pass' and preflight['profile'] == PROFILE, preflight
    assert preflight['destination'] == DESTINATION, preflight
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        claimed = db.execute(
            'SELECT request_id, evidence_sha256 FROM release_preflights WHERE nonce = ?',
            (preflight['nonce'],)).fetchone()
    assert claimed == (record['request']['id'], preflight['evidence_sha256']), claimed
    print('PASS: a passing preflight is embedded in the request digest and claimed once',
          flush=True)


def prove_preflight_transport_failure_recorded(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']

    daemon.uploader.refuse_profiles = True
    reply = capture(daemon, job)
    assert 'Error' in reply and 'preflight refused' in reply['Error'], reply
    assert 'uploader profile list failed' in reply['Error'], reply
    daemon.uploader.refuse_profiles = False
    daemon.uploader.refuse_preflight = True
    reply = capture(daemon, job)
    assert 'Error' in reply and 'preflight refused' in reply['Error'], reply
    assert 'uploader preflight failed' in reply['Error'], reply
    daemon.uploader.refuse_preflight = False
    daemon.uploader.close()
    reply = capture(daemon, job)
    assert 'Error' in reply and 'preflight refused' in reply['Error'], reply
    assert 'uploader profile list failed' in reply['Error'], reply

    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        rows = db.execute(
            'SELECT nonce, verdict, profile, scheme, destination, detail, evidence, '
            'uploader_uid, observed_unix, expires_unix, request_id '
            'FROM release_preflights ORDER BY rowid'
        ).fetchall()
        requests = db.execute('SELECT COUNT(*) FROM release_requests').fetchone()[0]
    assert len(rows) == 3, rows
    assert len({row[0] for row in rows}) == 3, rows
    for row, reason in zip(rows, ('profile list failed', 'preflight failed', 'profile list failed')):
        nonce, verdict, profile, scheme, destination, detail, evidence, uid, observed, expires, request_id = row
        assert verdict == 'refused' and profile == PROFILE and scheme == 's3', row
        assert destination == DESTINATION, row
        assert reason in detail, row
        assert '"source":"jobd"' in evidence, row
        assert uid == 0 and request_id is None, row
        assert expires - observed == 900, row
    assert requests == 0, requests
    print('PASS: uploader transport failures are recorded as refused jobd-side attempts '
          'and never captured', flush=True)


def prove_preflight_capture_clock(daemon):
    keys = Keys(daemon.root)
    trust = str(trust_file(daemon.root, keys))
    daemon.start('--release-trust', trust, definitions_age=DEFINITIONS_MAX_AGE)
    job = daemon.scan('oversized.bin')['job']

    # The profile advertisement takes longer than a second, so the uploader observes the
    # preflight after prepare()'s timestamp. Freshness must be judged at capture time.
    daemon.uploader.profile_delay = 1.2
    record = capture_or_fail(daemon, job)
    preflight = record['request']['preflight']
    assert preflight['verdict'] == 'pass', preflight
    assert preflight['observed_unix'] > record['request']['requested_unix'], \
        (preflight, record['request']['requested_unix'])
    print('PASS: a preflight observed after the profile RPC is accepted at capture',
          flush=True)

    # A pass that comes back past its 15-minute lifetime is refused at capture and no second
    # request is recorded.
    daemon.uploader.profile_delay = 0.0
    daemon.uploader.preflight_lag = 901
    reply = capture(daemon, job)
    assert 'Error' in reply and 'preflight is not fresh' in reply['Error'], reply
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        count = db.execute('SELECT COUNT(*) FROM release_requests').fetchone()[0]
    assert count == 1, count
    print('PASS: a delayed preflight returned past its lifetime is refused at capture',
          flush=True)


def prove_roles(root):
    """The real two-account rule: only the approver account may import a release decision."""
    import approval
    import waiver

    service, operator, approver = approval.mapped_uids(3)
    gid = approver
    binaries = root / 'bin'
    binaries.mkdir(mode=0o755)
    for name in ('portstamp-jobd', 'portstamp-tui', 'portstamp-waiver',
                 'portstamp-worker-extract'):
        source = pipeline.BINS / name
        target = binaries / name
        target.write_bytes(source.read_bytes())
        target.chmod(0o755)
    keys = Keys(root)
    release_trust = trust_file(root, keys)
    release_trust.chmod(0o644)
    waiver_trust = waiver.trust_file(root, keys)
    waiver_trust.chmod(0o644)
    uploader = FakeUploader(root, gid=service)
    daemon = approval.RoleDaemon(root, service, gid, operator, binaries)
    try:
        daemon.start('--waiver-trust', str(waiver_trust),
                     '--release-trust', str(release_trust),
                     '--uploader-socket', str(uploader.socket),
                     '--operator-uid', str(operator),
                     '--approver-uid', str(approver), timeout=30)
        path = daemon.socket
        page = approval.call_as(path, operator, gid, 'Intake', offset=0)['Intake']
        token = next(row['token'] for row in page['entries'] if row['name'] == 'oversized.bin')
        job = approval.call_as(path, operator, gid, 'Start', selected=[token])['Accepted']['job']

        def reported():
            found = approval.call_as(path, operator, gid, 'Status', job=job)['Status']
            return found if found and found['processing'] in (
                'reported', 'failed', 'cancelled') else None

        scanned = poll(reported, timeout=180)
        assert scanned['processing'] == 'reported', scanned
        # Only the operator account may capture a request and trigger its preflight.
        before_preflights = len(uploader.requests)
        refused = approval.call_as(
            path, approver, gid, 'ReleaseRequest', job=job,
            input={'destination': DESTINATION,
                   'justification': 'Synthetic two-account release proof'},
            profile=PROFILE, reply_timeout=30)
        assert 'Error' in refused and 'not permitted' in refused['Error'], refused
        assert len(uploader.requests) == before_preflights, uploader.requests
        captured = approval.call_as(
            path, operator, gid, 'ReleaseRequest', job=job,
            input={'destination': DESTINATION,
                   'justification': 'Synthetic two-account release proof'},
            profile=PROFILE, reply_timeout=30)['ReleaseRecord']
        request = captured['request']
        body = decision_body(captured)
        signature = keys.sign(body)
        refused = approval.call_as(path, operator, gid, 'ReleaseImport',
                                   decision=body.decode(), signature=signature.hex())
        assert 'only the approver' in refused.get('Error', ''), refused
        # A request is not presented while its profile or destination no longer matches the
        # uploader's live advertisement.
        uploader.destination = 's3://changed-destination/releases'
        hidden = approval.call_as(path, approver, gid, 'ReleaseQueue', offset=0)['ReleaseQueue']
        assert hidden['entries'] == [], hidden
        uploader.destination = DESTINATION
        print('PASS: the approver queue hides a release request when the live profile destination '
              'changes', flush=True)
        queue = approval.call_as(path, approver, gid, 'ReleaseQueue', offset=0)['ReleaseQueue']
        assert [entry['id'] for entry in queue['entries']] == [request['id']], queue
        assert queue['entries'][0]['profile'] == PROFILE, queue
        assert queue['entries'][0]['scheme'] == 's3', queue
        assert queue['entries'][0]['destination'] == DESTINATION, queue
        assert queue['entries'][0]['evidence_sha256'] == request['preflight']['evidence_sha256'], \
            queue
        shown = approval.call_as(path, approver, gid, 'ReleaseShow',
                                 id=request['id'])['ReleaseRecord']
        assert shown['request'] == request, shown
        imported = approval.call_as(path, approver, gid, 'ReleaseImport',
                                    decision=body.decode(),
                                    signature=signature.hex())['ReleaseRecord']
        assert imported['decision']['imported_by_uid'] == approver, imported

        def issued():
            found = approval.call_as(path, operator, gid, 'ReleaseStatus', job=job)['ReleaseStatus']
            return found if found and found['state'] == 'issued' else None

        assert poll(issued, timeout=30) is not None
        print('PASS: only the approver account imports the release decision, and the operator '
              'observes the issued capability', flush=True)
    finally:
        daemon.close()
        uploader.close()


def main():
    if '--roles' in sys.argv:
        import approval
        if not approval.namespace_root():
            raise SystemExit('--roles needs root in a user namespace; run '
                             '`unshare --user --map-root-user --map-auto --net python3 -B '
                             'tests/release.py --roles` or as real root')
        with tempfile.TemporaryDirectory(prefix='pstamp-release-roles-') as temp:
            root = Path(temp)
            root.chmod(0o755)
            prove_roles(root)
        return
    proofs = [
        prove_disabled,
        prove_oci_default_and_legacy_decisions,
        prove_nfs_requires_acknowledgement,
        prove_preflight_ordering_and_refusal,
        prove_preflight_transport_failure_recorded,
        prove_preflight_capture_clock,
        prove_capture_and_import,
        prove_custody_drift,
        prove_derived_drift,
        prove_expired,
        prove_manifest_binding,
        prove_empty_digest,
        prove_worker_rechecks_scheme_acknowledgement,
        prove_worker_requires_explicit_acknowledgement_field,
        prove_worker_scheme_field_presence_by_version,
        prove_restart_reconciliation,
    ]
    for proof in proofs:
        with tempfile.TemporaryDirectory(prefix='pstamp-release-') as temp:
            root = Path(temp)
            uploader = FakeUploader(root)
            daemon = ReleaseDaemon(root, uploader)
            try:
                proof(daemon)
            except Exception:
                if daemon.log.exists():
                    print(daemon.log.read_text(), file=sys.stderr)
                raise
            finally:
                daemon.close()
                uploader.close()
    print('SKIP: the real two-account release proof needs --roles', flush=True)


if __name__ == '__main__':
    main()
