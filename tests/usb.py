"""USB media-broker proofs against the real broker and the real daemon.

The broker proofs run with a fake sysfs tree and a fake USBGuard CLI: no real USB device, no
root, and no host policy is touched. They prove the signed allowlist is required and verified,
that a composite interface, a network interface, a non-storage interface and a device behind a hub
are classified out, and that a selected device is authorized before a mount is attempted and
re-blocked when the mount fails. The jobd proofs use a protocol-faithful fixture broker so the
additive `device_grants`
table, the operator RPCs and the receipt's intake evidence can be proved without a scanner or a
privileged mount. The successful mount path itself is covered by the broker's Rust unit tests
with an explicit fake mount backend; this file proves the refusals and the durable record.

The device-allowlist half proves the request-and-approve conversation against the real daemon: a
capture of the broker's own device view, its refusal cases, that a capture mounts nothing, the
signature and body-binding refusals of an import, idempotent re-import, the receipt evidence, and
that an operator-signed body built from that view admits the device. A private tmux pane drives the
operator console's `w` key. The real keys are generated here with the fixed system OpenSSL.

Run with `python3 -B tests/usb.py` after `cargo build --bins`.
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
sys.path.insert(0, str(PROJECT / 'dev-harness'))
import jobd_client
import pipeline
from pipeline import Daemon, poll

BINS = pipeline.BINS
MEDIAD = BINS / 'portstamp-mediad'
JOBD = BINS / 'portstamp-jobd'
POLICY = 'usb-allowlist-policy-1'
APPROVER = 'usb-allowlist-approver-fixture'
ALLOWLIST_FORMAT = 'portstamp-device-allowlist/1'
DESCRIPTOR_FORMAT = b'portstamp-device-descriptor/1'
MOUNT_OPTIONS = 'ro,nodev,nosuid,noexec'


def descriptor_sha(parts):
    digest = hashlib.sha256()
    digest.update(DESCRIPTOR_FORMAT)
    for part in parts:
        encoded = part.encode()
        digest.update(len(encoded).to_bytes(8, 'big'))
        digest.update(encoded)
    return digest.hexdigest()


class Keys:
    def __init__(self, root):
        self.root = root
        for name in ('approver', 'impostor'):
            subprocess.run(
                ['openssl', 'genpkey', '-algorithm', 'ED25519',
                 '-out', str(root / f'{name}.key')],
                check=True, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(
                ['openssl', 'pkey', '-in', str(root / f'{name}.key'),
                 '-pubout', '-out', str(root / f'{name}.pem')],
                check=True, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.signing = root / 'approver.key'
        self.public = (root / 'approver.pem').read_text(encoding='ascii')
        self.impostor = root / 'impostor.key'

    def sign(self, body, key=None):
        message, signature = self.root / 'message.bin', self.root / 'message.sig'
        message.write_bytes(body)
        subprocess.run(
            ['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey',
             str(key or self.signing), '-in', str(message), '-out', str(signature)],
            check=True, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return signature.read_bytes()


def trust_file(root, keys, ports=('1-2',)):
    path = root / 'device-allowlist-trust.json'
    path.write_text(json.dumps({
        'policy_id': POLICY,
        'approver': APPROVER,
        'public_key_pem': keys.public,
        'ports': list(ports),
    }), encoding='utf-8')
    path.chmod(0o600)
    return path


def allowlist_body(entries, issued=None, expires=None):
    now = int(time.time())
    return json.dumps({
        'format': ALLOWLIST_FORMAT,
        'policy_id': POLICY,
        'issued_unix': now - 60 if issued is None else issued,
        'expires_unix': now + 3600 if expires is None else expires,
        'entries': list(entries),
    }, separators=(',', ':')).encode()


def entry(port='1-2', descriptor=None, serial=''):
    return {
        'via_port': port,
        'descriptor_sha256': descriptor or descriptor_sha(
            ['0781', '5567', '0100', '0123456789', '00', '08:06:50']),
        'vendor_id': '0781',
        'product_id': '5567',
        'serial': serial,
        'label': 'fixture intake stick',
    }


def write_allowlist(root, body, signature):
    body_path, sig_path = root / 'device-allowlist.json', root / 'device-allowlist.sig'
    body_path.write_bytes(body)
    sig_path.write_bytes(signature)
    body_path.chmod(0o600)
    sig_path.chmod(0o600)
    return body_path, sig_path


def attr(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'{value}\n', encoding='ascii')


def add_device(sysfs, port, *, vendor='0781', product='5567', bcd='0100',
               serial='0123456789', device_class='00',
               interfaces=(('08', '06', '50'),), block='sda'):
    directory = sysfs / 'bus/usb/devices' / port
    attr(directory / 'idVendor', vendor)
    attr(directory / 'idProduct', product)
    attr(directory / 'bcdDevice', bcd)
    attr(directory / 'serial', serial)
    attr(directory / 'bDeviceClass', device_class)
    attr(directory / 'bNumInterfaces', str(len(interfaces)))
    for index, (cls, sub, protocol) in enumerate(interfaces):
        interface = directory / f'{port}:1.{index}'
        attr(interface / 'bInterfaceClass', cls)
        attr(interface / 'bInterfaceSubClass', sub)
        attr(interface / 'bInterfaceProtocol', protocol)
        if index == 0 and block:
            (interface / 'host0' / 'target0:0:0' / '0:0:0:0' / 'block' / block).mkdir(
                parents=True)


def sysfs_fixture(root):
    sysfs, dev = root / 'sys', root / 'dev'
    dev.mkdir()
    # A root hub entry, which enumeration must ignore.
    attr(sysfs / 'bus/usb/devices/usb1/idVendor', '1d6b')
    add_device(sysfs, '1-2')
    add_device(sysfs, '1-3', interfaces=(('08', '06', '50'), ('03', '01', '01')),
               block='sdb')
    add_device(sysfs, '1-4', interfaces=(('02', '06', '00'),), block=None)
    add_device(sysfs, '1-5', interfaces=(('03', '01', '01'),), block=None)
    add_device(sysfs, '1-6.1')
    (dev / 'sda').write_bytes(b'fixture device node; deliberately not a block device')
    return sysfs, dev


def fake_usbguard(root):
    log = root / 'usbguard-calls.log'
    script = root / 'usbguard'
    listing = (
        '7: block id 0781:5567 serial "0123456789" name "Cruzer Blade" '
        'hash "cc" parent-hash "dd" via-port "1-2" with-interface 08:06:50 '
        'with-connect-type "hotplug"'
    )
    script.write_text(
        '#!/usr/bin/python3\n'
        'import sys\n'
        f'LOG = {str(log)!r}\n'
        'args = sys.argv[1:]\n'
        'with open(LOG, "a", encoding="utf-8") as stream:\n'
        '    stream.write(" ".join(args) + "\\n")\n'
        'if args and args[0] == "list-devices":\n'
        f'    print({listing!r})\n'
        '    sys.exit(0)\n'
        'if args and args[0] in ("allow-device", "block-device"):\n'
        '    sys.exit(0)\n'
        'sys.exit(2)\n', encoding='utf-8')
    script.chmod(0o755)
    return script, log


def run_dir(root):
    path = root / 'run'
    path.mkdir()
    path.chmod(0o2750)
    return path


def start_mediad(root, *, trust=None, allowlist=None, signature=None,
                 sysfs=None, dev=None, usbguard=None, new_session=False):
    runtime = run_dir(root)
    sock = runtime / 'mediad.sock'
    mount = root / 'mnt'
    mount.mkdir(exist_ok=True)
    log = root / 'mediad.log'
    args = [str(MEDIAD), '--socket', str(sock), '--client-uid', str(os.geteuid()),
            '--sysfs-root', str(sysfs), '--dev-root', str(dev),
            '--mount-root', str(mount), '--usbguard', str(usbguard),
            '--grant-ttl-secs', '3600']
    if trust is not None:
        args += ['--allowlist-trust', str(trust)]
    if allowlist is not None:
        args += ['--allowlist', str(allowlist), '--allowlist-signature', str(signature)]
    with log.open('ab') as stream:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                   stdout=stream, stderr=stream,
                                   start_new_session=new_session)
    return process, sock, log


def wait_socket(process, sock, log, timeout=10):
    def ready():
        if process.poll() is not None:
            raise AssertionError(log.read_text())
        try:
            reply = jobd_client.call(sock, 'Ping', reply_timeout=1)
            return True if reply == 'Pong' else None
        except (OSError, EOFError):
            return None

    poll(ready, timeout=timeout)


def stop_process(process):
    if process is not None and process.poll() is None:
        process.terminate()
        process.wait(timeout=5)


def prove_broker(root):
    keys = Keys(root)
    sysfs, dev = sysfs_fixture(root)
    usbguard, calls = fake_usbguard(root)
    body = allowlist_body([entry()])
    signature = keys.sign(body)
    body_path, sig_path = write_allowlist(root, body, signature)
    trust = trust_file(root, keys)
    process, sock, log = start_mediad(
        root, trust=trust, allowlist=body_path, signature=sig_path,
        sysfs=sysfs, dev=dev, usbguard=usbguard)
    try:
        wait_socket(process, sock, log)
        status = jobd_client.call(sock, 'Status')['Status']
        assert status['policy_id'] == POLICY, status
        assert status['approver'] == APPROVER, status
        assert status['entries'] == 1, status
        assert len(status['policy_sha256']) == 64, status
        assert len(status['allowlist_sha256']) == 64, status
        print('PASS: the broker loads a verifiably signed allowlist and names its digest',
              flush=True)

        devices = jobd_client.call(sock, 'Devices')['Devices']['devices']
        by_port = {device['via_port']: device for device in devices}
        assert 'usb1' not in by_port, by_port
        assert by_port['1-2']['allowlisted'] is True, by_port['1-2']
        assert by_port['1-2']['rejected'] is None, by_port['1-2']
        assert 'composite' in by_port['1-3']['rejected'], by_port['1-3']
        assert 'network' in by_port['1-4']['rejected'], by_port['1-4']
        assert 'mass-storage' in by_port['1-5']['rejected'], by_port['1-5']
        assert 'hub' in by_port['1-6.1']['rejected'], by_port['1-6.1']
        for rejected in ('1-3', '1-4', '1-5', '1-6.1'):
            assert by_port[rejected]['allowlisted'] is False, by_port[rejected]
        print('PASS: direct storage is selected while a composite interface, a network interface, '
              'HID and a device behind a hub are refused', flush=True)

        reply = jobd_client.call(sock, 'Grant', grant_id='a' * 64, job=1,
                                 request_id='req-fixture', reply_timeout=10)
        assert 'Error' in reply and 'not a block device' in reply['Error'], reply
        assert calls.exists(), 'the fake USBGuard CLI was never called'
        used = calls.read_text()
        assert 'allow-device 7' in used, used
        assert 'block-device 7' in used, used
        print('PASS: a selected device is authorized before the mount and re-blocked when the '
              'mount is refused', flush=True)
    finally:
        stop_process(process)

    # Without a signed allowlist the broker still starts, lists devices and refuses every grant.
    unprovisioned = root / 'unprovisioned'
    unprovisioned.mkdir()
    process, sock, log = start_mediad(
        unprovisioned, sysfs=sysfs, dev=dev, usbguard=usbguard)
    try:
        wait_socket(process, sock, log)
        assert jobd_client.call(sock, 'Status')['Status'] is None
        reply = jobd_client.call(sock, 'Grant', grant_id='b' * 64, job=1,
                                 request_id='req-fixture', reply_timeout=5)
        assert 'Error' in reply and 'no signed device allowlist' in reply['Error'], reply
        # This view is exactly what a request capture records. A body an approver builds from it
        # names the port and descriptor hash the daemon later re-reads.
        view = next(device for device in
                    jobd_client.call(sock, 'Devices')['Devices']['devices']
                    if device['via_port'] == '1-2')
        assert view['allowlisted'] is False and view['rejected'] is None, view
    finally:
        stop_process(process)
    print('PASS: without a signed allowlist every grant is refused', flush=True)

    from_view = root / 'from-view'
    from_view.mkdir()
    captured = entry(descriptor=view['descriptor_sha256'], serial=view['serial'])
    captured_body = allowlist_body([captured])
    body_path, sig_path = write_allowlist(
        from_view, captured_body, keys.sign(captured_body))
    process, sock, log = start_mediad(
        from_view, trust=trust_file(from_view, keys), allowlist=body_path,
        signature=sig_path, sysfs=sysfs, dev=dev, usbguard=usbguard)
    try:
        wait_socket(process, sock, log)
        by_port = {device['via_port']: device for device in
                   jobd_client.call(sock, 'Devices')['Devices']['devices']}
        assert by_port['1-2']['allowlisted'] is True, by_port['1-2']
        print('PASS: a signed body built from the broker-observed device admits that device',
              flush=True)
    finally:
        stop_process(process)

    # An impostor signature, a policy mismatch and a port the trust file does not permit all
    # fail at startup, before the socket exists.
    impostor = root / 'impostor'
    impostor.mkdir()
    impostor_body, impostor_sig = write_allowlist(
        impostor, body, keys.sign(body, keys.impostor))
    process, sock, log = start_mediad(
        impostor, trust=trust_file(impostor, keys), allowlist=impostor_body,
        signature=impostor_sig, sysfs=sysfs, dev=dev, usbguard=usbguard)
    process.wait(timeout=10)
    text = log.read_text()
    assert process.returncode != 0 and 'signature' in text, (process.returncode, text)
    print('PASS: an impostor allowlist signature is refused at broker startup', flush=True)

    mismatch = root / 'mismatch'
    mismatch.mkdir()
    rewritten = allowlist_body([entry(port='1-3')])
    body_path, sig_path = write_allowlist(
        mismatch, rewritten, keys.sign(rewritten))
    trust = trust_file(mismatch, keys, ports=('1-2',))
    process, sock, log = start_mediad(
        mismatch, trust=trust, allowlist=body_path, signature=sig_path,
        sysfs=sysfs, dev=dev, usbguard=usbguard)
    process.wait(timeout=10)
    text = log.read_text()
    assert process.returncode != 0 and 'does not permit' in text, (process.returncode, text)
    print('PASS: an entry for a port the trust file does not permit is refused', flush=True)

    # An expired signed allowlist loads but cannot authorize a grant.
    expired = root / 'expired'
    expired.mkdir()
    now = int(time.time())
    stale = allowlist_body([entry()], issued=now - 7200, expires=now - 3600)
    body_path, sig_path = write_allowlist(expired, stale, keys.sign(stale))
    trust = trust_file(expired, keys)
    process, sock, log = start_mediad(
        expired, trust=trust, allowlist=body_path, signature=sig_path,
        sysfs=sysfs, dev=dev, usbguard=usbguard)
    try:
        wait_socket(process, sock, log)
        reply = jobd_client.call(sock, 'Grant', grant_id='c' * 64, job=1,
                                 request_id='req-fixture', reply_timeout=5)
        assert 'Error' in reply and 'expired' in reply['Error'], reply
        print('PASS: an expired signed allowlist refuses the grant', flush=True)
    finally:
        stop_process(process)


def frame(conn):
    size = struct.unpack('>I', jobd_client.read_exact(conn, 4))[0]
    assert 0 < size <= jobd_client.MAX_FRAME, size
    return json.loads(jobd_client.read_exact(conn, size))['payload']


def reply(conn, payload):
    body = json.dumps({'version': jobd_client.VERSION, 'payload': payload}).encode()
    conn.sendall(struct.pack('>I', len(body)) + body)


def device_view(port='1-2', *, allowlisted=False, rejected=None):
    return {
        'via_port': port,
        'vendor_id': '0781',
        'product_id': '5567',
        'serial': '0123456789',
        'descriptor_sha256': 'd' * 64,
        'block_device': '/dev/sda',
        'allowlisted': allowlisted,
        'rejected': rejected,
    }


def grant_record(grant_id, job, request_id, *, state='mounted', started=None, ended=None):
    return {
        'id': grant_id,
        'job': job,
        'request_id': request_id,
        'state': state,
        'detail': 'mounted fixture device read-only' if state == 'mounted'
        else 'fixture grant released',
        'device': {
            'via_port': '1-2',
            'vendor_id': '0781',
            'product_id': '5567',
            'serial': '0123456789',
            'descriptor_sha256': 'd' * 64,
            'block_device': '/dev/sda',
            'filesystem': 'exfat',
        },
        'mount_options': MOUNT_OPTIONS,
        'allowlist_policy_sha256': 'b' * 64,
        'allowlist_sha256': 'c' * 64,
        'started_unix': started or int(time.time()),
        'ended_unix': ended,
    }


class FakeMediad(threading.Thread):
    """A protocol-faithful fixture broker for jobd's ledger and receipt proofs."""

    def __init__(self, root):
        super().__init__(daemon=True)
        self.root = root
        self.sock = run_dir(root) / 'mediad.sock'
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(os.fspath(self.sock))
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.deny_next = False
        self.grants = {}
        self.devices = [device_view()]
        self.stop = False
        self.lock = threading.Lock()

    def run(self):
        while not self.stop:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    payload = frame(conn)
                    reply(conn, self.answer(payload))
                except (OSError, EOFError, ValueError):
                    break
        self.listener.close()

    def answer(self, payload):
        if 'Devices' in payload:
            with self.lock:
                return {'Devices': {'devices': self.devices}}
        if 'Grant' in payload:
            request = payload['Grant']
            with self.lock:
                if self.deny_next:
                    self.deny_next = False
                    return {'Error': 'fixture broker refuses the grant'}
                record = grant_record(
                    request['grant_id'], request['job'], request['request_id'])
                self.grants[record['id']] = record
                return {'Granted': record}
        if 'Release' in payload:
            grant_id = payload['Release']['grant_id']
            with self.lock:
                record = self.grants.get(grant_id)
                if record is None:
                    return {'Released': None}
                ended = grant_record(
                    grant_id, record['job'], record['request_id'],
                    state='released', started=record['started_unix'],
                    ended=int(time.time()))
                self.grants[grant_id] = ended
                return {'Released': ended}
        return {'Error': 'unsupported fixture request'}

    def close(self):
        self.stop = True
        self.join(timeout=5)


def fake_scanner(root):
    path = root / 'clamscan'
    path.write_text('#!/bin/sh\nexit 1\n', encoding='ascii')
    path.chmod(0o755)
    return path


def ledger_rows(daemon, job):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as database:
        return database.execute(
            'SELECT id, state, via_port, block_device, mount_options, started_unix, '
            'ended_unix, allowlist_policy_sha256 FROM device_grants WHERE job = ? '
            'ORDER BY started_unix', (job,)).fetchall()


def prove_jobd_grant_lifecycle(root):
    broker = FakeMediad(root)
    broker.start()
    try:
        daemon = Daemon(root)
        daemon.start('--mediad-socket', str(broker.sock),
                     clamscan=fake_scanner(root), definitions_age=3600)
        try:
            job = daemon.submit('notes.txt')
            mounted = daemon.call('DeviceMount', job=job, reply_timeout=10)['DeviceGrant']
            assert mounted['state'] == 'mounted', mounted
            assert mounted['job'] == job and mounted['device']['via_port'] == '1-2', mounted
            assert mounted['mount_options'] == MOUNT_OPTIONS, mounted
            grants = daemon.call('DeviceGrants', job=job, offset=0)['DeviceGrants']
            assert grants['grants'][0]['id'] == mounted['id'], grants
            assert not grants['more'], grants
            rows = ledger_rows(daemon, job)
            assert rows and rows[0][1] in ('mounted', 'released'), rows
            assert rows[0][2] == '1-2' and rows[0][3] == '/dev/sda', rows
            print('PASS: the operator mount RPC records the grant and its device evidence',
                  flush=True)

            daemon.await_terminal(job)

            def ended():
                current = ledger_rows(daemon, job)
                return current if current and current[0][1] == 'released' else None

            rows = poll(ended, timeout=10)
            assert rows[0][6] is not None, rows
            print('PASS: a terminal job releases its open grant through the broker', flush=True)

            receipt = daemon.export(job)
            evidence = receipt['intake']['device_grants']
            assert evidence and evidence[0]['id'] == mounted['id'], evidence
            assert evidence[0]['device']['block_device'] == '/dev/sda', evidence
            assert evidence[0]['mount_options'] == MOUNT_OPTIONS, evidence
            assert evidence[0]['state'] == 'released', evidence
            print('PASS: the receipt carries the released grant, device evidence and mount options',
                  flush=True)

            # Releasing the already closed grant is idempotent and keeps the first end.
            released = daemon.call('DeviceRelease', grant=mounted['id'])['DeviceGrant']
            assert released['state'] == 'released', released
            assert released['ended_unix'] == rows[0][6], (released, rows)
            print('PASS: an already released grant is answered with its closed record', flush=True)

            # A refused broker answer still leaves durable intent, closed as refused.
            broker.deny_next = True
            refused = daemon.call('DeviceMount', job=job, reply_timeout=10)
            assert 'Error' in refused and 'fixture broker refuses' in refused['Error'], refused
            rows = ledger_rows(daemon, job)
            assert len(rows) == 2, rows
            refused_row = next((row for row in rows if row[1] == 'refused'), None)
            assert refused_row is not None, rows
            assert refused_row[6] is not None, rows
            print('PASS: a refused mount is recorded as a closed refusal, not a mounted grant',
                  flush=True)
        finally:
            daemon.close()
    finally:
        broker.close()


def allowlist_decision_rows(daemon):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as database:
        return database.execute(
            'SELECT request_id, allowlist_sha256, imported_by_uid '
            'FROM device_allowlist_decisions').fetchall()


def prove_device_allowlist_requests(root):
    keys = Keys(root)
    # Two permitted ports, so a body can name a different real port than the request observed.
    trust = trust_file(root, keys, ports=('1-2', '1-4'))
    broker = FakeMediad(root)
    broker.start()
    daemon = Daemon(root)
    daemon.start('--mediad-socket', str(broker.sock), '--device-trust', str(trust),
                 clamscan=fake_scanner(root), definitions_age=3600)
    try:
        job = daemon.submit('notes.txt')

        # A capture needs exactly one attached, unlisted, not-rejected device on a permitted port.
        broker.devices = []
        refused = daemon.call('DeviceAllowlistRequest', job=job, reply_timeout=10)
        assert 'no unlisted mass-storage device' in refused['Error'], refused
        broker.devices = [device_view('1-2'), device_view('1-3')]
        refused = daemon.call('DeviceAllowlistRequest', job=job, reply_timeout=10)
        assert 'more than one unlisted device' in refused['Error'], refused
        broker.devices = [device_view('1-3')]
        refused = daemon.call('DeviceAllowlistRequest', job=job, reply_timeout=10)
        assert 'does not permit port 1-3' in refused['Error'], refused
        broker.devices = [device_view('1-2', rejected='composite device')]
        refused = daemon.call('DeviceAllowlistRequest', job=job, reply_timeout=10)
        assert 'no unlisted mass-storage device' in refused['Error'], refused
        assert ledger_rows(daemon, job) == [], 'a refused capture wrote a grant row'
        print('PASS: a capture is refused without exactly one unlisted device on a permitted port',
              flush=True)

        broker.devices = [device_view()]
        record = daemon.call('DeviceAllowlistRequest', job=job,
                             reply_timeout=10)['DeviceAllowlistRecord']
        request = record['request']
        assert record['state'] == 'pending', record
        assert request['job'] == job and request['requested_by_uid'] == os.geteuid(), request
        assert request['evidence'] == {
            'via_port': '1-2', 'descriptor_sha256': 'd' * 64, 'vendor_id': '0781',
            'product_id': '5567', 'serial': '0123456789', 'block_device': '/dev/sda',
        }, request['evidence']
        # Ratified by the owner on 2026-12-16: seven days from the observation.
        assert request['expires_unix'] - request['observed_unix'] == 7 * 24 * 3600, request
        candidate = json.loads(request['candidate'])
        assert candidate['via_port'] == '1-2', candidate
        assert candidate['descriptor_sha256'] == 'd' * 64, candidate
        assert broker.grants == {}, 'a capture mounted a device'
        assert ledger_rows(daemon, job) == [], 'a capture recorded a media grant'
        print('PASS: the operator captures the attached unlisted device and nothing is mounted',
              flush=True)

        shown = daemon.call('DeviceAllowlistShow', id=request['id'])['DeviceAllowlistRecord']
        assert shown['request'] == request, shown
        listed = daemon.call('DeviceAllowlistList', job=job, offset=0)['DeviceAllowlistList']
        assert listed['ids'] == [request['id']] and not listed['more'], listed
        queue = daemon.call('DeviceAllowlistQueue', offset=0)['DeviceAllowlistQueue']
        assert queue['entries'] == [{'id': request['id'], 'job': job,
                                     'requested_by_uid': os.geteuid()}], queue
        print('PASS: the request is listed for its job and queued for the approver', flush=True)

        # Every refusal below leaves the request pending and the ledger undecided.
        wrong_device = allowlist_body([entry(descriptor='e' * 64)])
        refused = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                              allowlist=wrong_device.decode(),
                              signature=keys.sign(wrong_device).hex(), reply_timeout=10)
        assert 'does not name the requested port and device' in refused['Error'], refused
        # Only the port differs from the request: the fixture device's descriptor is `d` * 64, so
        # this exercises the port binding and not the descriptor comparison.
        observed = 'd' * 64
        permitted_port = allowlist_body([entry(port='1-4', descriptor=observed)])
        refused = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                              allowlist=permitted_port.decode(),
                              signature=keys.sign(permitted_port).hex(), reply_timeout=10)
        assert 'does not name the requested port and device' in refused['Error'], refused
        wrong_port = allowlist_body([entry(port='1-3', descriptor=observed)])
        refused = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                              allowlist=wrong_port.decode(),
                              signature=keys.sign(wrong_port).hex(), reply_timeout=10)
        assert 'does not permit' in refused['Error'] and '1-3' in refused['Error'], refused
        impostor = allowlist_body([entry(descriptor='d' * 64)])
        refused = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                              allowlist=impostor.decode(),
                              signature=keys.sign(impostor, keys.impostor).hex(),
                              reply_timeout=10)
        assert 'signature verification failed' in refused['Error'], refused
        now = int(time.time())
        stale = allowlist_body([entry(descriptor='d' * 64)], issued=now - 7200,
                              expires=now - 3600)
        refused = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                              allowlist=stale.decode(),
                              signature=keys.sign(stale).hex(), reply_timeout=10)
        assert 'has expired' in refused['Error'], refused
        assert allowlist_decision_rows(daemon) == [], 'a refused import was recorded'
        print('PASS: a wrong-device, permitted-other-port, unpermitted-port, impostor-signed or '
              'stale body is refused and nothing is recorded', flush=True)

        body = allowlist_body([entry(descriptor='d' * 64)])
        signature = keys.sign(body)
        imported = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                               allowlist=body.decode(), signature=signature.hex(),
                               reply_timeout=10)['DeviceAllowlistRecord']
        assert imported['state'] == 'imported', imported
        decision = imported['decision']
        assert decision['allowlist_sha256'] == hashlib.sha256(body).hexdigest(), decision
        assert decision['signature_hex'] == signature.hex(), decision
        assert decision['policy_id'] == POLICY and decision['approver'] == APPROVER, decision
        assert decision['entries'] == 1 and decision['imported_by_uid'] == os.geteuid(), decision
        rows = allowlist_decision_rows(daemon)
        assert len(rows) == 1 and rows[0][1] == decision['allowlist_sha256'], rows
        print('PASS: the signed body is recorded as the decision with its digest and signer',
              flush=True)

        again = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                             allowlist=body.decode(), signature=signature.hex(),
                             reply_timeout=10)['DeviceAllowlistRecord']
        assert again['decision'] == decision, again
        assert len(allowlist_decision_rows(daemon)) == 1, 'a duplicate import was recorded twice'
        changed = allowlist_body([entry(descriptor='d' * 64, serial='other')])
        refused = daemon.call('DeviceAllowlistImport', request_id=request['id'],
                              allowlist=changed.decode(),
                              signature=keys.sign(changed).hex(), reply_timeout=10)
        assert 'a different decision was already imported' in refused['Error'], refused
        assert allowlist_decision_rows(daemon)[0][1] == decision['allowlist_sha256']
        print('PASS: re-importing the same signed bytes is idempotent and a different body is '
              'refused', flush=True)

        daemon.await_terminal(job)
        receipt = daemon.export(job)
        evidence = receipt['intake']['device_allowlist_requests']
        assert len(evidence) == 1, evidence
        assert evidence[0]['id'] == request['id'], evidence
        assert evidence[0]['state'] == 'imported', evidence
        assert evidence[0]['evidence']['via_port'] == '1-2', evidence
        assert evidence[0]['policy_sha256'] == request['policy_sha256'], evidence
        assert evidence[0]['approver_key_sha256'] == request['approver_key_sha256'], evidence
        assert evidence[0]['decision']['allowlist_sha256'] == decision['allowlist_sha256'], evidence
        assert evidence[0]['decision']['imported_by_uid'] == os.geteuid(), evidence
        print('PASS: the receipt carries the request, the device evidence and the decision',
              flush=True)
    finally:
        daemon.close()
        broker.close()

    # Without a pinned trust file neither capability exists.
    without = root / 'without-trust'
    without.mkdir()
    quiet = FakeMediad(without)
    quiet.start()
    daemon = Daemon(without)
    daemon.start('--mediad-socket', str(quiet.sock), clamscan=fake_scanner(without),
                 definitions_age=3600)
    try:
        job = daemon.submit('notes.txt')
        refused = daemon.call('DeviceAllowlistRequest', job=job, reply_timeout=5)
        assert 'no device allowlist trust file' in refused['Error'], refused
        refused = daemon.call('DeviceAllowlistImport', request_id='0' * 32,
                              allowlist='{}', signature='0' * 128, reply_timeout=5)
        assert 'no device allowlist trust file' in refused['Error'], refused
        print('PASS: without --device-trust both capture and import are refused', flush=True)
    finally:
        daemon.close()
        quiet.close()


def prove_jobd_without_broker(root):
    daemon = Daemon(root)
    daemon.start('--mediad-socket', str(root / 'missing.sock'),
                 clamscan=fake_scanner(root), definitions_age=3600)
    try:
        job = daemon.submit('notes.txt')
        refused = daemon.call('DeviceMount', job=job, reply_timeout=5)
        assert 'Error' in refused and 'media broker' in refused['Error'], refused
        rows = ledger_rows(daemon, job)
        assert rows and rows[0][1] == 'refused', rows
        print('PASS: jobd refuses a mount when the media broker socket is absent', flush=True)
    finally:
        daemon.close()


def prove_blocked_device_capture(root):
    """A USBGuard-blocked stick has no block child; its first request must still be captured.

    The real broker answers `Devices` for a sysfs device with an 08/06/50 interface and no block
    child — a simulation of the interface-visible blocked state the broker's code describes, not a
    verified hardware state — and that answer is fed to a real jobd's capture. The observation must
    record the absent block node as null, never authorize the device to make it enumerate.
    """
    keys = Keys(root)
    sysfs, dev = root / 'sys', root / 'dev'
    dev.mkdir()
    attr(sysfs / 'bus/usb/devices/usb1/idVendor', '1d6b')
    add_device(sysfs, '1-7', block=None)
    usbguard, calls = fake_usbguard(root)
    trust = trust_file(root, keys, ports=('1-7',))
    process, sock, log = start_mediad(root, sysfs=sysfs, dev=dev, usbguard=usbguard)
    daemon = Daemon(root)
    try:
        wait_socket(process, sock, log)
        view = {device['via_port']: device
                for device in jobd_client.call(sock, 'Devices')['Devices']['devices']}
        assert view['1-7']['block_device'] is None, view['1-7']
        assert view['1-7']['allowlisted'] is False, view['1-7']
        assert view['1-7']['rejected'] is None, view['1-7']
        daemon.start('--mediad-socket', str(sock), '--device-trust', str(trust),
                     clamscan=fake_scanner(root), definitions_age=3600)
        job = daemon.submit('notes.txt')
        record = daemon.call('DeviceAllowlistRequest', job=job,
                             reply_timeout=10)['DeviceAllowlistRecord']
        request = record['request']
        assert request['evidence']['via_port'] == '1-7', request['evidence']
        assert request['evidence']['block_device'] is None, request['evidence']
        assert (request['evidence']['descriptor_sha256']
                == view['1-7']['descriptor_sha256']), request['evidence']
        candidate = json.loads(request['candidate'])
        assert 'block_device' not in candidate, candidate
        # The fake USBGuard CLI is only reached by an authorization; a capture must never cause
        # one, so the log is either absent or free of allow-device.
        if calls.exists():
            assert 'allow-device' not in calls.read_text(), calls.read_text()
        print('PASS: a blocked device with no block node is captured as null evidence and is not '
              'authorized', flush=True)
    finally:
        daemon.close()
        stop_process(process)


def prove_console_request(root):
    """The operator console's own surface: `w` on a job captures a request and says so."""
    keys = Keys(root)
    trust = trust_file(root, keys)
    broker = FakeMediad(root)
    broker.start()
    daemon = Daemon(root)
    daemon.start('--mediad-socket', str(broker.sock), '--device-trust', str(trust),
                 clamscan=fake_scanner(root), definitions_age=3600)
    base = ['tmux', '-L', f'pstamp-usb-{os.getpid()}', '-f', '/dev/null']
    env = dict(os.environ, TMUX_TMPDIR=str(root))
    try:
        daemon.submit('notes.txt')

        def tmux(*args):
            return subprocess.run([*base, *args], check=True, capture_output=True, text=True,
                                  env=env).stdout

        tmux('new-session', '-d', '-s', 'operator', '-c', str(root), '-x', '80', '-y', '24',
             str(pipeline.BINS / 'portstamp-tui'), '--socket', str(daemon.socket))
        try:
            def rendered():
                return tmux('capture-pane', '-t', 'operator', '-p')

            def visible(*needles):
                screen = rendered()
                return screen if all(needle in screen for needle in needles) else None

            poll(lambda: visible('PORTSTAMP'))
            tmux('send-keys', '-t', 'operator', 'h')

            def listed():
                screen = rendered()
                if ' job history' not in screen or ' no jobs recorded' in screen:
                    return None
                return screen

            poll(listed)
            tmux('send-keys', '-t', 'operator', 'Enter')
            poll(lambda: visible(' active job'))
            tmux('send-keys', '-t', 'operator', 'w')
            poll(lambda: visible('device allowlist request', 'recorded;'))
        finally:
            tmux('kill-server')
        print('PASS: the operator console captures the request from the job screen and names it',
              flush=True)
    finally:
        daemon.close()
        broker.close()


def main():
    for binary in (MEDIAD, JOBD):
        assert binary.is_file(), f'{binary} is missing; run cargo build --bins first'
    with tempfile.TemporaryDirectory(prefix='portstamp-usb-') as directory:
        prove_broker(Path(directory))
    with tempfile.TemporaryDirectory(prefix='portstamp-usb-jobd-') as directory:
        prove_jobd_grant_lifecycle(Path(directory))
    with tempfile.TemporaryDirectory(prefix='portstamp-usb-nobroker-') as directory:
        prove_jobd_without_broker(Path(directory))
    with tempfile.TemporaryDirectory(prefix='portstamp-usb-allowlist-') as directory:
        prove_device_allowlist_requests(Path(directory))
    with tempfile.TemporaryDirectory(prefix='portstamp-usb-blocked-') as directory:
        prove_blocked_device_capture(Path(directory))
    with tempfile.TemporaryDirectory(prefix='portstamp-usb-console-') as directory:
        prove_console_request(Path(directory))
    print('USB media broker proofs passed', flush=True)


if __name__ == '__main__':
    main()
