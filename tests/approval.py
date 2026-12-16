"""Two-account approval: the approver console and the role-separated daemon.

`prove_console` always runs, unprivileged. It drives the real `portstamp-tui --approver-key`
on an 80x24 tmux pane against a test-only peer that speaks the real frame and answers from one
canonical record built from the existing fixtures: queue, review, resize, a key mode the
console may not use, and a typed denial whose exact bytes are verified with the real public key.

`prove_roles` runs with `--roles`, and fails hard without what it needs: this process must be
root in its user namespace (real root or `unshare --user --map-root-user --map-auto`) and the
namespace must map three distinct non-root uids. The daemon runs as the service account on a
2750 setgid directory of the shared group, the operator scans a real oversized leaf and captures
the waiver, and the approver console runs in the real approver uid. Every request is authorised
by SO_PEERCRED, so the proof checks that neither account can use the other's requests and that a
valid signed decision is refused to the operator. The same three accounts then carry the USB
allowlist conversation: the operator captures the device a test-only broker reports, the approver
sees it queued, the operator cannot import a valid signed body, the approver cannot capture, and
the approver imports through `portstamp-device-allowlist` — which never asks the broker for a
mount. Nothing here changes an account, the name service or host security, and every job stays
partial and held.

  python3 -B tests/approval.py            # console proof
  python3 -B tests/approval.py --roles    # both; needs root in a user namespace

`cargo build --bins` first, and PORTSTAMP_CLAMSCAN, PORTSTAMP_LIB_DIR and PORTSTAMP_CLAMD as
for the other integration proofs.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'tests'))
sys.path.insert(0, str(PROJECT / 'dev-harness'))

import pipeline
from pipeline import BINS, Daemon, assert_held, poll
import jobd_client
import release as release_ci
import usb
import waiver
from waiver import APPROVED_CLASS, POLICY, Keys, decision_body, trust_file

TUI = BINS / 'portstamp-tui'
# The console's own validity window for a signed decision.
VALIDITY_SECS = 24 * 60 * 60


def key_sha256(keys):
    """The pinned fingerprint: SHA-256 of the DER SubjectPublicKeyInfo, as jobd records it."""
    der = ''.join(line for line in keys.public.splitlines() if not line.startswith('-----'))
    return hashlib.sha256(base64.b64decode(der)).hexdigest()


def canonical_record(keys, job, uid, intake, now):
    """One captured request for the fixture's oversized leaf, as the daemon stores it."""
    data = (intake / 'oversized.bin').read_bytes()
    request = {
        'format': 'portstamp-waiver-request/1',
        'id': hashlib.sha256(b'approval-fixture-request').hexdigest()[:32],
        'job': job,
        'approver_key_sha256': key_sha256(keys),
        'job_request': 'req-approval-fixture',
        'requested_by_uid': uid,
        'requested_unix': now,
        'policy_id': POLICY,
        'policy_sha256': hashlib.sha256(trust_file(intake, keys).read_bytes()).hexdigest(),
        'evidence_sha256': hashlib.sha256(b'approval-fixture-evidence').hexdigest(),
        'originals': [{'name': 'oversized.bin', 'bytes': len(data),
                       'sha256': hashlib.sha256(data).hexdigest(),
                       'hold_reasons': ['intentional_chunking']}],
        'input': {'file_class': APPROVED_CLASS, 'data_owner': 'Data Owner Fixture',
                  'recipient': 'Recipient Fixture',
                  'destination': 'Approved destination fixture',
                  'business_need': 'Synthetic proof of report-only capture',
                  'safer_route': 'Whole-file inspection under the real cutoff',
                  'safeguards': 'Synthetic fixture only; nothing leaves the host'},
    }
    body = json.dumps(request, separators=(',', ':'))
    return request, body, hashlib.sha256(body.encode()).hexdigest()


class Peer:
    """A test-only Unix-socket peer: the real frame, one canonical record, a recorded import.

    It is not the product and never ships. It answers only the approver's requests and records
    the exact bytes of an import, which the proof then checks and verifies with the real public
    key; it never signs, releases or changes a job.
    """

    def __init__(self, directory, record, digest, keys):
        self.record, self.digest, self.keys = record, digest, keys
        self.imports = []
        self.socket = directory / 'approval.sock'
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(os.fspath(self.socket))
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.stopped = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def close(self):
        self.stopped = True
        self.thread.join(timeout=5)
        self.listener.close()

    def serve(self):
        while not self.stopped:
            try:
                conn, _ = self.listener.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    (size,) = struct.unpack('>I', jobd_client.read_exact(conn, 4))
                    envelope = json.loads(jobd_client.read_exact(conn, size))
                    reply = self.answer(envelope['payload'])
                except (EOFError, ValueError, KeyError, OSError):
                    continue
                body = json.dumps({'version': jobd_client.VERSION, 'payload': reply}).encode()
                conn.sendall(struct.pack('>I', len(body)) + body)

    def answer(self, request):
        id = self.record['request']['id']
        if isinstance(request, dict) and 'WaiverQueue' in request:
            offset = request['WaiverQueue']['offset']
            entry = {'id': id, 'job': self.record['request']['job'],
                     'requested_by_uid': self.record['request']['requested_by_uid']}
            if self.record['decision']:
                return {'WaiverQueue': {'entries': [], 'more': False}}
            if offset:
                return {'WaiverQueue': {'entries': [dict(entry, id='b' * 32)], 'more': False}}
            return {'WaiverQueue': {'entries': [entry], 'more': True}}
        if isinstance(request, dict) and request.get('WaiverShow', {}).get('id') == id:
            return {'WaiverRecord': self.record}
        if isinstance(request, dict) and 'WaiverImport' in request:
            decision, signature = request['WaiverImport']['decision'], request[
                'WaiverImport']['signature']
            self.imports.append((decision, signature))
            parsed = json.loads(decision)
            self.record = dict(self.record, decision={
                'decision': parsed, 'signed_json': decision, 'signature_hex': signature,
                'approver': waiver.APPROVER, 'key_sha256': key_sha256(self.keys),
                'imported_by_uid': os.geteuid(), 'imported_unix': int(time.time())})
            return {'WaiverRecord': self.record}
        return {'Error': 'this peer answers only the approver queue, review and import'}


class ReleasePeer:
    """Test-only release peer: one canonical pending request and one recorded import."""

    def __init__(self, directory, record, digest, keys):
        self.record, self.digest, self.keys = record, digest, keys
        self.imports = []
        self.socket = directory / 'release-approval.sock'
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(os.fspath(self.socket))
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.stopped = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def close(self):
        self.stopped = True
        self.thread.join(timeout=5)
        self.listener.close()
        try:
            self.socket.unlink()
        except OSError:
            pass

    def serve(self):
        while not self.stopped:
            try:
                conn, _ = self.listener.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    (size,) = struct.unpack('>I', jobd_client.read_exact(conn, 4))
                    envelope = json.loads(jobd_client.read_exact(conn, size))
                    reply = self.answer(envelope['payload'])
                except (EOFError, ValueError, KeyError, OSError):
                    continue
                body = json.dumps({'version': jobd_client.VERSION, 'payload': reply}).encode()
                conn.sendall(struct.pack('>I', len(body)) + body)

    def answer(self, request):
        id = self.record['request']['id']
        if isinstance(request, dict) and 'ReleaseQueue' in request:
            if self.record['decision']:
                return {'ReleaseQueue': {'entries': [], 'more': False}}
            preflight = self.record['request']['preflight']
            entry = {
                'id': id,
                'job': self.record['request']['job'],
                'requested_by_uid': self.record['request']['requested_by_uid'],
                'destination': self.record['request']['input']['destination'],
                'profile': preflight['profile'],
                'scheme': preflight['scheme'],
                'evidence_sha256': preflight['evidence_sha256'],
                'observed_unix': preflight['observed_unix'],
                'expires_unix': preflight['expires_unix'],
            }
            return {'ReleaseQueue': {'entries': [entry], 'more': False}}
        if isinstance(request, dict) and request.get('ReleaseShow', {}).get('id') == id:
            return {'ReleaseRecord': self.record}
        if isinstance(request, dict) and 'ReleaseImport' in request:
            decision, signature = request['ReleaseImport']['decision'], request[
                'ReleaseImport']['signature']
            self.imports.append((decision, signature))
            parsed = json.loads(decision)
            self.record['decision'] = {
                'decision': parsed,
                'signed_json': decision,
                'signature_hex': signature,
                'approver': release_ci.APPROVER,
                'key_sha256': key_sha256(self.keys),
                'imported_by_uid': os.geteuid(),
                'imported_unix': int(time.time()),
            }
            self.record['status']['state'] = 'issued'
            return {'ReleaseRecord': self.record}
        if isinstance(request, dict) and 'ReleaseStatus' in request:
            return {'ReleaseStatus': self.record['status']}
        return {'Error': 'this peer answers only the release approver queue, review and import'}


def canonical_release_record(keys, job, uid, now, scheme='s3', destination=None):
    if destination is None:
        destination = (release_ci.OCI_DESTINATION if scheme == 'oci'
                       else release_ci.NFS_DESTINATION if scheme == 'nfs'
                       else release_ci.DESTINATION)
    preflight = {
        'format': 'portstamp-release-preflight/1',
        'nonce': 'a' * 32,
        'profile': release_ci.PROFILE,
        'scheme': scheme,
        'destination': destination,
        'verdict': 'pass',
        'evidence_sha256': 'b' * 64,
        'observed_unix': now,
        'expires_unix': now + 900,
    }
    request = {
        'format': 'portstamp-release-request/1',
        'id': 'c' * 64,
        'job': job,
        'job_request': 'req-release-approval-fixture',
        'requested_by_uid': uid,
        'requested_unix': now,
        'policy_id': release_ci.POLICY,
        'policy_sha256': 'e' * 64,
        'approver_key_sha256': key_sha256(keys),
        'manifest_sha256': 'd' * 64,
        'scan_sha256': 'f' * 64,
        'definitions_digest': '1' * 64,
        'original_count': 1,
        'derived_count': 0,
        'coverage': 'partial',
        'disposition': 'held',
        'scan_decision': 'fresh',
        'scheme': scheme,
        'input': {
            'destination': destination,
            'justification': 'Synthetic release approval console proof',
        },
        'preflight': preflight,
    }
    body = json.dumps(request, separators=(',', ':'))
    digest = hashlib.sha256(body.encode()).hexdigest()
    status = {
        'request_id': request['id'],
        'job': job,
        'state': 'pending',
        'detail': '',
        'manifest_sha256': request['manifest_sha256'],
        'destination': destination,
        'profile': release_ci.PROFILE,
        'updated_unix': now,
    }
    return {
        'request': request,
        'request_sha256': digest,
        'request_json': body,
        'decision': None,
        'status': status,
    }, request, body, digest


# Runs one command as a uid: the console's own account, never a login shell.
DROP = ('import os,sys; uid,gid=map(int,sys.argv[1:3]); os.setgroups([]); os.setgid(gid); '
        'os.setuid(uid); os.execv(sys.argv[3], sys.argv[3:])')


class Pane:
    """The approver console in a private 80x24 tmux server, as `uid` when one is given.

    The server lives on a private socket directory and starts in a directory the console's own
    account can read, so it never depends on the caller's cwd or TMUX_TMPDIR.
    """

    def __init__(self, root, binary, path, key, uid=None, gid=None, release=False):
        self.base = ['tmux', '-L', f'pstamp-approval-{os.getpid()}', '-f', '/dev/null']
        self.env = dict(os.environ, TMUX_TMPDIR=str(root))
        flag = '--release-approver-key' if release else '--approver-key'
        command = [str(binary), '--socket', str(path), flag, str(key)]
        self.header = (' PORTSTAMP / RELEASE APPROVER CONSOLE\n' if release
                       else ' PORTSTAMP / APPROVER CONSOLE\n')
        if uid is not None:
            # The console runs in the approver's own uid, with no supplementary groups.
            command = [sys.executable, '-c', DROP, str(uid), str(gid), *command]
        self.tmux('new-session', '-d', '-s', 'approver', '-c', str(root), '-x', '80', '-y',
                  '24', *command)

    def tmux(self, *args):
        return subprocess.run([*self.base, *args], check=True, capture_output=True, text=True,
                              env=self.env).stdout

    def screen(self):
        return self.tmux('capture-pane', '-t', 'approver', '-p')

    def wait(self, *needles, ready_row=None):
        def visible():
            rendered = self.screen()
            rows = rendered.splitlines()
            if ready_row and (len(rows) != ready_row or 'a approve' not in rows[-3]):
                return None
            if not rendered.startswith(self.header):
                return None  # tmux can expose the old scrolled buffer during a resize.
            return rendered if all(word in rendered for word in needles) else None
        try:
            return poll(visible, timeout=8)
        except AssertionError as error:
            raise AssertionError(f'missing {needles} in:\n{self.screen()}') from error

    def keys(self, *keys):
        self.tmux('send-keys', '-t', 'approver', *keys)

    def type(self, text):
        self.tmux('send-keys', '-t', 'approver', '-l', text)

    def resize(self, columns, rows):
        self.tmux('resize-window', '-t', 'approver', '-x', str(columns), '-y', str(rows))

    def close(self):
        subprocess.run([*self.base, 'kill-server'], capture_output=True, check=False,
                       env=self.env)


def prove_release_console(root):
    keys = Keys(root)
    record, request, body, digest = canonical_release_record(keys, 1, os.geteuid(), int(time.time()))
    peer = ReleasePeer(root, record, digest, keys)
    key = keys.signing
    key.chmod(0o600)
    pane = Pane(root, TUI, peer.socket, key, release=True)
    try:
        pane.wait('pending release requests', 'job 1',
                  'scheme s3 / destination ' + release_ci.DESTINATION)
        pane.keys('Enter')
        pane.wait(f'request {request["id"]}', 'PENDING')
        pane.keys('End')
        pane.wait('destination: ' + release_ci.DESTINATION + ' / scheme: s3')
        pane.keys('a')
        pane.wait('reason for approval of release request')
        reason = 'Synthetic release approver fixture approval'
        pane.type(reason)
        pane.keys('Enter')
        pane.wait('Sign and import release approval?',
                  'destination ' + release_ci.DESTINATION + ' / scheme s3',
                  'acknowledge by typing the exact scheme s3 (typed -)')
        pane.keys('y')
        pane.wait('type the exact scheme s3 to acknowledge, then y')
        assert not peer.imports, peer.imports
        pane.type('oci')
        pane.wait('(typed oci)')
        pane.keys('y')
        pane.wait('type the exact scheme s3 to acknowledge, then y', '(typed oci)')
        assert not peer.imports, peer.imports
        for _ in range(3):
            pane.keys('BSpace')
        pane.wait('(typed -)')
        pane.type('s3')
        pane.wait('(typed s3)')
        pane.keys('y')
        pane.wait('Release authorization recorded.', 'Verification is pending')
        pane.keys('q')
    finally:
        pane.close()
    assert len(peer.imports) == 1, peer.imports
    decision_text, signature_hex = peer.imports[0]
    decision = json.loads(decision_text)
    assert decision['format'] == release_ci.DECISION_FORMAT, decision
    assert decision['request_id'] == request['id'], decision
    assert decision['request_sha256'] == digest, decision
    assert decision['outcome'] == 'approved', decision
    assert decision['destination'] == release_ci.DESTINATION, decision
    assert decision['scheme'] == 's3' and decision['acknowledged_scheme'] == 's3', decision
    assert decision['justification'] == reason, decision
    assert decision['expires_unix'] - decision['issued_unix'] == VALIDITY_SECS, decision
    assert decision_text.encode() == release_ci.decision_body(
        record, justification=reason, issued=decision['issued_unix'],
        expires=decision['expires_unix']), decision_text
    assert signature_hex == keys.sign(decision_text.encode()).hex(), decision_text
    peer.close()
    print('PASS: the release approver console shows the scheme beside the destination, refuses '
          'signing until the exact s3 scheme is typed on the confirmation screen, and signs '
          'the exact decision/2 bytes with the pinned key', flush=True)

    # OCI approval: no typed acknowledgement field, y signs immediately.
    record, request, body, digest = canonical_release_record(
        keys, 2, os.geteuid(), int(time.time()), scheme='oci')
    peer = ReleasePeer(root, record, digest, keys)
    pane = Pane(root, TUI, peer.socket, key, release=True)
    try:
        pane.wait('pending release requests', 'job 2',
                  'scheme oci / destination ' + release_ci.OCI_DESTINATION)
        pane.keys('Enter')
        pane.wait(f'request {request["id"]}', 'PENDING')
        pane.keys('End')
        pane.wait('destination: ' + release_ci.OCI_DESTINATION + ' / scheme: oci')
        pane.keys('a')
        pane.wait('reason for approval of release request')
        reason = 'Synthetic OCI release approval'
        pane.type(reason)
        pane.keys('Enter')
        pane.wait('Sign and import release approval?',
                  'destination ' + release_ci.OCI_DESTINATION + ' / scheme oci')
        assert 'acknowledge by typing' not in pane.screen(), pane.screen()
        assert 'y sign and record  n/Esc back' in pane.screen(), pane.screen()
        pane.keys('y')
        pane.wait('Release authorization recorded.', 'Verification is pending')
        pane.keys('q')
    finally:
        pane.close()
        peer.close()
    assert len(peer.imports) == 1, peer.imports
    decision = json.loads(peer.imports[0][0])
    assert decision['scheme'] == 'oci' and decision['acknowledged_scheme'] is None, decision
    assert peer.imports[0][1] == keys.sign(peer.imports[0][0].encode()).hex()
    print('PASS: OCI approval needs no typed acknowledgement and signs decision/2 with null '
          'acknowledged_scheme', flush=True)

    # NFS approval: typing nfs must type the letters, including n, and then sign.
    record, request, body, digest = canonical_release_record(
        keys, 3, os.geteuid(), int(time.time()), scheme='nfs')
    peer = ReleasePeer(root, record, digest, keys)
    pane = Pane(root, TUI, peer.socket, key, release=True)
    try:
        pane.wait('pending release requests', 'job 3',
                  'scheme nfs / destination ' + release_ci.NFS_DESTINATION)
        pane.keys('Enter')
        pane.wait(f'request {request["id"]}', 'PENDING')
        pane.keys('End')
        pane.wait('destination: ' + release_ci.NFS_DESTINATION + ' / scheme: nfs')
        pane.keys('a')
        pane.wait('reason for approval of release request')
        reason = 'Synthetic NFS release approval'
        pane.type(reason)
        pane.keys('Enter')
        pane.wait('Sign and import release approval?',
                  'destination ' + release_ci.NFS_DESTINATION + ' / scheme nfs',
                  'acknowledge by typing the exact scheme nfs (typed -)')
        pane.type('nfs')
        pane.wait('acknowledge by typing the exact scheme nfs (typed nfs)')
        pane.keys('y')
        pane.wait('Release authorization recorded.', 'Verification is pending')
        pane.keys('q')
    finally:
        pane.close()
        peer.close()
    assert len(peer.imports) == 1, peer.imports
    decision = json.loads(peer.imports[0][0])
    assert decision['scheme'] == 'nfs' and decision['acknowledged_scheme'] == 'nfs', decision
    assert peer.imports[0][1] == keys.sign(peer.imports[0][0].encode()).hex()
    print('PASS: NFS approval accepts the typed letters nfs and signs acknowledged_scheme nfs',
          flush=True)

    # Denial: no acknowledgement prompt; y signs with null acknowledgement.
    record, request, body, digest = canonical_release_record(
        keys, 4, os.geteuid(), int(time.time()))
    peer = ReleasePeer(root, record, digest, keys)
    pane = Pane(root, TUI, peer.socket, key, release=True)
    try:
        pane.wait('pending release requests', 'job 4',
                  'scheme s3 / destination ' + release_ci.DESTINATION)
        pane.keys('Enter')
        pane.wait(f'request {request["id"]}', 'PENDING')
        pane.keys('d')
        pane.wait('reason for denial of release request')
        reason = 'Synthetic release denial'
        pane.type(reason)
        pane.keys('Enter')
        pane.wait('Sign and import release denial?',
                  'destination ' + release_ci.DESTINATION + ' / scheme s3')
        assert 'acknowledge by typing' not in pane.screen(), pane.screen()
        assert 'y sign and record  n/Esc back' in pane.screen(), pane.screen()
        pane.keys('n')
        pane.wait('reason for denial of release request')
        assert not peer.imports, peer.imports
        pane.keys('Enter')
        pane.wait('Sign and import release denial?')
        pane.keys('y')
        pane.wait('Release authorization denied.', 'Nothing was transferred.')
        pane.keys('q')
    finally:
        pane.close()
        peer.close()
    assert len(peer.imports) == 1, peer.imports
    decision = json.loads(peer.imports[0][0])
    assert decision['outcome'] == 'denied' and decision['scheme'] == 's3', decision
    assert decision['acknowledged_scheme'] is None, decision
    assert peer.imports[0][1] == keys.sign(peer.imports[0][0].encode()).hex()
    print('PASS: a release denial needs no acknowledgement and signs null acknowledged_scheme',
          flush=True)


def prove_console(root):
    keys = Keys(root)
    intake, _ = pipeline.populate(root)
    request, body, digest = canonical_record(keys, 1, os.geteuid(), intake, int(time.time()))
    peer = Peer(root, {'request': request, 'request_sha256': digest, 'request_json': body,
                       'decision': None}, digest, keys)
    key = keys.signing
    key.chmod(0o600)
    try:
        prove_console_flow(root, peer, key, keys, request, digest)
    finally:
        peer.close()


def prove_console_flow(root, peer, key, keys, request, digest):
    pane = Pane(root, TUI, peer.socket, key)
    try:
        pane.wait('pending waiver requests', request['id'], f'job {request["job"]}')
        pane.keys('PageDown')
        pane.wait('page 2', 'b' * 32)
        pane.keys('PageUp')
        pane.wait('page 1', request['id'])
        pane.keys('Enter')
        # At 80x24 only the head of the review fits: the tail needs End, the head needs Home.
        pane.wait(f'request {request["id"]}', 'PENDING', digest, key_sha256(keys))
        pane.keys('End')
        pane.wait(request['originals'][0]['sha256'], 'chunk scans cannot replace whole-file')
        pane.keys('Home')
        pane.wait(f'request {request["id"]}', 'PENDING')
        pane.resize(100, 30)
        pane.wait('a approve', ready_row=30)
        pane.resize(80, 24)
        pane.wait('a approve', ready_row=24)
        pane.keys('Escape')
        pane.wait('pending waiver requests')
        assert all(ord(c) < 128 for c in pane.screen())
        print('PASS: the approver console lists the pending request, reviews its recorded '
              'fields at 80x24 with Home/End, and survives a resize', flush=True)

        # A key the console may not use is refused locally: the reason screen says so and
        # nothing is signed or imported.
        key.chmod(0o644)
        pane.keys('Enter')
        pane.wait('a approve')
        pane.keys('a')
        pane.wait('reason for approval of request')
        pane.type('Synthetic approver fixture decision')
        pane.keys('Enter')
        pane.wait('Sign and import: approval?')
        pane.keys('y')
        pane.wait('signing failed:', 'approver key')
        assert not peer.imports, peer.imports
        pane.keys('Escape')  # back to the review
        pane.wait('a approve')
        pane.keys('Escape')
        pane.wait('pending waiver requests')
        print('PASS: a group/world-readable key fails locally with signing failed: and nothing '
              'is imported', flush=True)

        # A typed denial: n at the confirmation returns to the reason, y signs the exact bytes.
        key.chmod(0o600)
        pane.keys('Enter')
        pane.wait('a approve')
        pane.keys('d')
        pane.wait('reason for denial of request')
        pane.keys('Enter')  # an empty reason is refused
        pane.wait('reason for denial of request', 'a reason is required')
        reason = 'Synthetic approver fixture denial'
        pane.type(reason)
        pane.keys('Enter')
        pane.wait('Sign and import: denial?', f'reason {reason}')
        pane.keys('Enter', 'n')  # Only y signs; Enter must leave cancellation available.
        pane.wait('reason for denial of request', reason)
        assert not peer.imports
        pane.keys('Enter')
        pane.wait('Sign and import: denial?', f'reason {reason}')
        pane.keys('y')
        pane.wait('Decision recorded: denied.', 'Nothing was transferred.')
        pane.keys('q')
    finally:
        pane.close()
    assert len(peer.imports) == 1, peer.imports
    decision_text, signature_hex = peer.imports[0]
    decision = json.loads(decision_text)
    assert decision['request_id'] == request['id'], decision
    assert decision['request_sha256'] == digest and decision['policy_id'] == POLICY, decision
    assert decision['outcome'] == 'denied' and decision['justification'] == reason, decision
    assert decision['expires_unix'] - decision['issued_unix'] == VALIDITY_SECS, decision
    # The console's exact bytes are the canonical decision the daemon would store.
    assert decision_text.encode() == waiver.decision_body(
        {'request': request, 'request_sha256': digest}, outcome='denied',
        issued=decision['issued_unix'], expires=decision['expires_unix'],
        justification=reason), decision_text
    assert signature_hex == keys.sign(decision_text.encode()).hex(), decision_text
    print('PASS: a typed denial is signed over the exact decision bytes with the pinned key and '
          'a 24-hour window, and the console reports it as recorded', flush=True)


# ---------------------------------------------------------------------------------------------
# The real daemon with three distinct uids


def namespace_root():
    """Whether this process is root inside its own user namespace."""
    if os.geteuid() != 0:
        return False
    with open('/proc/self/uid_map', encoding='ascii') as map_file:
        return any(int(row.split()[0]) == 0 for row in map_file if row.split())


def mapped_uids(count):
    """Distinct non-root uids the namespace maps, without a name service.

    A mapping row is `inside outside length`; every inside id in a row is usable by root.
    """
    ids = []
    with open('/proc/self/uid_map', encoding='ascii') as map_file:
        for row in map_file:
            start, _, length = map(int, row.split())
            first = max(start, 1)
            ids.extend(range(first, min(start + length, first + count - len(ids))))
            if len(ids) == count:
                return ids
    raise AssertionError(f'need {count} mapped non-root UIDs')


def drop_to(uid, gid):
    """A pre-exec that runs one command as `uid` in the shared `gid`, with no other groups."""
    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    return drop


def call_as(path, uid, gid, cmd, **fields):
    """One protocol request from `uid`, through the frame the console and CLI send."""
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        try:
            os.close(read)
            drop_to(uid, gid)()
            reply = json.dumps(jobd_client.call(path, cmd, **fields)).encode()
            os.write(write, reply)
        finally:
            os._exit(0)
    os.close(write)
    with os.fdopen(read, 'rb') as pipe:
        reply = pipe.read()
    _, status = os.waitpid(pid, 0)
    if not reply:
        raise OSError(f'no reply to {cmd} from uid {uid} (wait status {status})')
    return json.loads(reply)


class DeviceBroker:
    """A test-only media broker: one unlisted device, and no mount ever attempted.

    It is not the product and never ships. The daemon checks that its peer is the account owning
    thesocket and its directory, so this runs in its own process as the service account rather
    than as a thread of the root test process. It answers `Devices` so the operator can capture a
    request, and appends one line to `grants.log` for every `Grant` it is asked for.
    """

    def __init__(self, directory, uid, gid, view):
        self.directory = directory
        self.uid, self.gid, self.view = uid, gid, view
        self.socket = directory / 'mediad.sock'
        self.log = directory / 'grants.log'
        self.pid = None

    def start(self):
        self.pid = os.fork()
        if self.pid == 0:  # pragma: no cover - the child never returns
            try:
                drop_to(self.uid, self.gid)()
                listener = socket.socket(socket.AF_UNIX)
                listener.bind(os.fspath(self.socket))
                self.socket.chmod(0o600)
                listener.listen(4)
                while True:
                    conn, _ = listener.accept()
                    with conn:
                        try:
                            (size,) = struct.unpack('>I', jobd_client.read_exact(conn, 4))
                            payload = json.loads(
                                jobd_client.read_exact(conn, size))['payload']
                        except (EOFError, ValueError, KeyError, OSError):
                            continue
                        if 'Devices' in payload:
                            answer = {'Devices': {'devices': [self.view]}}
                        elif 'Grant' in payload:
                            with self.log.open('a', encoding='utf-8') as stream:
                                stream.write('grant\n')
                            answer = {'Error': 'fixture broker does not mount'}
                        else:
                            answer = {'Error': 'unsupported fixture request'}
                        body = json.dumps({'version': jobd_client.VERSION,
                                           'payload': answer}).encode()
                        conn.sendall(struct.pack('>I', len(body)) + body)
            finally:
                os._exit(0)

        def listening():
            return True if self.socket.exists() else None

        poll(listening)

    def grants(self):
        return len(self.log.read_text().splitlines()) if self.log.exists() else 0

    def close(self):
        if self.pid is not None:
            try:
                os.kill(self.pid, 15)
            except ProcessLookupError:
                pass
            os.waitpid(self.pid, 0)
            self.pid = None


class RoleDaemon(Daemon):
    """The real daemon as the service account, on a 2750 setgid directory of the shared group.

    The approver has the socket group but not the service group that can read the intake.
    """

    def __init__(self, root, service, gid, operator, binaries):
        super().__init__(root)
        socket_dir = root / 'run'
        socket_dir.mkdir(mode=0o750)
        os.chown(socket_dir, service, gid)
        socket_dir.chmod(0o2750)
        self.socket = socket_dir / 'jobd.sock'
        self.service, self.gid, self.binaries = service, gid, binaries
        # The operator lists and stages its own intake; the service account only reads it.
        os.chown(self.intake, operator, service)
        self.intake.chmod(0o750)
        state = root / 'state'
        state.mkdir(mode=0o700)
        os.chown(state, service, service)
        self.definitions.chmod(0o755)
        for path in self.definitions.iterdir():
            path.chmod(0o644)
            os.utime(path)  # fresh under the policy the daemon is started with

    def start(self, *extra, **options):
        # The daemon runs as the service account from the copy every mapped uid may execute, so
        # it finds its extraction worker beside itself.
        with mock.patch.object(pipeline, 'BINS', self.binaries):
            super().start(*extra, preexec_fn=drop_to(self.service, self.service), **options)

    def call(self, cmd, **fields):
        # The readiness probe is the daemon's own uid, which is never one of the two roles.
        return call_as(self.socket, self.service, self.gid, cmd, **fields)


def prove_roles(root):
    service, operator, approver = mapped_uids(3)
    gid = approver
    binaries = root / 'bin'
    binaries.mkdir(mode=0o755)
    for name in ('portstamp-jobd', 'portstamp-tui', 'portstamp-waiver',
                 'portstamp-device-allowlist', 'portstamp-worker-extract'):
        shutil.copy2(BINS / name, binaries / name)
        (binaries / name).chmod(0o755)
    keys = Keys(root)
    trust = trust_file(root, keys)
    trust.chmod(0o644)
    device_trust = usb.trust_file(root, keys)
    device_trust.chmod(0o644)
    daemon = RoleDaemon(root, service, gid, operator, binaries)
    broker = DeviceBroker(daemon.socket.parent, service, gid, usb.device_view())
    broker.start()
    try:
        daemon.start('--waiver-trust', str(trust), '--operator-uid', str(operator),
                     '--approver-uid', str(approver),
                     '--device-trust', str(device_trust),
                     '--mediad-socket', str(broker.socket), timeout=30)
        path = daemon.socket
        page = call_as(path, operator, gid, 'Intake', offset=0)['Intake']
        token = next(row['token'] for row in page['entries'] if row['name'] == 'oversized.bin')
        job = call_as(path, operator, gid, 'Start', selected=[token])['Accepted']['job']

        def reported():
            status = call_as(path, operator, gid, 'Status', job=job)['Status']
            return status if status and status['processing'] in (
                'reported', 'failed', 'cancelled') else None
        status = poll(reported, timeout=180)
        assert status['processing'] == 'reported' and status['coverage'] == 'partial', status
        assert_held(status)
        print('PASS: the operator scans a real oversized leaf; it is partial and held', flush=True)

        result = subprocess.run(
            [str(binaries / 'portstamp-waiver'), '--socket', str(path), 'request',
             '--job', str(job), '--file-class', APPROVED_CLASS,
             '--data-owner', 'Data Owner Fixture', '--recipient', 'Recipient Fixture',
             '--destination', 'Approved destination fixture',
             '--business-need', 'Synthetic proof of report-only capture',
             '--safer-route', 'Whole-file inspection under the real cutoff',
             '--safeguards', 'Synthetic fixture only; nothing leaves the host'],
            capture_output=True, text=True, preexec_fn=drop_to(operator, gid), cwd='/')
        assert result.returncode == 0, result.stderr
        record = json.loads(result.stdout)
        request = record['request']
        assert request['requested_by_uid'] == operator, request
        print('PASS: the operator captures the waiver request for its own held job', flush=True)

        # The approver may not use any operator request, and sees only the pending queue.
        for cmd, fields in (('Intake', {'offset': 0}), ('Start', {'selected': [token]}),
                            ('Status', {'job': job}), ('Export', {'job': job}),
                            ('WaiverList', {'job': job, 'offset': 0}),
                            ('WaiverRequest', {'job': job, 'input': request['input']})):
            reply = call_as(path, approver, gid, cmd, **fields)
            assert 'approver' in reply.get('Error', ''), (cmd, reply)
        queue = call_as(path, approver, gid, 'WaiverQueue', offset=0)['WaiverQueue']
        assert queue['entries'] == [{'id': request['id'], 'job': job,
                                     'requested_by_uid': operator}], queue
        shown = call_as(path, approver, gid, 'WaiverShow', id=request['id'])['WaiverRecord']
        assert shown['request'] == request, shown
        stranger = service
        for cmd, fields in (('Intake', {'offset': 0}), ('WaiverQueue', {'offset': 0})):
            reply = call_as(path, stranger, gid, cmd, **fields)
            assert reply.get('Error', '').startswith('not permitted:'), reply
        print('PASS: the approver sees only the pending queue; every operator request and an '
              'unconfigured uid are refused', flush=True)

        # A valid signed decision exists, but only the approver may import it.
        body = decision_body(record, issued=int(time.time()),
                             expires=int(time.time()) + 3600)
        signature = keys.sign(body)
        reply = call_as(path, operator, gid, 'WaiverImport', decision=body.decode(),
                        signature=signature.hex())
        assert 'only the approver' in reply.get('Error', ''), reply
        print('PASS: the operator cannot import even a valid signed decision', flush=True)

        # Device allowlist: the operator captures, the approver decides, and the capture alone
        # never asks the broker for a grant.
        capture = call_as(path, operator, gid, 'DeviceAllowlistRequest', job=job)
        assert 'DeviceAllowlistRecord' in capture, capture
        device_record = capture['DeviceAllowlistRecord']
        device_request = device_record['request']
        assert device_record['state'] == 'pending', device_record
        assert device_request['requested_by_uid'] == operator, device_request
        assert device_request['evidence']['via_port'] == '1-2', device_request
        assert broker.grants() == 0, broker.grants()
        device_queue = call_as(path, approver, gid, 'DeviceAllowlistQueue',
                               offset=0)['DeviceAllowlistQueue']
        assert device_queue['entries'] == [{'id': device_request['id'], 'job': job,
                                            'requested_by_uid': operator}], device_queue
        device_shown = call_as(path, operator, gid, 'DeviceAllowlistShow',
                               id=device_request['id'])['DeviceAllowlistRecord']
        assert device_shown['request'] == device_request, device_shown
        print('PASS: the operator captures the unlisted device and the approver sees it queued',
              flush=True)

        allowlist_body = usb.allowlist_body([usb.entry(descriptor='d' * 64)])
        device_signature = keys.sign(allowlist_body)
        reply = call_as(path, operator, gid, 'DeviceAllowlistImport',
                        request_id=device_request['id'], allowlist=allowlist_body.decode(),
                        signature=device_signature.hex())
        assert 'only the approver' in reply.get('Error', ''), reply
        reply = call_as(path, approver, gid, 'DeviceAllowlistRequest', job=job)
        assert 'only review queue entries' in reply.get('Error', ''), reply
        print('PASS: only the approver may import a device allowlist decision or capture a '
              'request', flush=True)

        allowlist_file = root / 'device-allowlist.json'
        signature_file = root / 'device-allowlist.sig'
        allowlist_file.write_bytes(allowlist_body)
        signature_file.write_bytes(device_signature)
        allowlist_file.chmod(0o644)
        signature_file.chmod(0o644)
        result = subprocess.run(
            [str(binaries / 'portstamp-device-allowlist'), '--socket', str(path), 'import',
             '--request', device_request['id'], '--allowlist', str(allowlist_file),
             '--signature', str(signature_file)],
            capture_output=True, text=True, preexec_fn=drop_to(approver, gid), cwd='/')
        assert result.returncode == 0, result.stderr
        imported = json.loads(result.stdout)
        assert imported['decision']['imported_by_uid'] == approver, imported
        assert imported['decision']['allowlist_sha256'] == hashlib.sha256(
            allowlist_body).hexdigest(), imported
        with sqlite3.connect(root / 'state' / 'ledger.sqlite3') as db:
            stored = db.execute(
                'SELECT request_id, allowlist_sha256, signature_hex, imported_by_uid, approver '
                'FROM device_allowlist_decisions').fetchall()
        assert len(stored) == 1, stored
        assert stored[0][0] == device_request['id'] and stored[0][3] == approver, stored
        assert stored[0][1] == hashlib.sha256(allowlist_body).hexdigest(), stored
        assert stored[0][2] == device_signature.hex(), stored
        assert broker.grants() == 0, 'the decision asked the broker for a mount'
        print('PASS: the approver imports the signed body through the CLI and the exact bytes '
              'are recorded; no mount was requested', flush=True)

        # The console runs in the approver's own uid, so its key is its own regular 0600 file.
        key = root / 'console.key'
        shutil.copyfile(keys.signing, key)
        os.chown(key, approver, gid)
        key.chmod(0o600)
        pane = Pane(root, binaries / 'portstamp-tui', path, key, uid=approver, gid=gid)
        try:
            pane.wait('pending waiver requests', request['id'])
            pane.keys('Enter')
            pane.wait(f'request {request["id"]}', 'PENDING')
            pane.keys('a')
            pane.wait('reason for approval of request')
            reason = 'Synthetic approver fixture approval'
            pane.type(reason)
            pane.keys('Enter')
            pane.wait('Sign and import: approval?', f'reason {reason}')
            pane.keys('y')
            pane.wait('Decision recorded: approved.', 'Nothing was transferred.')
            pane.resize(100, 30)
            pane.wait('pending waiver requests')
            pane.keys('q')
        finally:
            pane.close()

        with sqlite3.connect(root / 'state' / 'ledger.sqlite3') as db:
            stored = db.execute(
                'SELECT d.decision_bytes, d.signature_hex, d.imported_by_uid, d.approver, '
                'd.key_sha256 FROM waiver_decisions d JOIN waiver_requests r '
                'ON r.id = d.request_id WHERE r.id = ?', (request['id'],)).fetchone()
        assert stored is not None, 'no decision was recorded'
        decision_text, signature_hex, imported_by_uid, approver_name, pinned = stored
        decision = json.loads(decision_text)
        assert decision['outcome'] == 'approved', decision
        assert decision['justification'] == reason, decision
        assert decision['request_sha256'] == record['request_sha256'], decision
        assert imported_by_uid == approver, (imported_by_uid, approver)
        assert approver_name == waiver.APPROVER and pinned == key_sha256(keys), stored
        assert signature_hex == keys.sign(decision_text.encode()).hex(), decision_text
        after = call_as(path, operator, gid, 'Status', job=job)['Status']
        assert after['processing'] == 'reported' and after['coverage'] == 'partial', after
        assert_held(after)
        print('PASS: the exact signed decision is recorded with imported_by_uid the approver, '
              'and the job stays partial and held', flush=True)

        # Role rotation with the same trust: the account that captured a request must not be able
        # to decide it by ID after it moves to the approver seat, and the check must precede any
        # already-recorded decision.
        rotation = call_as(path, operator, gid, 'DeviceAllowlistRequest', job=job)
        assert 'DeviceAllowlistRecord' in rotation, rotation
        rotation_id = rotation['DeviceAllowlistRecord']['request']['id']
        daemon.close()
        # The intake root follows the operator seat, as provisioning would.
        os.chown(daemon.intake, approver, service)
        daemon.start('--waiver-trust', str(trust), '--operator-uid', str(approver),
                     '--approver-uid', str(operator), '--device-trust', str(device_trust),
                     '--mediad-socket', str(broker.socket), timeout=30)
        rotated_at = int(time.time())
        rotated = usb.allowlist_body([usb.entry(descriptor='d' * 64)],
                                     issued=rotated_at - 60)
        rotated_signature = keys.sign(rotated)
        reply = call_as(path, operator, gid, 'DeviceAllowlistImport', request_id=rotation_id,
                        allowlist=rotated.decode(), signature=rotated_signature.hex())
        assert 'not the current operator' in reply.get('Error', ''), reply
        reply = call_as(path, approver, gid, 'DeviceAllowlistImport', request_id=rotation_id,
                        allowlist=rotated.decode(), signature=rotated_signature.hex())
        assert 'only the approver' in reply.get('Error', ''), reply
        with sqlite3.connect(root / 'state' / 'ledger.sqlite3') as db:
            recorded = db.execute(
                'SELECT COUNT(*) FROM device_allowlist_decisions').fetchone()[0]
        assert recorded == 1, recorded
        print('PASS: after a role rotation the former operator cannot decide its own request by '
              'ID, and the new operator cannot import either', flush=True)
    finally:
        daemon.close()
        broker.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--roles', action='store_true',
                        help='also run the real daemon proof; needs root in a user namespace')
    args = parser.parse_args()
    if shutil.which('tmux') is None:
        raise RuntimeError('tmux is required to drive the real approver console')
    with tempfile.TemporaryDirectory(prefix='pstamp-approval-') as temp:
        prove_console(Path(temp))
    with tempfile.TemporaryDirectory(prefix='pstamp-release-approval-') as temp:
        prove_release_console(Path(temp))
    if not args.roles:
        print('SKIP: the real two-account daemon proof needs --roles', flush=True)
        return
    if not namespace_root():
        raise SystemExit('--roles needs root in a user namespace; run '
                         '`unshare --user --map-root-user --map-auto --net python3 -B '
                         'tests/approval.py --roles` or as real root')
    with tempfile.TemporaryDirectory(prefix='pstamp-approval-roles-') as temp:
        root = Path(temp)
        root.chmod(0o755)
        prove_roles(root)


if __name__ == '__main__':
    main()
