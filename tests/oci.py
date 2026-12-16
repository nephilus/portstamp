"""Proofs for the chunked OCI release uploader and the jobd delivery handoff.

Each proof runs the real jobd, the real uploader and a local mock OCI distribution registry. The
mock follows the registry session protocol: `POST` starts an upload, `GET` reports the confirmed
range, `PATCH` appends a bounded `Content-Range`, and a final `PUT` with `?digest=` commits the
exact blob. It rotates the opaque query token in every `Location` and resets it on `GET`, so a
client that drops the query, reuses a stale location or resends an accepted range fails. The mock
also verifies the whole-blob SHA-256, descriptor sizes, and that every manifest blob exists
before accepting the manifest.

The proofs cover the happy path, the zero-byte, exact-boundary and final-short transport chunks,
committed blob reuse, a dropped PATCH acknowledgement, an uploader crash, a jobd restart during a
delivery, a lost manifest acknowledgement, a failed manifest commit retried byte-for-byte from
durable state after the receipt is re-rendered, impossible ranges, capability expiry while a PATCH
is held, custody drift, registry digest mismatch and token non-disclosure. Authentication proofs
exercise a Bearer challenge raised by a protected repository after `/v2/` answered 200, generic
Basic on a protected repository, bounded scope, bearer renewal, token refusal and both the default
same-origin issuer rule and an explicitly allowlisted issuer.

Run with `python3 -B tests/oci.py` after `cargo build --bins`, with PORTSTAMP_CLAMSCAN,
PORTSTAMP_LIB_DIR and PORTSTAMP_CLAMD set for the pinned tools. Pass `--only name[,name]` to run
selected proofs. A real Nexus proof is available
with `--nexus` when PORTSTAMP_NEXUS_URL, PORTSTAMP_NEXUS_USER and PORTSTAMP_NEXUS_PASSWORD name a
disposable test instance. The proof uses ordinary Basic credentials because Community Edition has
no User Token realm. It never accepts the EULA programmatically: an administrator must have
accepted it in the Nexus UI first. Set PORTSTAMP_NEXUS_ARTIFACT to a unique OCI repository name;
otherwise one is generated per run. Never point this at production.
"""

import base64
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'tests'))
import pipeline
import release

POLICY = release.POLICY
APPROVER = release.APPROVER
TOKEN_USER = 'release-user'
TOKEN_PASSCODE = 'release-passcode-fixture'
TOKEN = f'{TOKEN_USER}:{TOKEN_PASSCODE}'
PROFILE = 'lab-oci'
BEARER = 'mock-registry-bearer-fixture'
REPOSITORY = 'quarantine'
DEFINITIONS_MAX_AGE = release.DEFINITIONS_MAX_AGE
MANIFEST_MEDIA_TYPE = 'application/vnd.oci.image.manifest.v1+json'
RECEIPT_MEDIA_TYPE = 'application/vnd.portstamp.receipt.v1+json'
ORIGINAL_MEDIA_TYPE = 'application/vnd.portstamp.original.v1'
CHUNK_BYTES = 65536


def sha256(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def digest(data):
    return 'sha256:' + sha256(data)


def parse_content_range(value):
    """Return (start, end, total) from a PATCH/PUT Content-Range, or None."""
    if not value:
        return None
    value = value.strip()
    match = re.fullmatch(r'bytes[ =]+(\d+)-(\d+)(?:/(\d+|\*))?', value, re.IGNORECASE)
    if match is None:
        match = re.fullmatch(r'(\d+)-(\d+)(?:/(\d+|\*))?', value)
    if match is None:
        return None
    start, end = int(match.group(1)), int(match.group(2))
    total = match.group(3)
    return start, end, None if total in (None, '*') else int(total)


def parse_empty_range(value):
    """Return the total from `bytes */N`, or None."""
    if not value:
        return None
    match = re.fullmatch(r'bytes[ =]+\*/(\d+)', value.strip(), re.IGNORECASE)
    return int(match.group(1)) if match else None


class MockRegistry:
    """A strict OCI distribution endpoint with the Nexus Bearer handshake."""

    def __init__(self):
        self.lock = threading.Lock()
        self.blobs = {}
        self.manifests = {}
        self.uploads = {}
        self.committed_ranges = {}
        self.commit_sessions = {}
        self.manifest_puts = 0
        self.manifest_attempts = []
        self.fail_manifest = False
        self.invalid_manifests = 0
        self.wrong_digest = None
        self.hold_patch_size = None
        self.drop_patch_size = None
        self.hold_manifest_get = False
        self.manifest_get_held = threading.Event()
        self.release_manifest_get = threading.Event()
        self.drop_manifest_ack = False
        self.lying_range = False
        self.lying_range_after_drop = False
        self.release_patch = threading.Event()
        self.patch_held = threading.Event()
        self.patch_released = threading.Event()
        self.patch_dropped = threading.Event()
        self.manifest_dropped = threading.Event()
        self.held_session = None
        self.dropped_session = None
        self.held_done = False
        self.dropped_done = False
        self.manifest_drop_done = False
        self.posts = 0
        self.patch_requests = 0
        self.get_statuses = 0
        self.get_resets = 0
        self.stale_state_gets = 0
        self.stale_state_rejections = 0
        self.location_rotations = 0
        self.manifest_gets = 0
        self.blob_heads = 0
        self.blob_gets = 0
        self.requests = []
        self.violations = []
        self.dropped_patches = 0
        self.next_upload = 0
        # Authentication fixtures. The defaults are the Nexus shape: `/v2/` challenges with a
        # Bearer realm and every protected endpoint requires the issued token. A proof can move
        # the challenge to the protected request (`v2_auth = 'anonymous'`), require generic Basic
        # (`protected_auth = 'basic'`), expire the token (`bearer_expires_after`) or point the
        # challenge at a separately configured issuer (`realm_override`).
        self.v2_auth = 'bearer'
        self.protected_auth = 'bearer'
        self.required_scope = f'repository:{REPOSITORY}:pull,push'
        self.challenge_scope = None
        self.realm_override = None
        self.token_basic_ok = True
        self.token_requests = 0
        self.token_scope = None
        self.rotate_tokens = False
        self.token_serial = 0
        self.bearer = BEARER
        self.bearer_uses = 0
        self.bearer_expires_after = None
        self.basic_requests = 0
        self.v2_requests = 0
        self.auth_refusals = 0
        self.server = QuietServer(('127.0.0.1', 0), self.handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def close(self):
        self.release_patch.set()
        self.release_manifest_get.set()
        self.server.shutdown()
        self.server.server_close()

    @property
    def destination(self):
        return f'oci+http://127.0.0.1:{self.port}/{REPOSITORY}'

    def manifest(self, reference):
        with self.lock:
            return self.manifests.get((f'/v2/{REPOSITORY}', reference))

    def blob(self, blob_digest):
        with self.lock:
            return self.blobs.get(blob_digest)

    def handler(self):
        registry = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def basic_ok(self):
                expected = 'Basic ' + base64.b64encode(
                    f'{TOKEN_USER}:{TOKEN_PASSCODE}'.encode()).decode()
                if self.headers.get('Authorization') != expected:
                    return False
                with registry.lock:
                    registry.basic_requests += 1
                return True

            def bearer_ok(self):
                with registry.lock:
                    registry.bearer_uses += 1
                    expired = (registry.bearer_expires_after is not None
                               and registry.bearer_uses > registry.bearer_expires_after)
                    expected = f'Bearer {registry.bearer}'
                if expired:
                    return False
                return self.headers.get('Authorization') == expected

            def authorized(self):
                if registry.protected_auth == 'basic':
                    return self.basic_ok()
                return self.bearer_ok()

            def refuse(self):
                with registry.lock:
                    registry.auth_refusals += 1
                if registry.protected_auth == 'basic':
                    return self.basic_challenge()
                return self.challenge()

            def reply(self, status, body=b'', headers=None,
                      content_type='application/json'):
                headers = headers or {}
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header('Content-Type', content_type)
                if not any(name.lower() == 'content-length' for name in headers):
                    self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if self.command != 'HEAD' and body:
                    try:
                        self.wfile.write(body)
                    except (BrokenPipeError, ConnectionResetError):
                        self.close_connection = True

            def challenge(self):
                realm = (registry.realm_override
                         or f'http://127.0.0.1:{registry.port}/token')
                value = f'Bearer realm="{realm}",service="mock-registry"'
                if registry.challenge_scope:
                    value += f',scope="{registry.challenge_scope}"'
                self.reply(401, b'', {'WWW-Authenticate': value})

            def basic_challenge(self):
                self.reply(401, b'', {
                    'WWW-Authenticate': 'Basic realm="mock-registry"'
                })

            def read_body(self):
                length = int(self.headers.get('Content-Length', '0'))
                return self.rfile.read(length) if length else b''

            def target(self):
                parsed = urllib.parse.urlparse(self.path)
                return parsed.path, urllib.parse.parse_qs(
                    parsed.query, keep_blank_values=True)

            def do_GET(self):
                registry.requests.append(('GET', self.path))
                path, query = self.target()
                if path == '/v2/':
                    with registry.lock:
                        registry.v2_requests += 1
                    if registry.v2_auth == 'anonymous':
                        return self.reply(200, b'{}')
                    if registry.v2_auth == 'basic':
                        if self.basic_ok():
                            return self.reply(200, b'{}')
                        return self.basic_challenge()
                    return self.challenge()
                if path == '/token':
                    with registry.lock:
                        registry.token_requests += 1
                    if not registry.token_basic_ok or not self.basic_ok():
                        return self.reply(401, b'{"error":"bad credentials"}')
                    scope = query.get('scope', [''])[0]
                    with registry.lock:
                        registry.token_scope = scope
                    if scope != registry.required_scope:
                        return self.reply(400, b'{"error":"scope required"}')
                    with registry.lock:
                        if registry.rotate_tokens:
                            registry.token_serial += 1
                            registry.bearer = f'{BEARER}-{registry.token_serial}'
                        else:
                            registry.bearer = BEARER
                        registry.bearer_uses = 0
                        token = registry.bearer
                    return self.reply(200, json.dumps({'token': token}).encode())
                if not self.authorized():
                    return self.refuse()
                if '/manifests/' in path:
                    return self.manifest_get(path, head=False)
                if '/blobs/uploads/' in path:
                    return self.upload_status(path, query)
                if '/blobs/' in path:
                    return self.blob_get(path, head=False)
                return self.reply(404, b'{"error":"not found"}')

            def do_HEAD(self):
                registry.requests.append(('HEAD', self.path))
                path, _ = self.target()
                if not self.authorized():
                    return self.refuse()
                if '/manifests/' in path:
                    return self.manifest_get(path, head=True)
                if '/blobs/' in path:
                    return self.blob_get(path, head=True)
                return self.reply(404, b'{"error":"not found"}')

            def do_POST(self):
                registry.requests.append(('POST', self.path))
                path, query = self.target()
                if not self.authorized():
                    return self.refuse()
                if not path.endswith('/blobs/uploads/'):
                    return self.reply(404, b'{"error":"not found"}')
                repo = path[len('/v2/'):-len('/blobs/uploads/')]
                if not repo:
                    return self.reply(404, b'{"error":"not found"}')
                body = self.read_body()
                declared = query.get('digest')
                if declared:
                    if body:
                        observed = digest(body)
                        if observed != declared[0]:
                            return self.reply(400, b'{"error":"digest mismatch"}')
                    else:
                        observed = digest(b'')
                        if observed != declared[0]:
                            return self.reply(400, b'{"error":"digest mismatch"}')
                    ranges = [(0, len(body) - 1)] if body else []
                    registry.commit_blob(observed, body, ranges, None)
                    return self.reply(201, b'', {'Docker-Content-Digest': observed})
                if body:
                    return self.reply(400, b'{"error":"a starting POST has no payload"}')
                upload = registry.new_upload(repo)
                return self.reply(202, b'', {
                    'Location': registry.location(upload),
                    'Range': '0-0',
                    'Docker-Upload-UUID': upload['id'],
                })

            def do_PATCH(self):
                registry.requests.append(('PATCH', self.path))
                path, query = self.target()
                if not self.authorized():
                    return self.refuse()
                upload, error = registry.session(path, query, latest=True)
                if error:
                    return self.reply(error, b'{"error":"invalid upload location"}')
                body = self.read_body()
                with registry.lock:
                    registry.patch_requests += 1
                if not body:
                    return registry.reject_range(self, upload, 'empty PATCH')
                span = parse_content_range(self.headers.get('Content-Range'))
                if span is None:
                    return registry.reject_range(self, upload, 'missing Content-Range')
                start, end, total = span
                with registry.lock:
                    reason = registry.apply(upload, start, end, total, body)
                    held = False
                    dropped = False
                    if reason is None:
                        if (registry.hold_patch_size == len(body)
                                and not registry.held_done):
                            registry.held_done = True
                            registry.held_session = upload['id']
                            held = True
                        elif (registry.drop_patch_size == len(body)
                                and not registry.dropped_done):
                            registry.dropped_done = True
                            registry.dropped_session = upload['id']
                            if registry.lying_range_after_drop:
                                registry.lying_range = True
                            registry.rotate(upload)
                            dropped = True
                        else:
                            location = registry.location(upload)
                            current = registry.range_text(upload)
                if reason is not None:
                    return registry.reject_range(self, upload, reason)
                if held:
                    registry.patch_held.set()
                    if not registry.release_patch.wait(60):
                        return self.reply(500, b'{"error":"hold timed out"}')
                    with registry.lock:
                        location = registry.location(upload)
                        current = registry.range_text(upload)
                    registry.patch_released.set()
                    return self.reply(202, b'', {
                        'Location': location,
                        'Range': current,
                        'Docker-Upload-UUID': upload['id'],
                    })
                if dropped:
                    with registry.lock:
                        registry.dropped_patches += 1
                    registry.patch_dropped.set()
                    self.close_connection = True
                    return
                return self.reply(202, b'', {
                    'Location': location,
                    'Range': current,
                    'Docker-Upload-UUID': upload['id'],
                })

            def do_PUT(self):
                registry.requests.append(('PUT', self.path))
                path, query = self.target()
                if not self.authorized():
                    return self.refuse()
                if '/manifests/' in path:
                    return self.manifest_put(path)
                if '/blobs/uploads/' in path:
                    return self.blob_put(path, query)
                return self.reply(404, b'{"error":"not found"}')

            def upload_status(self, path, query):
                upload, error = registry.session(path, query, latest=False)
                if error:
                    return self.reply(error, b'{"error":"invalid upload location"}')
                with registry.lock:
                    registry.get_statuses += 1
                    registry.get_resets += 1
                    current = (f"0-{len(upload['data']) + 65536}"
                               if registry.lying_range
                               else registry.range_text(upload))
                    location = registry.location(upload)
                return self.reply(204, b'', {
                    'Location': location,
                    'Range': current,
                    'Docker-Upload-UUID': upload['id'],
                })

            def blob_put(self, path, query):
                upload, error = registry.session(path, query, latest=True)
                if error:
                    return self.reply(error, b'{"error":"invalid upload location"}')
                declared = query.get('digest', [])
                if len(declared) != 1 or re.fullmatch(
                        r'sha256:[0-9a-f]{64}', declared[0]) is None:
                    return self.reply(400, b'{"error":"digest required"}')
                declared = declared[0]
                body = self.read_body()
                failure = None
                with registry.lock:
                    candidate = bytes(upload['data']) + body
                    if body:
                        span = parse_content_range(self.headers.get('Content-Range'))
                        if span is None:
                            failure = ('range', 'missing Content-Range')
                        else:
                            start, end, total = span
                            if start != len(upload['data']):
                                failure = ('range', 'final range start')
                            elif end != start + len(body) - 1:
                                failure = ('range', 'final range span')
                            elif total is not None and total != len(candidate):
                                failure = ('range', 'final range total')
                            elif (upload['total'] is not None
                                  and upload['total'] != len(candidate)):
                                failure = ('range', 'final range differs from declared size')
                    else:
                        start, end = len(candidate), len(candidate) - 1
                        total = parse_empty_range(self.headers.get('Content-Range'))
                        if total is not None and total != len(candidate):
                            failure = ('range', 'empty final range total')
                    if failure is None and upload['total'] is not None \
                            and upload['total'] != len(candidate):
                        failure = ('range', 'declared size does not match bytes')
                    observed = digest(candidate)
                    if failure is None and observed != declared:
                        failure = ('digest', 'digest mismatch')
                    if failure is None:
                        if body:
                            upload['data'].extend(body)
                            upload['ranges'].append((start, end))
                        ranges = list(upload['ranges'])
                if failure is not None:
                    kind, reason = failure
                    if kind == 'range':
                        return registry.reject_range(self, upload, reason)
                    return self.reply(400, json.dumps({'error': reason}).encode())
                registry.commit_blob(observed, candidate, ranges, upload['id'])
                with registry.lock:
                    registry.uploads.pop(upload['id'], None)
                returned = registry.wrong_digest or observed
                return self.reply(201, b'', {'Docker-Content-Digest': returned})

            def blob_get(self, path, head):
                blob_digest = urllib.parse.unquote(path.rsplit('/blobs/', 1)[-1])
                with registry.lock:
                    data = registry.blobs.get(blob_digest)
                    if head:
                        registry.blob_heads += 1
                    else:
                        registry.blob_gets += 1
                if data is None:
                    return self.reply(404, b'{"error":"blob unknown"}')
                return self.reply(200, data, {
                    'Docker-Content-Digest': blob_digest,
                    'Content-Length': str(len(data)),
                }, content_type='application/octet-stream')

            def manifest_get(self, path, head):
                repo, reference = path.split('/manifests/', 1)
                reference = urllib.parse.unquote(reference)
                with registry.lock:
                    stored = registry.manifests.get((repo, reference))
                    registry.manifest_gets += 1
                    hold = registry.hold_manifest_get and not head and reference.startswith('sha256:')
                if stored is None:
                    return self.reply(404, b'{"error":"manifest unknown"}')
                if hold:
                    registry.manifest_get_held.set()
                    registry.release_manifest_get.wait(30)
                return self.reply(200, stored['bytes'], {
                    'Docker-Content-Digest': stored['digest'],
                    'Content-Length': str(len(stored['bytes'])),
                }, content_type=MANIFEST_MEDIA_TYPE)

            def manifest_put(self, path):
                repo, reference = path.split('/manifests/', 1)
                reference = urllib.parse.unquote(reference)
                body = self.read_body()
                observed = digest(body)
                with registry.lock:
                    registry.manifest_attempts.append(
                        {'reference': reference, 'bytes': body, 'digest': observed})
                    fail = registry.fail_manifest
                if fail:
                    return self.reply(503, b'{"error":"manifest temporarily unavailable"}')
                try:
                    document = json.loads(body)
                except ValueError:
                    return registry.reject_manifest(self, 'manifest is not JSON')
                if document.get('schemaVersion') != 2:
                    return registry.reject_manifest(self, 'manifest schema is not 2')
                descriptors = [document.get('config')] + document.get('layers', [])
                for descriptor in descriptors:
                    if not isinstance(descriptor, dict):
                        return registry.reject_manifest(self, 'manifest descriptor is not an object')
                    blob_digest = descriptor.get('digest')
                    with registry.lock:
                        blob = registry.blobs.get(blob_digest)
                    if blob is None:
                        return registry.reject_manifest(
                            self, f'manifest references unknown blob {blob_digest}')
                    if descriptor.get('size') != len(blob):
                        return registry.reject_manifest(
                            self, f'manifest size for {blob_digest} is wrong')
                with registry.lock:
                    stored = {
                        'bytes': body,
                        'digest': observed,
                        'reference': reference,
                    }
                    registry.manifests[(repo, reference)] = stored
                    registry.manifests[(repo, observed)] = stored
                    registry.manifest_puts += 1
                    drop = (registry.drop_manifest_ack
                            and not registry.manifest_drop_done)
                    if drop:
                        registry.manifest_drop_done = True
                if drop:
                    registry.manifest_dropped.set()
                    self.close_connection = True
                    return
                return self.reply(201, b'', {'Docker-Content-Digest': observed})

        return Handler

    def new_upload(self, repo):
        self.next_upload += 1
        upload = {
            'id': f'u{self.next_upload}',
            'repo': repo,
            'data': bytearray(),
            'ranges': [],
            'state_seq': 0,
            'latest': None,
            'issued': set(),
            'states': [],
            'total': None,
        }
        self.uploads[upload['id']] = upload
        with self.lock:
            self.posts += 1
        return upload

    def rotate(self, upload):
        upload['state_seq'] += 1
        token = f"u{upload['id']}-{upload['state_seq']}"
        upload['latest'] = token
        upload['issued'].add(token)
        upload['states'].append(token)
        self.location_rotations += 1
        return token

    def location(self, upload):
        token = self.rotate(upload)
        return (f"/v2/{upload['repo']}/blobs/uploads/{upload['id']}"
                f"?session={upload['id']}&_state={token}")

    def session(self, path, query, latest):
        upload_id = path.rsplit('/', 1)[-1]
        with self.lock:
            upload = self.uploads.get(upload_id)
        if upload is None:
            return None, 404
        if query.get('session', [None])[0] != upload_id:
            return None, 400
        state = query.get('_state', [None])[0]
        if state is None or state not in upload['issued']:
            return None, 400
        if state != upload['latest']:
            with self.lock:
                if latest:
                    self.stale_state_rejections += 1
                else:
                    self.stale_state_gets += 1
            if latest:
                return None, 400
        return upload, None

    def range_text(self, upload):
        length = len(upload['data'])
        return f'0-{length - 1}' if length else '0-0'

    def apply(self, upload, start, end, total, body):
        offset = len(upload['data'])
        if start != offset:
            return f'expected start {offset}, got {start}'
        if end != start + len(body) - 1:
            return f'span {start}-{end} does not match {len(body)} bytes'
        if total is not None:
            if total < end + 1:
                return f'total {total} is smaller than range end {end}'
            if upload['total'] is not None and upload['total'] != total:
                return 'total changed between chunks'
            upload['total'] = total
        upload['data'].extend(body)
        upload['ranges'].append((start, end))
        return None

    def reject_range(self, request, upload, reason):
        with self.lock:
            self.violations.append((request.path,
                                    request.headers.get('Content-Range'), reason))
        return request.reply(416, b'{"error":"range not satisfiable"}', {
            'Range': self.range_text(upload),
        })

    def reject_manifest(self, request, reason):
        with self.lock:
            self.invalid_manifests += 1
            self.violations.append((request.path, None, reason))
        return request.reply(400, json.dumps({'error': reason}).encode())

    def commit_blob(self, blob_digest, data, ranges, session):
        with self.lock:
            self.blobs[blob_digest] = bytes(data)
            self.committed_ranges[blob_digest] = list(ranges)
            self.commit_sessions.setdefault(blob_digest, []).append(session)


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def raw_request(registry, method, path, body=None, headers=None):
    connection = HTTPConnection('127.0.0.1', registry.port, timeout=30)
    request_headers = {'Authorization': f'Bearer {BEARER}'}
    request_headers.update(headers or {})
    try:
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        payload = response.read()
        return (response.status,
                {name.lower(): value for name, value in response.getheaders()},
                payload)
    finally:
        connection.close()


def assert_contiguous(registry, blob_digest, size, chunk_bytes):
    ranges = registry.committed_ranges[blob_digest]
    offset = 0
    for start, end in ranges:
        assert start == offset, (blob_digest, ranges)
        assert end >= start, (blob_digest, ranges)
        assert end - start + 1 <= chunk_bytes, (blob_digest, ranges, chunk_bytes)
        offset = end + 1
    assert offset == size, (blob_digest, ranges, size)


class Uploader:
    def __init__(self, root, jobd_socket, destination):
        self.root = root
        self.runtime = root / 'uploader'
        self.state = root / 'private-state'
        self.socket = self.runtime / 'uploader.sock'
        self.log = root / 'uploader.log'
        self.profiles = root / 'profiles'
        self.jobd_socket = jobd_socket
        self.destination = destination
        self.proc = None
        self.extra_args = []
        self.runtime.mkdir(exist_ok=True)
        self.runtime.chmod(0o2750)
        self.state.mkdir(exist_ok=True)
        self.state.chmod(0o700)
        self.profiles.mkdir(exist_ok=True)
        self.profiles.chmod(0o700)
        self.write_profile(PROFILE, TOKEN_USER, TOKEN_PASSCODE)
        self.start()

    def write_profile(self, name, username, secret, destination=None):
        path = self.profiles / f'{name}.json'
        path.write_text(json.dumps({
            'format': 'portstamp-destination-profile/1',
            'destination': destination or self.destination,
            'username': username,
            'secret': secret,
        }), encoding='utf-8')
        path.chmod(0o600)
        return path

    def start(self, extra_args=None):
        assert self.proc is None or self.proc.poll() is not None
        if extra_args is not None:
            self.extra_args = list(extra_args)
        if self.socket.exists() or self.socket.is_symlink():
            self.socket.unlink()
        args = [
            str(pipeline.BINS / 'portstamp-uploader'),
            '--socket', str(self.socket),
            '--jobd-socket', str(self.jobd_socket),
            '--jobd-uid', str(os.geteuid()),
            '--request-timeout-secs', '120',
            '--state-dir', str(self.state),
            '--chunk-bytes', str(CHUNK_BYTES),
            '--profile-dir', str(self.profiles),
        ] + self.extra_args
        with self.log.open('ab') as log:
            self.proc = subprocess.Popen(args, stdout=log, stderr=log)

        def listening():
            if self.proc.poll() is not None:
                raise AssertionError(self.log.read_text())
            return True if self.socket.exists() else None

        pipeline.poll(listening, timeout=10)

    def restart(self, extra_args=()):
        self.close()
        self.start(extra_args=extra_args)

    def kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        self.proc = None


def start_uploader(root, daemon, registry):
    uploader = Uploader(root, daemon.socket, registry.destination)
    daemon.uploader = uploader
    return uploader


def start(daemon, keys, registry):
    daemon.start('--release-trust', trust(daemon.root, keys, registry.destination),
                 '--uploader-socket', str(daemon.uploader.socket),
                 definitions_age=DEFINITIONS_MAX_AGE)


def trust(root, keys, destination):
    path = release.trust_file(root, keys, destinations=(destination,))
    return str(path)


def authorize(daemon, keys, job, destination, expires_in=3600, profile=PROFILE):
    record = release.capture_or_fail(daemon, job, destination=destination, profile=profile)
    now = int(time.time())
    body = release.decision_body(record, issued=now, expires=now + expires_in)
    release.import_decision(daemon, body, keys.sign(body))
    release.poll_state(daemon, job, {'issued'})
    return record


def deliver(daemon, job, request_id, profile=PROFILE):
    return daemon.call('ReleaseDeliver', job=job, request_id=request_id,
                       profile=profile, reply_timeout=120)


def deliver_retry(daemon, job, request_id, profile=PROFILE, timeout=10):
    deadline = time.monotonic() + timeout
    while True:
        reply = deliver(daemon, job, request_id, profile)
        if 'Error' not in reply:
            return reply
        message = reply['Error'].lower()
        if 'lock' not in message and 'in progress' not in message:
            raise AssertionError(reply)
        if time.monotonic() >= deadline:
            raise AssertionError(reply)
        time.sleep(0.1)


def delivery(daemon, job, wanted, timeout=60):
    def current():
        found = release.status(daemon, job)
        record = (found or {}).get('delivery')
        if record and record['state'] in wanted:
            return found
        return None
    return pipeline.poll(current, timeout=timeout, interval=0.1)


def stored_capability(daemon, request_id):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        return db.execute(
            'SELECT id, expires_unix FROM release_capabilities WHERE request_id = ?',
            (request_id,)).fetchone()


def set_capability_expiry(daemon, request_id, expires):
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute('UPDATE release_capabilities SET expires_unix = ? WHERE request_id = ?',
                   (expires, request_id))


def provenance(daemon):
    """Every durable place a token could have leaked, as bytes."""
    state = daemon.root / 'state'
    ledger = (state / 'ledger.sqlite3').read_bytes()
    receipts = b''.join(path.read_bytes() for path in (state / 'receipts').iterdir())
    return ledger + receipts


def ensure_uploader(daemon):
    uploader = daemon.uploader
    if uploader.proc is None or uploader.proc.poll() is not None:
        uploader.start()
    return uploader


def layer_document(registry, job):
    manifest = registry.manifest(f'job-{job}')
    assert manifest is not None, registry.manifests.keys()
    assert manifest['digest'] == digest(manifest['bytes']), manifest
    return manifest, json.loads(manifest['bytes'])


def prove_mock_strictness(daemon, registry):
    status, headers, _ = raw_request(registry, 'POST', f'/v2/{REPOSITORY}/blobs/uploads/')
    assert status == 202, status
    location = headers['location']
    assert '?session=' in location and '&_state=' in location, location
    stale = location

    status, headers, _ = raw_request(registry, 'GET', location)
    assert status == 204, status
    assert headers['range'] == '0-0', headers
    location = headers['location']
    assert '?session=' in location and '&_state=' in location, location

    status, _, _ = raw_request(
        registry, 'PATCH', stale, b'abc', {'Content-Range': 'bytes 0-2'})
    assert status == 400, status
    status, _, _ = raw_request(
        registry, 'PATCH', location, b'abc', {'Content-Range': 'bytes 0-999'})
    assert status == 416, status
    status, _, _ = raw_request(
        registry, 'PATCH', location.split('?')[0], b'abc',
        {'Content-Range': 'bytes 0-2'})
    assert status == 400, status

    status, headers, _ = raw_request(
        registry, 'PATCH', location, b'abc', {'Content-Range': 'bytes 0-2'})
    assert status == 202, status
    location = headers['location']
    assert '?session=' in location and '&_state=' in location, location

    for span in ('bytes 2-2', 'bytes 4-4'):
        status, _, _ = raw_request(
            registry, 'PATCH', location, b'x', {'Content-Range': span})
        assert status == 416, (span, status)

    target = location + '&digest=' + urllib.parse.quote('sha256:' + '0' * 64, safe='')
    status, _, _ = raw_request(registry, 'PUT', target)
    assert status == 400, status

    target = location + '&digest=' + urllib.parse.quote(digest(b'abc'), safe='')
    status, headers, _ = raw_request(registry, 'PUT', target)
    assert status == 201, status
    assert registry.blob(digest(b'abc')) == b'abc'
    assert registry.committed_ranges[digest(b'abc')] == [(0, 2)]
    assert headers['docker-content-digest'] == digest(b'abc'), headers

    status, headers, body = raw_request(
        registry, 'HEAD', f"/v2/{REPOSITORY}/blobs/{digest(b'abc')}")
    assert status == 200 and body == b'', (status, body)
    assert headers['content-length'] == '3', headers
    assert headers['docker-content-digest'] == digest(b'abc'), headers

    assert registry.stale_state_rejections >= 1, registry.stale_state_rejections
    assert len(registry.violations) >= 3, registry.violations
    print('PASS: the mock refuses missing, overlapping, gapped and oversized ranges and a '
          'wrong whole-blob digest, and commits only the exact bytes', flush=True)


def prove_happy_path(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('oversized.bin', 'empty.txt')['job']
    scanned = daemon.status(job)
    assert scanned['processing'] == 'reported', scanned
    record = authorize(daemon, keys, job, registry.destination)
    request = record['request']
    reply = deliver(daemon, job, request['id'])
    assert 'Error' not in reply, reply
    assert reply['DeliveryStarted']['job'] == job, reply
    issued = delivery(daemon, job, {'delivered'})
    manifest_digest = issued['delivery']['oci_manifest_digest']
    assert re.fullmatch(r'sha256:[0-9a-f]{64}', manifest_digest), issued
    assert issued['state'] == 'issued', issued

    manifest, document = layer_document(registry, job)
    assert manifest['digest'] == manifest_digest, (manifest['digest'], manifest_digest)
    assert document['schemaVersion'] == 2, document
    assert document['mediaType'] == MANIFEST_MEDIA_TYPE, document
    assert document['config']['mediaType'] == RECEIPT_MEDIA_TYPE, document
    annotations = document['annotations']
    assert annotations['org.portstamp.job'] == str(job), annotations
    assert annotations['org.portstamp.request'] == request['job_request'], annotations
    assert annotations['org.portstamp.release'] == request['id'], annotations
    assert annotations['org.portstamp.manifest.sha256'] == request['manifest_sha256'], annotations
    assert annotations['org.portstamp.approver.key.sha256'] == request['approver_key_sha256'], annotations
    assert annotations['org.portstamp.policy.id'] == POLICY, annotations
    assert annotations['org.portstamp.destination'] == registry.destination, annotations

    receipt_bytes = registry.blob(document['config']['digest'])
    assert receipt_bytes is not None, document
    assert digest(receipt_bytes) == document['config']['digest'], document
    assert annotations['org.portstamp.receipt.sha256'] == sha256(receipt_bytes), annotations
    pushed_receipt = json.loads(receipt_bytes)
    assert pushed_receipt['job'] == job, pushed_receipt
    assert pushed_receipt['release']['authorization_id'] == request['id'], pushed_receipt
    assert 'pushed_oci_digest' not in pushed_receipt['release'], pushed_receipt

    originals = {f'original/{index:04}': path.read_bytes()
                 for index, path in enumerate((daemon.intake / 'oversized.bin',
                                               daemon.intake / 'empty.txt'))}
    layers = document['layers']
    assert len(layers) == len(originals), layers
    for layer in layers:
        custody = layer['annotations']['org.portstamp.custody']
        assert custody in originals, layer
        blob = registry.blob(layer['digest'])
        assert blob == originals[custody], layer
        assert layer['size'] == len(blob), layer
        assert layer['mediaType'] == ORIGINAL_MEDIA_TYPE, layer
        assert_contiguous(registry, layer['digest'], layer['size'], CHUNK_BYTES)
    oversized_digest = digest(originals['original/0000'])
    assert len(registry.committed_ranges[oversized_digest]) == 3, \
        registry.committed_ranges[oversized_digest]
    assert registry.committed_ranges[digest(b'')] == []
    assert registry.manifest_puts == 1, registry.manifest_puts

    exported = daemon.export(job)
    evidence = exported['release']
    assert evidence['delivery_state'] == 'delivered', evidence
    assert evidence['pushed_oci_digest'] == manifest_digest, evidence
    assert evidence['delivered_unix'] > 0, evidence
    after = daemon.status(job)
    assert after['processing'] == 'reported' and after['coverage'] == scanned['coverage'], after

    puts = registry.manifest_puts
    again = deliver(daemon, job, request['id'])
    assert 'Error' not in again, again
    time.sleep(0.3)
    assert registry.manifest_puts == puts, registry.manifest_puts
    assert release.status(daemon, job)['delivery']['oci_manifest_digest'] == manifest_digest

    for name in ('uploader.log', 'jobd.log'):
        log = (daemon.root / name).read_bytes()
        assert TOKEN_PASSCODE.encode() not in log, name
        assert TOKEN_USER.encode() not in log, name
    assert TOKEN_PASSCODE.encode() not in provenance(daemon)
    print('PASS: the uploader pushes the bound originals and receipt in bounded chunks, jobd '
          'records the registry-confirmed digest, the receipt exports it, and a resend is '
          'idempotent', flush=True)


def prove_chunk_boundaries(daemon, registry):
    keys = release.Keys(daemon.root)
    boundary = random.Random(2027).randbytes(2 * CHUNK_BYTES)
    (daemon.intake / 'boundary.bin').write_bytes(boundary)
    start(daemon, keys, registry)

    zero = daemon.scan('empty.txt')['job']
    zero_record = authorize(daemon, keys, zero, registry.destination)
    reply = deliver(daemon, zero, zero_record['request']['id'])
    assert 'Error' not in reply, reply
    delivery(daemon, zero, {'delivered'})
    _, zero_document = layer_document(registry, zero)
    zero_layer = zero_document['layers'][0]
    assert zero_layer['size'] == 0, zero_layer
    assert zero_layer['digest'] == digest(b''), zero_layer
    assert registry.blob(zero_layer['digest']) == b'', zero_layer
    assert registry.committed_ranges[zero_layer['digest']] == [], zero_layer

    exact = daemon.scan('boundary.bin')['job']
    exact_record = authorize(daemon, keys, exact, registry.destination)
    reply = deliver(daemon, exact, exact_record['request']['id'])
    assert 'Error' not in reply, reply
    delivery(daemon, exact, {'delivered'})
    _, exact_document = layer_document(registry, exact)
    exact_layer = exact_document['layers'][0]
    assert exact_layer['digest'] == digest(boundary), exact_layer
    assert exact_layer['size'] == len(boundary), exact_layer
    exact_ranges = registry.committed_ranges[exact_layer['digest']]
    assert exact_ranges == [(0, CHUNK_BYTES - 1),
                            (CHUNK_BYTES, 2 * CHUNK_BYTES - 1)], exact_ranges
    assert registry.blob(exact_layer['digest']) == boundary, exact_layer

    short = daemon.scan('oversized.bin')['job']
    short_record = authorize(daemon, keys, short, registry.destination)
    reply = deliver(daemon, short, short_record['request']['id'])
    assert 'Error' not in reply, reply
    delivery(daemon, short, {'delivered'})
    _, short_document = layer_document(registry, short)
    short_layer = short_document['layers'][0]
    original = (daemon.intake / 'oversized.bin').read_bytes()
    assert short_layer['digest'] == digest(original), short_layer
    short_ranges = registry.committed_ranges[short_layer['digest']]
    assert short_ranges == [
        (0, CHUNK_BYTES - 1),
        (CHUNK_BYTES, 2 * CHUNK_BYTES - 1),
        (2 * CHUNK_BYTES, len(original) - 1),
    ], short_ranges
    assert short_ranges[-1][1] - short_ranges[-1][0] + 1 == len(original) % CHUNK_BYTES, \
        (short_ranges, len(original))
    assert registry.blob(short_layer['digest']) == original, short_layer
    assert registry.manifest_puts == 3, registry.manifest_puts
    print('PASS: zero-byte, exact 64 KiB boundary and final short chunks use the expected '
          'number of bounded PATCH ranges and commit the exact bytes', flush=True)


def prove_committed_blob_reuse(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    first = daemon.scan('notes.txt')['job']
    first_record = authorize(daemon, keys, first, registry.destination)
    reply = deliver(daemon, first, first_record['request']['id'])
    assert 'Error' not in reply, reply
    delivery(daemon, first, {'delivered'})
    _, first_document = layer_document(registry, first)
    notes = (daemon.intake / 'notes.txt').read_bytes()
    notes_digest = digest(notes)
    assert first_document['layers'][0]['digest'] == notes_digest, first_document
    first_sessions = list(registry.commit_sessions[notes_digest])
    first_ranges = list(registry.committed_ranges[notes_digest])
    assert first_sessions and first_ranges, registry.commit_sessions

    posts = registry.posts
    second = daemon.scan('notes.txt')['job']
    second_record = authorize(daemon, keys, second, registry.destination)
    reply = deliver(daemon, second, second_record['request']['id'])
    assert 'Error' not in reply, reply
    delivery(daemon, second, {'delivered'})
    _, second_document = layer_document(registry, second)
    assert second_document['layers'][0]['digest'] == notes_digest, second_document
    assert registry.blob(notes_digest) == notes
    assert registry.committed_ranges[notes_digest] == first_ranges, \
        registry.committed_ranges[notes_digest]
    assert registry.commit_sessions[notes_digest] == first_sessions, \
        registry.commit_sessions[notes_digest]
    assert registry.posts == posts + 1, (posts, registry.posts)
    print('PASS: a committed blob is reused by digest and only the new receipt is uploaded',
          flush=True)


def prove_expired_before_delivery(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    set_capability_expiry(daemon, record['request']['id'], int(time.time()) - 1)
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' in reply and 'expired' in reply['Error'], reply
    assert registry.manifest(f'job-{job}') is None
    print('PASS: an expired capability is refused before any handoff', flush=True)


def prove_expired_during_push(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('oversized.bin')['job']
    record = authorize(daemon, keys, job, registry.destination, expires_in=12)
    expires = stored_capability(daemon, record['request']['id'])[1]
    registry.hold_patch_size = CHUNK_BYTES
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    assert registry.patch_held.wait(30), 'the uploader never started a bounded chunk'
    held_session = registry.held_session
    patches = registry.patch_requests
    posts = registry.posts
    while time.time() < expires + 1:
        time.sleep(0.05)
    registry.release_patch.set()
    failed = delivery(daemon, job, {'failed'})
    assert 'expired' in failed['delivery']['detail'], failed
    assert registry.patch_requests == patches, (patches, registry.patch_requests)
    assert registry.posts == posts, (posts, registry.posts)
    assert registry.manifest(f'job-{job}') is None
    assert registry.blob(digest((daemon.intake / 'oversized.bin').read_bytes())) is None
    assert registry.uploads[held_session]['data'], registry.uploads[held_session]
    print('PASS: a capability that expires while a PATCH is held refuses the next request and '
          'records the failed delivery', flush=True)


def prove_dropped_patch_ack(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('oversized.bin')['job']
    record = authorize(daemon, keys, job, registry.destination)
    registry.drop_patch_size = CHUNK_BYTES
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    assert registry.patch_dropped.wait(30), 'the uploader never sent a full chunk'
    dropped_session = registry.dropped_session
    state = delivery(daemon, job, {'delivered', 'failed'})
    if state['delivery']['state'] == 'failed':
        ensure_uploader(daemon)
        reply = deliver_retry(daemon, job, record['request']['id'])
        assert 'Error' not in reply, reply
        state = delivery(daemon, job, {'delivered'})
    assert state['delivery']['state'] == 'delivered', state
    original = (daemon.intake / 'oversized.bin').read_bytes()
    layer_digest = digest(original)
    assert registry.get_statuses >= 1, registry.get_statuses
    assert registry.stale_state_gets >= 1, registry.stale_state_gets
    assert registry.commit_sessions[layer_digest] == [dropped_session], \
        (registry.commit_sessions[layer_digest], dropped_session)
    assert registry.blob(layer_digest) == original
    assert_contiguous(registry, layer_digest, len(original), CHUNK_BYTES)
    assert registry.committed_ranges[layer_digest] == [
        (0, CHUNK_BYTES - 1),
        (CHUNK_BYTES, 2 * CHUNK_BYTES - 1),
        (2 * CHUNK_BYTES, len(original) - 1),
    ], registry.committed_ranges[layer_digest]
    print('PASS: after a dropped PATCH acknowledgement the uploader asks for the confirmed '
          'range, keeps the same session and sends only the remaining bytes', flush=True)


def prove_uploader_crash_resume(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('oversized.bin')['job']
    record = authorize(daemon, keys, job, registry.destination)
    registry.hold_patch_size = CHUNK_BYTES
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    assert registry.patch_held.wait(30), 'the uploader never started a bounded chunk'
    held_session = registry.held_session
    daemon.uploader.kill()
    registry.release_patch.set()
    assert registry.patch_released.wait(5), 'the held PATCH never finished'
    failed = delivery(daemon, job, {'failed'})
    assert 'delivery' in failed, failed
    daemon.uploader.start()
    reply = deliver_retry(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    delivered = delivery(daemon, job, {'delivered'})
    assert delivered['delivery']['state'] == 'delivered', delivered
    original = (daemon.intake / 'oversized.bin').read_bytes()
    layer_digest = digest(original)
    assert registry.get_statuses >= 1, registry.get_statuses
    assert registry.commit_sessions[layer_digest] == [held_session], \
        (registry.commit_sessions[layer_digest], held_session)
    assert registry.blob(layer_digest) == original
    assert_contiguous(registry, layer_digest, len(original), CHUNK_BYTES)
    print('PASS: jobd marks the disconnected delivery failed and the restarted uploader '
          'resumes the same registry session from its checkpoint', flush=True)


def prove_jobd_restart_resume(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('oversized.bin')['job']
    record = authorize(daemon, keys, job, registry.destination)
    registry.hold_patch_size = CHUNK_BYTES
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    assert registry.patch_held.wait(30), 'the uploader never started a bounded chunk'
    held_session = registry.held_session
    daemon.close(kill=True)
    daemon.uploader.kill()
    registry.release_patch.set()
    assert registry.patch_released.wait(5), 'the held PATCH never finished'
    start(daemon, keys, registry)
    failed = delivery(daemon, job, {'failed'})
    assert 'delivery' in failed, failed
    daemon.uploader.start()
    reply = deliver_retry(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    delivered = delivery(daemon, job, {'delivered'})
    assert delivered['delivery']['state'] == 'delivered', delivered
    original = (daemon.intake / 'oversized.bin').read_bytes()
    layer_digest = digest(original)
    assert registry.get_statuses >= 1, registry.get_statuses
    assert registry.commit_sessions[layer_digest] == [held_session], \
        (registry.commit_sessions[layer_digest], held_session)
    assert registry.blob(layer_digest) == original
    assert_contiguous(registry, layer_digest, len(original), CHUNK_BYTES)
    print('PASS: a jobd restart marks the interrupted delivery failed and a restarted '
          'uploader resumes the session without resending accepted bytes', flush=True)


def prove_manifest_ack_lost(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    registry.drop_manifest_ack = True
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    assert registry.manifest_dropped.wait(30), 'the uploader never committed the manifest'
    delivered = delivery(daemon, job, {'delivered'})
    manifest_digest = delivered['delivery']['oci_manifest_digest']
    manifest = registry.manifest(f'job-{job}')
    assert manifest is not None, registry.manifests.keys()
    assert manifest['digest'] == digest(manifest['bytes']), manifest
    assert manifest['digest'] == manifest_digest, (manifest['digest'], manifest_digest)
    assert registry.manifest_puts == 1, registry.manifest_puts
    assert registry.manifest_gets >= 1, registry.manifest_gets
    status, headers, payload = raw_request(
        registry, 'HEAD', f'/v2/{REPOSITORY}/manifests/{manifest_digest}')
    assert status == 200, status
    assert headers['docker-content-digest'] == manifest_digest, headers
    assert headers['content-length'] == str(len(manifest['bytes'])), headers
    assert payload == b'', payload
    assert registry.blob(digest((daemon.intake / 'notes.txt').read_bytes())) is not None
    print('PASS: a lost manifest acknowledgement is reconciled by fetching the committed '
          'digest, with no duplicate PUT', flush=True)


def prove_manifest_durable_retry(daemon, registry):
    """A failed commit is retried from durable state after the receipt is re-rendered."""
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    registry.fail_manifest = True
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    delivery(daemon, job, {'failed'})
    attempts = list(registry.manifest_attempts)
    assert attempts, 'the first attempt never sent the manifest'
    first = attempts[0]
    assert all(attempt['bytes'] == first['bytes'] for attempt in attempts), attempts
    assert registry.manifest_puts == 0, registry.manifest_puts
    assert registry.manifest(f'job-{job}') is None

    # The next jobd attempt renders a fresh receipt. Its timestamp has one-second granularity, so
    # cross a second boundary to make a naive rebuild differ.
    daemon.uploader.kill()
    time.sleep(1.1)
    registry.fail_manifest = False
    ensure_uploader(daemon)
    reply = deliver_retry(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    delivered = delivery(daemon, job, {'delivered'})
    stored = registry.manifest(f'job-{job}')
    assert stored is not None, registry.manifests.keys()
    assert stored['bytes'] == first['bytes'], 'the retry committed a different manifest'
    assert stored['digest'] == first['digest'], (stored['digest'], first['digest'])
    assert delivered['delivery']['oci_manifest_digest'] == first['digest'], delivered
    assert registry.manifest_puts == 1, registry.manifest_puts
    assert all(attempt['bytes'] == first['bytes']
               for attempt in registry.manifest_attempts), registry.manifest_attempts
    print('PASS: a failed manifest commit is retried byte-for-byte from durable state '
          f'({first["digest"]}) after the receipt changed', flush=True)


def prove_impossible_range(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('oversized.bin')['job']
    record = authorize(daemon, keys, job, registry.destination)
    registry.drop_patch_size = CHUNK_BYTES
    registry.lying_range_after_drop = True
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    assert registry.patch_dropped.wait(30), 'the uploader never sent a full chunk'
    state = delivery(daemon, job, {'delivered', 'failed'})
    assert state['delivery']['state'] == 'failed', state
    if registry.get_statuses == 0:
        ensure_uploader(daemon)
        reply = deliver_retry(daemon, job, record['request']['id'])
        assert 'Error' not in reply, reply
        state = delivery(daemon, job, {'delivered', 'failed'})
        assert state['delivery']['state'] == 'failed', state
    assert registry.get_statuses >= 1, registry.get_statuses
    assert registry.stale_state_gets >= 1, registry.stale_state_gets
    assert registry.manifest(f'job-{job}') is None
    original = (daemon.intake / 'oversized.bin').read_bytes()
    assert registry.blob(digest(original)) is None
    assert registry.commit_sessions.get(digest(original)) is None
    print('PASS: an impossible confirmed range from the registry fails closed and nothing is '
          'committed', flush=True)


def prove_custody_drift(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    original = daemon.root / 'state' / 'jobs' / str(job) / 'original' / '0000'
    data = bytearray(original.read_bytes())
    data[0] ^= 0xFF
    original.write_bytes(bytes(data))
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    failed = delivery(daemon, job, {'failed'})
    assert 'digest' in failed['delivery']['detail'] or 'match' in failed['delivery']['detail'], \
        failed
    assert registry.manifest(f'job-{job}') is None
    print('PASS: an original that changed after issuance is refused before any manifest', flush=True)


def prove_registry_digest_mismatch(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    source = (daemon.intake / 'notes.txt').read_bytes()
    registry.wrong_digest = 'sha256:' + '0' * 64
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    failed = delivery(daemon, job, {'failed'})
    assert 'different blob digest' in failed['delivery']['detail'], failed
    assert registry.manifest(f'job-{job}') is None
    assert sha256(source) != '0' * 64
    print('PASS: a registry that returns a different blob digest is refused', flush=True)


def prove_bad_token(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)

    # A profile whose stored credential the registry refuses is a failed preflight.
    uploader = daemon.uploader
    profile_path = uploader.write_profile('bad-oci', 'wrong-user', 'wrong-passcode-fixture')
    assert profile_path.stat().st_mode & 0o777 == 0o600, oct(profile_path.stat().st_mode)
    uploader.restart()
    refused = release.capture(daemon, job, destination=registry.destination, profile='bad-oci')
    assert 'Error' in refused and 'preflight refused' in refused['Error'], refused
    print('PASS: a wrong profile credential is refused at preflight', flush=True)

    # Delivery uses the profile the request was preflighted under; another name is refused.
    reply = deliver(daemon, job, record['request']['id'], profile='bad-oci')
    assert 'Error' in reply and 'profile' in reply['Error'], reply
    assert registry.manifest(f'job-{job}') is None
    print('PASS: a delivery naming another profile is refused', flush=True)

    # The endpoint refusing the profile's valid credential after the preflight still fails the
    # delivery closed, and neither fixture secret reaches a detail, a log or the ledger.
    registry.token_basic_ok = False
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    failed = delivery(daemon, job, {'failed'})
    assert 'status 401' in failed['delivery']['detail'], failed
    assert 'wrong-passcode-fixture' not in failed['delivery']['detail'], failed
    assert registry.manifest(f'job-{job}') is None
    for name in ('uploader.log', 'jobd.log'):
        assert b'wrong-passcode-fixture' not in (daemon.root / name).read_bytes(), name
        assert TOKEN_PASSCODE.encode() not in (daemon.root / name).read_bytes(), name
    assert TOKEN_PASSCODE.encode() not in provenance(daemon)
    print('PASS: a credential refused at delivery fails closed without leaking into a detail, '
          'log or ledger', flush=True)


def prove_preflight_read_only(daemon, registry):
    """Preflight authenticates and HEADs a manifest; it never PUTs, POSTs or uploads a blob."""
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    before = len(registry.requests)
    record = authorize(daemon, keys, job, registry.destination)
    preflight = record['request']['preflight']
    assert preflight['verdict'] == 'pass' and preflight['scheme'] == 'oci', preflight
    assert preflight['profile'] == PROFILE and preflight['destination'] == registry.destination, \
        preflight
    during = registry.requests[before:]
    assert during, during
    assert all(method in ('GET', 'HEAD') for method, _ in during), during
    assert any(method == 'HEAD' and '/manifests/portstamp-preflight' in path
               for method, path in during), during
    # Neither daemon argument carries a destination credential; the request carries the profile
    # name, and the ledger records the profile name without the secret.
    for pid in (daemon.proc.pid, daemon.uploader.proc.pid):
        cmdline = Path(f'/proc/{pid}/cmdline').read_bytes()
        assert TOKEN_PASSCODE.encode() not in cmdline, pid
        assert b'wrong-passcode-fixture' not in cmdline, pid
    assert TOKEN_PASSCODE.encode() not in provenance(daemon)
    log_bytes = (daemon.root / 'jobd.log').read_bytes() + (daemon.root / 'uploader.log').read_bytes()
    assert TOKEN_PASSCODE.encode() not in log_bytes, log_bytes
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        rows = db.execute(
            'SELECT nonce, profile, destination, verdict FROM release_preflights').fetchall()
    assert rows and rows[0][1] == PROFILE and rows[0][2] == registry.destination, rows
    assert rows[0][3] == 'pass', rows
    print('PASS: the OCI preflight authenticates and HEADs a manifest with no write request, '
          'and the credential is absent from process arguments, the ledger and the logs',
          flush=True)

    # A profile whose stored credential the registry refuses fails the preflight, records the
    # refused attempt, and captures no request.
    uploader = daemon.uploader
    uploader.write_profile('bad-oci', 'wrong-user', 'wrong-passcode-fixture')
    uploader.restart()
    before = len(registry.requests)
    reply = release.capture(daemon, job, destination=registry.destination, profile='bad-oci')
    assert 'Error' in reply and 'preflight refused' in reply['Error'], reply
    refused = registry.requests[before:]
    assert all(method in ('GET', 'HEAD') for method, _ in refused), refused
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        rows = db.execute(
            'SELECT verdict, profile, request_id FROM release_preflights').fetchall()
    assert rows and rows[-1] == ('refused', 'bad-oci', None), rows
    assert b'wrong-passcode-fixture' not in provenance(daemon)
    log = (daemon.root / 'jobd.log').read_bytes() + (daemon.root / 'uploader.log').read_bytes()
    assert b'wrong-passcode-fixture' not in log, log
    print('PASS: a refused credential fails the preflight, records a refused attempt, and the '
          'profile secret never reaches a log or the ledger', flush=True)


def prove_repository_bearer_challenge(daemon, registry):
    """`/v2/` answers 200; the protected repository is what asks for a token."""
    keys = release.Keys(daemon.root)
    registry.v2_auth = 'anonymous'
    # A challenge cannot choose the scope this client asks for.
    registry.challenge_scope = 'repository:somewhere-else:pull,push'
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    delivered = delivery(daemon, job, {'delivered'})
    assert delivered['delivery']['oci_manifest_digest'], delivered
    assert registry.v2_requests >= 1, registry.v2_requests
    assert registry.token_requests >= 1, registry.token_requests
    assert registry.token_scope == registry.required_scope, registry.token_scope
    assert registry.bearer_uses >= 1, registry.bearer_uses
    assert registry.manifest(f'job-{job}') is not None
    print('PASS: a repository Bearer challenge is answered from the request that raised it, '
          'even after /v2/ answered 200, and the challenge scope is not adopted', flush=True)


def prove_repository_basic_challenge(daemon, registry):
    """`/v2/` answers 200; the protected repository accepts generic Basic."""
    keys = release.Keys(daemon.root)
    registry.v2_auth = 'anonymous'
    registry.protected_auth = 'basic'
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    delivered = delivery(daemon, job, {'delivered'})
    assert delivered['delivery']['oci_manifest_digest'], delivered
    assert registry.basic_requests >= 2, registry.basic_requests
    assert registry.token_requests == 0, registry.token_requests
    assert registry.manifest(f'job-{job}') is not None
    print('PASS: a Basic challenge on a protected repository is retried with Basic after a '
          '200 from /v2/', flush=True)


def prove_bearer_renewal(daemon, registry):
    keys = release.Keys(daemon.root)
    registry.v2_auth = 'anonymous'
    registry.rotate_tokens = True
    # HEAD and POST consume the first token, so the PATCH that carries payload is refused and
    # retried after renewal. The retry must rebuild the bounded reader, not skip or duplicate.
    registry.bearer_expires_after = 2
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    record = authorize(daemon, keys, job, registry.destination)
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    delivered = delivery(daemon, job, {'delivered'})
    assert delivered['delivery']['oci_manifest_digest'], delivered
    assert registry.token_requests >= 2, registry.token_requests
    assert registry.token_serial >= 2, registry.token_serial
    assert registry.auth_refusals >= 2, registry.auth_refusals
    assert registry.token_scope == registry.required_scope, registry.token_scope
    # One accepted PATCH for the original and one for the receipt. The refused attempts were
    # rejected before they could append bytes.
    assert registry.patch_requests == 2, registry.patch_requests
    _, document = layer_document(registry, job)
    layer = document['layers'][0]
    notes = (daemon.intake / 'notes.txt').read_bytes()
    assert layer['digest'] == digest(notes), layer
    assert registry.blob(layer['digest']) == notes, layer
    assert_contiguous(registry, layer['digest'], len(notes), CHUNK_BYTES)
    print('PASS: an expired bearer token is renewed, the refused PATCH is retried without '
          'duplicating bytes, and the token keeps the same bound scope', flush=True)


def prove_untrusted_token_issuer(daemon, registry):
    issuer = MockRegistry()
    try:
        keys = release.Keys(daemon.root)
        registry.v2_auth = 'anonymous'
        registry.realm_override = f'http://127.0.0.1:{issuer.port}/token'
        start(daemon, keys, registry)
        job = daemon.scan('notes.txt')['job']
        reply = release.capture(daemon, job, destination=registry.destination, profile=PROFILE)
        assert 'Error' in reply and 'approved token issuer' in reply['Error'], reply
        assert TOKEN_PASSCODE not in reply['Error'], reply
        assert issuer.requests == [], issuer.requests
        assert issuer.token_requests == 0, issuer.token_requests
        assert registry.manifest(f'job-{job}') is None
        for name in ('uploader.log', 'jobd.log'):
            assert TOKEN_PASSCODE.encode() not in (daemon.root / name).read_bytes(), name
        print('PASS: a Bearer realm on an unapproved origin is refused at preflight before any '
              'Basic credential is sent to it', flush=True)
    finally:
        issuer.close()


def prove_allowlisted_token_issuer(daemon, registry):
    issuer = MockRegistry()
    try:
        keys = release.Keys(daemon.root)
        registry.v2_auth = 'anonymous'
        registry.realm_override = f'http://127.0.0.1:{issuer.port}/token'
        daemon.uploader.restart(
            ['--token-issuer', f'http://127.0.0.1:{issuer.port}'])
        start(daemon, keys, registry)
        job = daemon.scan('notes.txt')['job']
        record = authorize(daemon, keys, job, registry.destination)
        reply = deliver(daemon, job, record['request']['id'])
        assert 'Error' not in reply, reply
        delivered = delivery(daemon, job, {'delivered'})
        assert delivered['delivery']['oci_manifest_digest'], delivered
        assert registry.token_requests == 0, registry.token_requests
        assert issuer.token_requests >= 1, issuer.token_requests
        assert all(path.startswith('/token?') for _, path in issuer.requests), issuer.requests
        assert registry.manifest(f'job-{job}') is not None
        print('PASS: a token issuer named by --token-issuer is used, and only that issuer is '
              'asked for a token', flush=True)
    finally:
        issuer.close()


def prove_token_refusal(daemon, registry):
    keys = release.Keys(daemon.root)
    registry.v2_auth = 'anonymous'
    registry.token_basic_ok = False
    start(daemon, keys, registry)
    job = daemon.scan('notes.txt')['job']
    reply = release.capture(daemon, job, destination=registry.destination, profile=PROFILE)
    assert 'Error' in reply and 'status 401' in reply['Error'], reply
    assert TOKEN_PASSCODE not in reply['Error'], reply
    assert registry.token_requests >= 1, registry.token_requests
    assert registry.manifest(f'job-{job}') is None
    assert registry.blob(digest(b'')) is None
    for name in ('uploader.log', 'jobd.log'):
        assert TOKEN_PASSCODE.encode() not in (daemon.root / name).read_bytes(), name
    print('PASS: a token endpoint that refuses the configured credentials refuses the preflight '
          'with no manifest, no blob and no credential in a log', flush=True)


def prove_flat_delivery_cleanup(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('nested.zip')['job']
    assert daemon.status(job)['processing'] == 'reported'
    before = daemon.export(job)
    assert before['derived']['status'] == 'verified', before['derived']
    before_files = before['derived']['files']
    before_objects = before['objects']
    assert before_files and any(len(row['ancestry']) > 1 for row in before_objects), before
    job_dir = daemon.root / 'state' / 'jobs' / str(job)
    assert any(path.is_file() for path in (job_dir / 'output').rglob('*'))
    record = authorize(daemon, keys, job, registry.destination)
    request_id = record['request']['id']
    reply = deliver(daemon, job, request_id)
    assert 'Error' not in reply, reply
    delivery(daemon, job, {'delivered'})

    def cleaned():
        with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
            row = db.execute(
                'SELECT job, run, request_id, files, bytes, manifest_sha256, detail, deleted_unix '
                'FROM derived_cleanups WHERE job = ?', (job,)).fetchone()
        if row is not None and not any(path.is_file() for path in (job_dir / 'output').rglob('*')):
            return row
        return None

    row = pipeline.poll(cleaned, timeout=30, interval=0.05)
    assert row[0] == job and row[1] is None and row[2] == request_id, row
    assert row[3] == len(before_files), row
    assert row[4] == sum(item['bytes'] for item in before_files), row
    frozen = job_dir / 'frozen.json'
    assert frozen.is_file() and row[5] == sha256(frozen.read_bytes()), row
    assert row[7] > 0 and 'deleted after recorded delivery receipt' in row[6], row
    assert len(list((job_dir / 'original').iterdir())) == 1
    after = daemon.export(job)
    assert after['derived']['status'] == 'deleted_after_delivery', after['derived']
    assert after['derived']['files'] == before_files, after['derived']
    assert after['derived']['manifest_sha256'] == row[5], after['derived']
    assert after['derived']['deleted_unix'] == row[7], after['derived']
    assert after['objects'] == before_objects and after['originals'] == before['originals']
    print('PASS: a delivered flat job deletes its expanded output tree with the deletion recorded '
          'in ledger and receipt and hashes/ancestry retained', flush=True)


def prove_root_run_delivery_cleanup(daemon, registry):
    keys = release.Keys(daemon.root)
    pipeline.replace_intake(daemon, {
        'alpha': [('note.txt', b'alpha child\n')],
        'beta': [('other.txt', b'beta child\n')],
    })
    pipeline.write_zip(daemon.intake / 'alpha' / 'nested.zip',
                       [('inside.txt', b'derived child\n')])
    pipeline.write_zip(daemon.intake / 'beta' / 'archive.zip',
                       [('beta-inside.txt', b'beta derived\n')])
    daemon.start('--release-trust', trust(daemon.root, keys, registry.destination),
                 '--uploader-socket', str(daemon.uploader.socket),
                 '--intake-mode', 'root-folders', definitions_age=DEFINITIONS_MAX_AGE)
    entries = daemon.call('Intake', offset=0)['Intake']['entries']
    assert [entry['name'] for entry in entries] == ['alpha', 'beta'], entries
    reply = daemon.call('Start', selected=[entry['token'] for entry in entries])
    assert 'Accepted' in reply, reply
    first = reply['Accepted']['job']
    assert daemon.finish(first)['processing'] == 'reported'
    before = daemon.export(first)
    assert before['derived']['status'] == 'verified', before['derived']
    before_files = before['derived']['files']
    before_objects = before['objects']
    assert before_files, before['derived']
    assert any(len(row['ancestry']) > 1 for row in before_objects), before_objects
    state = daemon.root / 'state' / 'jobs'
    output_dir = state / str(first) / 'output'
    original_dir = state / str(first) / 'original'
    assert any(path.is_file() for path in output_dir.rglob('*')), 'no derived tree to delete'

    record = authorize(daemon, keys, first, registry.destination)
    request_id = record['request']['id']
    reply = deliver(daemon, first, request_id)
    assert 'Error' not in reply, reply
    issued = delivery(daemon, first, {'delivered'})
    manifest_digest = issued['delivery']['oci_manifest_digest']
    assert re.fullmatch(r'sha256:[0-9a-f]{64}', manifest_digest), issued

    def advanced():
        daemon.status(first)
        with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
            rows = db.execute(
                'SELECT run, seq, folder, job, outcome, detail FROM root_children '
                'ORDER BY run, seq').fetchall()
        if len(rows) == 2 and rows[0][4] == 'delivered' and rows[1][3] is not None:
            return rows
        return None

    rows = pipeline.poll(advanced, timeout=30, interval=0.05)
    assert rows[0][2] == 'alpha' and rows[0][3] == first, rows
    assert rows[1][2] == 'beta' and rows[1][4] == 'active', rows
    second = rows[1][3]
    assert second != first

    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        cleanup = db.execute(
            'SELECT job, run, request_id, files, bytes, manifest_sha256, detail, deleted_unix '
            'FROM derived_cleanups WHERE job = ?', (first,)).fetchone()
        cleanup_count = db.execute('SELECT COUNT(*) FROM derived_cleanups').fetchone()[0]
    assert cleanup is not None and cleanup_count == 1, cleanup
    assert cleanup[0] == first and cleanup[1] == rows[0][0], cleanup
    assert cleanup[2] == request_id, cleanup
    assert cleanup[3] == len(before_files), cleanup
    assert cleanup[4] == sum(item['bytes'] for item in before_files), cleanup
    frozen = state / str(first) / 'frozen.json'
    assert frozen.is_file()
    assert cleanup[5] == sha256(frozen.read_bytes()), (cleanup[5], sha256(frozen.read_bytes()))
    assert cleanup[7] > 0 and 'deleted after recorded delivery receipt' in cleanup[6], cleanup

    assert not any(path.is_file() for path in output_dir.rglob('*'))
    assert len(list(original_dir.iterdir())) == 2
    after = daemon.export(first)
    assert after['derived']['status'] == 'deleted_after_delivery', after['derived']
    assert after['derived']['files'] == before_files, after['derived']
    assert after['derived']['manifest_sha256'] == cleanup[5], after['derived']
    assert after['derived']['deleted_unix'] == cleanup[7], after['derived']
    assert after['objects'] == before_objects
    assert after['originals'] == before['originals']
    assert after['release']['delivery_state'] == 'delivered'
    assert after['release']['pushed_oci_digest'] == manifest_digest

    assert daemon.finish(second)['processing'] == 'reported'
    assert any(path.is_file() for path in (state / str(second) / 'output').rglob('*')), \
        'the next child\'s derived tree was deleted without delivery'
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        still_one = db.execute('SELECT COUNT(*) FROM derived_cleanups').fetchone()[0]
        undelivered = db.execute(
            'SELECT COUNT(*) FROM derived_cleanups WHERE job = ?', (second,)).fetchone()[0]
    assert still_one == 1 and undelivered == 0, (still_one, undelivered)
    print('PASS: a delivered root child deletes only its own expanded output tree, records the '
          'deletion in ledger and receipt with hashes/ancestry retained, keeps originals, and '
          'advances the root run to the next child', flush=True)


def prove_late_delivery_result_after_expiry_keeps_output(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('nested.zip')['job']
    before = daemon.export(job)
    assert before['derived']['status'] == 'verified', before['derived']
    before_files = before['derived']['files']
    assert before_files, before['derived']
    job_dir = daemon.root / 'state' / 'jobs' / str(job)
    output_dir = job_dir / 'output'
    assert any(path.is_file() for path in output_dir.rglob('*'))
    record = authorize(daemon, keys, job, registry.destination, expires_in=12)
    expires = stored_capability(daemon, record['request']['id'])[1]
    registry.hold_manifest_get = True
    reply = deliver(daemon, job, record['request']['id'])
    assert 'Error' not in reply, reply
    assert registry.manifest_get_held.wait(30), \
        'the uploader never reached the final manifest confirmation'
    while time.time() < expires + 1:
        time.sleep(0.05)
    registry.release_manifest_get.set()
    failed = delivery(daemon, job, {'failed'}, timeout=60)
    assert failed['delivery']['state'] == 'failed', failed
    assert 'expired' in failed['delivery']['detail'], failed
    assert failed['delivery'].get('oci_manifest_digest') is None, failed['delivery']
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        stored = db.execute(
            'SELECT state, oci_manifest_digest FROM release_deliveries WHERE request_id = ?',
            (record['request']['id'],)).fetchone()
    assert stored == ('failed', None), stored

    def checkpoint_acknowledged():
        state_dir = daemon.root / 'private-state'
        remaining = [path for path in state_dir.rglob('*')
                     if path.is_file() and path.name == 'manifest']
        return True if not remaining else None

    pipeline.poll(checkpoint_acknowledged, timeout=10, interval=0.05)
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        cleanup = db.execute(
            'SELECT COUNT(*) FROM derived_cleanups WHERE job = ?', (job,)).fetchone()[0]
        obligation = db.execute(
            'SELECT COUNT(*) FROM derived_cleanup_obligations WHERE job = ?', (job,)).fetchone()[0]
    assert cleanup == 0 and obligation == 0, (cleanup, obligation)
    assert any(path.is_file() for path in output_dir.rglob('*')), \
        'late success deleted the output tree without a committed delivery'
    after = daemon.export(job)
    assert after['derived']['status'] == 'verified', after['derived']
    assert after['derived']['files'] == before_files, after['derived']
    assert after['objects'] == before['objects'] and after['originals'] == before['originals']
    assert registry.manifest(f'job-{job}') is not None
    print('PASS: a Delivered result arriving after capability expiry is durably recorded as '
          'Failed with no digest, the uploader receives the acknowledgement, and the expanded '
          'output tree and receipt stay intact with no cleanup record', flush=True)


def copy_tree_files(directory):
    return {
        str(path.relative_to(directory)): path.read_bytes()
        for path in directory.rglob('*') if path.is_file()
    }


def restore_tree_files(directory, files):
    for relative, data in files.items():
        target = directory / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def run_cleanup_cli(daemon, apply):
    args = [str(pipeline.BINS / 'portstamp-cleanup'), '--socket', str(daemon.socket)]
    if apply:
        args.append('--apply')
    done = subprocess.run(args, capture_output=True, text=True, timeout=60)
    try:
        report = json.loads(done.stdout)
    except ValueError as error:
        raise AssertionError((done.returncode, done.stdout, done.stderr)) from error
    return done.returncode, report, done.stderr


def prove_explicit_cleanup_of_pre_upgrade_delivery(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    job = daemon.scan('nested.zip')['job']
    before = daemon.export(job)
    assert before['derived']['status'] == 'verified', before['derived']
    before_files = before['derived']['files']
    job_dir = daemon.root / 'state' / 'jobs' / str(job)
    output_dir = job_dir / 'output'
    snapshot = copy_tree_files(output_dir)
    assert snapshot, 'no derived output tree to preserve'
    record = authorize(daemon, keys, job, registry.destination)
    request_id = record['request']['id']
    reply = deliver(daemon, job, request_id)
    assert 'Error' not in reply, reply
    delivery(daemon, job, {'delivered'})

    def auto_cleaned():
        with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
            row = db.execute(
                'SELECT job FROM derived_cleanups WHERE job = ?', (job,)).fetchone()
        return True if row is not None else None

    pipeline.poll(auto_cleaned, timeout=30, interval=0.05)
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        db.execute('DELETE FROM derived_cleanups WHERE job = ?', (job,))
        db.execute('DELETE FROM derived_cleanup_obligations WHERE job = ?', (job,))
        db.execute('DELETE FROM derived_cleanup_failures WHERE job = ?', (job,))
    restore_tree_files(output_dir, snapshot)

    daemon.close()
    start(daemon, keys, registry)
    daemon.status(job)
    assert copy_tree_files(output_dir) == snapshot, \
        'startup/reap cleaned a pre-upgrade delivered output tree'
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        assert db.execute(
            'SELECT COUNT(*) FROM derived_cleanups WHERE job = ?', (job,)).fetchone()[0] == 0

    code, report, error = run_cleanup_cli(daemon, False)
    assert code == 0, (code, report, error)
    assert report['apply'] is False and report['cleaned'] == [], report
    assert report['failures'] == [], report
    assert len(report['candidates']) == 1, report
    candidate = report['candidates'][0]
    assert candidate['job'] == job and candidate.get('run') is None, candidate
    assert candidate['request_id'] == request_id, candidate
    assert candidate['output'] == str(output_dir), candidate
    assert candidate['files'] == len(before_files), candidate
    assert candidate['bytes'] == sum(item['bytes'] for item in before_files), candidate
    assert candidate['manifest_sha256'] == sha256((job_dir / 'frozen.json').read_bytes()), candidate
    assert copy_tree_files(output_dir) == snapshot, 'dry run deleted output'

    code, report, error = run_cleanup_cli(daemon, True)
    assert code == 0, (code, report, error)
    assert report['apply'] is True, report
    assert [item['job'] for item in report['cleaned']] == [job], report
    assert report['failures'] == [], report
    assert not any(path.is_file() for path in output_dir.rglob('*'))
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        row = db.execute(
            'SELECT job, run, request_id, files, bytes, manifest_sha256, deleted_unix '
            'FROM derived_cleanups WHERE job = ?', (job,)).fetchone()
    assert row is not None and row[0] == job and row[1] is None and row[2] == request_id, row
    assert row[5] == candidate['manifest_sha256'], row
    assert (job_dir / 'frozen.json').is_file()
    assert len(list((job_dir / 'original').iterdir())) == 1
    after = daemon.export(job)
    assert after['derived']['status'] == 'deleted_after_delivery', after['derived']
    assert after['derived']['files'] == before_files, after['derived']
    assert after['objects'] == before['objects'] and after['originals'] == before['originals']
    assert after['release']['delivery_state'] == 'delivered'
    code, report, error = run_cleanup_cli(daemon, False)
    assert code == 0 and report['candidates'] == [], (code, report, error)
    print('PASS: startup and reap leave a pre-upgrade delivered output tree intact; the explicit '
          'dry run reports the job, tree and bytes without deleting, and --apply deletes only '
          'the output while originals, frozen manifest, ledger rows and receipt survive',
          flush=True)


def prove_cleanup_failure_does_not_stop_later_jobs(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    jobs = []
    for _ in range(2):
        job = daemon.scan('nested.zip')['job']
        before = daemon.export(job)
        assert before['derived']['status'] == 'verified' and before['derived']['files'], before
        job_dir = daemon.root / 'state' / 'jobs' / str(job)
        output_dir = job_dir / 'output'
        snapshot = copy_tree_files(output_dir)
        record = authorize(daemon, keys, job, registry.destination)
        reply = deliver(daemon, job, record['request']['id'])
        assert 'Error' not in reply, reply
        delivery(daemon, job, {'delivered'})

        def cleaned(target=job):
            with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
                row = db.execute(
                    'SELECT job FROM derived_cleanups WHERE job = ?', (target,)).fetchone()
            return True if row is not None else None

        pipeline.poll(cleaned, timeout=30, interval=0.05)
        jobs.append((job, output_dir, snapshot, before, record))
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        for job, *_ in jobs:
            db.execute('DELETE FROM derived_cleanups WHERE job = ?', (job,))
    for _, output_dir, snapshot, _, _ in jobs:
        restore_tree_files(output_dir, snapshot)
    first, first_output, _, first_before, _ = jobs[0]
    second, second_output, _, _, _ = jobs[1]
    blocked = first_output / 'blocked'
    blocked.mkdir()
    (blocked / 'keep.bin').write_bytes(b'blocked cleanup')
    os.chmod(blocked, 0o500)
    try:
        daemon.close()
        start(daemon, keys, registry)
        daemon.status(first)

        def first_failed_second_cleaned():
            with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
                failure = db.execute(
                    'SELECT detail, attempts FROM derived_cleanup_failures WHERE job = ?',
                    (first,)).fetchone()
                second_row = db.execute(
                    'SELECT job FROM derived_cleanups WHERE job = ?', (second,)).fetchone()
            if failure is not None and second_row is not None:
                return failure
            return None

        failure = pipeline.poll(first_failed_second_cleaned, timeout=10, interval=0.05)
        assert failure[0], failure
        assert failure[1] >= 1, failure
        with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
            first_row = db.execute(
                'SELECT job FROM derived_cleanups WHERE job = ?', (first,)).fetchone()
        assert first_row is None, first_row
        assert (blocked / 'keep.bin').is_file()
        assert not any(path.is_file() for path in second_output.rglob('*'))
        code, report, error = run_cleanup_cli(daemon, False)
        assert code == 0 and report['failures'], (code, report, error)
        assert report['failures'][0]['job'] == first, report
    finally:
        os.chmod(blocked, 0o700)

    def first_cleaned():
        daemon.status(first)
        with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
            row = db.execute(
                'SELECT job FROM derived_cleanups WHERE job = ?', (first,)).fetchone()
            failure = db.execute(
                'SELECT COUNT(*) FROM derived_cleanup_failures WHERE job = ?',
                (first,)).fetchone()[0]
        return True if row is not None and failure == 0 else None

    pipeline.poll(first_cleaned, timeout=10, interval=0.05)
    assert not any(path.is_file() for path in first_output.rglob('*'))
    after = daemon.export(first)
    assert after['derived']['status'] == 'deleted_after_delivery', after['derived']
    assert after['derived']['files'] == first_before['derived']['files']
    print('PASS: a derived cleanup failure is recorded per job with its reason while later '
          'delivered jobs still clean, the operator report surfaces the failure, and a later '
          'successful cleanup clears it', flush=True)


def prove_pending_delivered_root_child_without_obligation_keeps_output(daemon, registry):
    keys = release.Keys(daemon.root)
    pipeline.replace_intake(daemon, {
        'alpha': [('note.txt', b'alpha child\n')],
        'beta': [('note.txt', b'beta child\n')],
    })
    pipeline.write_zip(daemon.intake / 'alpha' / 'nested.zip',
                       [('inside.txt', b'alpha derived output\n')])
    pipeline.write_zip(daemon.intake / 'beta' / 'nested.zip',
                       [('beta.txt', b'beta derived output\n')])
    daemon.start('--release-trust', trust(daemon.root, keys, registry.destination),
                 '--uploader-socket', str(daemon.uploader.socket),
                 '--intake-mode', 'root-folders', definitions_age=DEFINITIONS_MAX_AGE)
    entries = daemon.call('Intake', offset=0)['Intake']['entries']
    assert [entry['name'] for entry in entries] == ['alpha', 'beta'], entries
    reply = daemon.call('Start', selected=[entry['token'] for entry in entries])
    assert 'Accepted' in reply, reply
    first = reply['Accepted']['job']
    assert daemon.finish(first)['processing'] == 'reported'
    before = daemon.export(first)
    assert before['derived']['status'] == 'verified', before['derived']
    before_files = before['derived']['files']
    first_dir = daemon.root / 'state' / 'jobs' / str(first)
    first_output = first_dir / 'output'
    snapshot = copy_tree_files(first_output)
    assert snapshot, 'no derived output tree for the first root child'
    record = authorize(daemon, keys, first, registry.destination)
    request_id = record['request']['id']
    reply = deliver(daemon, first, request_id)
    assert 'Error' not in reply, reply

    # Poll the ledger directly, without an RPC (an RPC would run root advance).
    def delivered_and_cleaned():
        with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
            state = db.execute(
                'SELECT state FROM release_deliveries WHERE request_id = ?',
                (request_id,)).fetchone()
            cleanup = db.execute(
                'SELECT job FROM derived_cleanups WHERE job = ?', (first,)).fetchone()
        return True if state == ('delivered',) and cleanup is not None else None

    pipeline.poll(delivered_and_cleaned, timeout=30, interval=0.05)
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        rows = db.execute(
            'SELECT run, seq, folder, job, outcome FROM root_children ORDER BY run, seq'
        ).fetchall()
        db.execute('DELETE FROM derived_cleanups WHERE job = ?', (first,))
        db.execute('DELETE FROM derived_cleanup_obligations WHERE job = ?', (first,))
    assert len(rows) == 2 and rows[0][4] == 'active' and rows[0][3] == first, rows
    assert rows[1][4] == 'pending' and rows[1][3] is None, rows
    run_id = rows[0][0]
    restore_tree_files(first_output, snapshot)

    daemon.close()
    daemon.start('--release-trust', trust(daemon.root, keys, registry.destination),
                 '--uploader-socket', str(daemon.uploader.socket),
                 '--intake-mode', 'root-folders', definitions_age=DEFINITIONS_MAX_AGE)

    def advanced_without_cleanup():
        with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
            current = db.execute(
                'SELECT run, seq, folder, job, outcome FROM root_children ORDER BY run, seq'
            ).fetchall()
            cleanup = db.execute(
                'SELECT job FROM derived_cleanups WHERE job = ?', (first,)).fetchone()
        if (len(current) == 2 and current[0][4] == 'delivered'
                and current[1][3] is not None and cleanup is None):
            return current
        return None

    rows = pipeline.poll(advanced_without_cleanup, timeout=10, interval=0.05)
    assert copy_tree_files(first_output) == snapshot, \
        'root advance deleted an obligationless delivered child output'
    second = rows[1][3]
    assert second != first and rows[1][4] == 'active', rows
    assert daemon.finish(second)['processing'] == 'reported'
    second_output = daemon.root / 'state' / 'jobs' / str(second) / 'output'
    second_snapshot = copy_tree_files(second_output)
    assert second_snapshot, 'the second root child has no derived tree'

    code, report, error = run_cleanup_cli(daemon, False)
    assert code == 0, (code, report, error)
    assert len(report['candidates']) == 1, report
    candidate = report['candidates'][0]
    assert candidate['job'] == first and candidate['run'] == run_id, candidate
    assert candidate['request_id'] == request_id, candidate
    assert candidate['output'] == str(first_output), candidate
    assert candidate['files'] == len(before_files), candidate
    assert candidate['bytes'] == sum(item['bytes'] for item in before_files), candidate
    assert copy_tree_files(first_output) == snapshot, 'dry run deleted the root child output'

    code, report, error = run_cleanup_cli(daemon, True)
    assert code == 0, (code, report, error)
    assert [item['job'] for item in report['cleaned']] == [first], report
    assert report['failures'] == [], report
    assert not any(path.is_file() for path in first_output.rglob('*'))
    assert copy_tree_files(second_output) == second_snapshot
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        row = db.execute(
            'SELECT run, request_id FROM derived_cleanups WHERE job = ?', (first,)).fetchone()
    assert row == (run_id, request_id), row
    assert (first_dir / 'frozen.json').is_file()
    assert len(list((first_dir / 'original').iterdir())) == 2
    after = daemon.export(first)
    assert after['derived']['status'] == 'deleted_after_delivery', after['derived']
    assert after['derived']['files'] == before_files, after['derived']
    assert after['objects'] == before['objects'] and after['originals'] == before['originals']
    after_second = daemon.export(second)
    assert after_second['derived']['status'] == 'verified', after_second['derived']
    print('PASS: restarting with a pending delivered root child lacking a cleanup obligation '
          'marks it delivered and advances without deleting its output; only the explicit dry '
          'run and --apply remove it, leaving originals, frozen manifest, ledger and the next '
          'child output intact', flush=True)


def prove_explicit_cleanup_handles_unreadable_candidate(daemon, registry):
    keys = release.Keys(daemon.root)
    start(daemon, keys, registry)
    jobs = []
    for _ in range(2):
        job = daemon.scan('nested.zip')['job']
        before = daemon.export(job)
        assert before['derived']['status'] == 'verified' and before['derived']['files'], before
        job_dir = daemon.root / 'state' / 'jobs' / str(job)
        output_dir = job_dir / 'output'
        snapshot = copy_tree_files(output_dir)
        record = authorize(daemon, keys, job, registry.destination)
        reply = deliver(daemon, job, record['request']['id'])
        assert 'Error' not in reply, reply
        delivery(daemon, job, {'delivered'})

        def cleaned(target=job):
            with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
                row = db.execute(
                    'SELECT job FROM derived_cleanups WHERE job = ?', (target,)).fetchone()
            return True if row is not None else None

        pipeline.poll(cleaned, timeout=30, interval=0.05)
        jobs.append((job, job_dir, output_dir, snapshot))
    valid, valid_dir, valid_output, valid_snapshot = jobs[0]
    broken, broken_dir, broken_output, broken_snapshot = jobs[1]
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        for job, *_ in jobs:
            db.execute('DELETE FROM derived_cleanups WHERE job = ?', (job,))
            db.execute('DELETE FROM derived_cleanup_obligations WHERE job = ?', (job,))
            db.execute('DELETE FROM derived_cleanup_failures WHERE job = ?', (job,))
    for _, _, output_dir, snapshot in jobs:
        restore_tree_files(output_dir, snapshot)
    (broken_dir / 'frozen.json').unlink()

    code, report, error = run_cleanup_cli(daemon, False)
    assert code == 0, (code, report, error)
    assert [item['job'] for item in report['candidates']] == [valid, broken], report
    valid_candidate, broken_candidate = report['candidates']
    assert valid_candidate.get('unreadable') is None, valid_candidate
    assert valid_candidate['files'] > 0 and valid_candidate['bytes'] > 0, valid_candidate
    assert broken_candidate.get('unreadable'), broken_candidate
    assert 'frozen' in broken_candidate['unreadable'].lower(), broken_candidate
    assert any(item['job'] == broken for item in report['failures']), report
    assert all(item['job'] != valid for item in report['failures']), report
    assert copy_tree_files(valid_output) == valid_snapshot
    assert copy_tree_files(broken_output) == broken_snapshot
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        failure = db.execute(
            'SELECT detail, attempts FROM derived_cleanup_failures WHERE job = ?',
            (broken,)).fetchone()
        assert failure is not None and failure[0], failure

    code, report, error = run_cleanup_cli(daemon, True)
    assert code != 0, (code, report, error)
    assert report['apply'] is True, report
    assert [item['job'] for item in report['cleaned']] == [valid], report
    assert any(item['job'] == broken for item in report['failures']), report
    assert not any(path.is_file() for path in valid_output.rglob('*'))
    assert copy_tree_files(broken_output) == broken_snapshot
    with sqlite3.connect(daemon.root / 'state' / 'ledger.sqlite3') as db:
        valid_row = db.execute(
            'SELECT job FROM derived_cleanups WHERE job = ?', (valid,)).fetchone()
        broken_row = db.execute(
            'SELECT job FROM derived_cleanups WHERE job = ?', (broken,)).fetchone()
        failure = db.execute(
            'SELECT detail, attempts FROM derived_cleanup_failures WHERE job = ?',
            (broken,)).fetchone()
    assert valid_row == (valid,), valid_row
    assert broken_row is None, broken_row
    assert failure is not None and failure[0] and failure[1] >= 2, failure
    assert (valid_dir / 'frozen.json').is_file()
    assert len(list((valid_dir / 'original').iterdir())) == 1
    print('PASS: an unreadable cleanup candidate is listed as unreadable with a recorded per-job '
          'failure while the valid delivered candidate is still reported and cleaned on --apply, '
          'leaving the unreadable candidate output intact', flush=True)


def nexus_request(base, user, password, method, path, body=None, headers=None):
    basic = 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()

    def send(authorization):
        request = urllib.request.Request(
            base.rstrip('/') + path,
            data=body,
            method=method,
            headers={'Authorization': authorization, **(headers or {})},
        )
        with urllib.request.urlopen(request, timeout=120) as response:
            return (response.status,
                    {name.lower(): value for name, value in response.headers.items()},
                    response.read())

    try:
        return send(basic)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise AssertionError(
                f'Nexus {method} {path} answered {error.code}: {error.read()[:200]!r}')
        challenge = error.headers.get('WWW-Authenticate', '')
        error.read()

    match = re.search(r'realm="([^"]+)"', challenge)
    if match is None:
        raise AssertionError(f'Nexus answered 401 without a Bearer realm: {challenge!r}')
    realm = match.group(1)
    service = re.search(r'service="([^"]+)"', challenge)
    scope = 'repository:' + nexus_request.artifact + ':pull'
    separator = '&' if '?' in realm else '?'
    token_url = f'{realm}{separator}scope={urllib.parse.quote(scope, safe="")}'
    if service:
        token_url += '&service=' + urllib.parse.quote(service.group(1), safe='')
    token_request = urllib.request.Request(
        token_url, headers={'Authorization': basic})
    with urllib.request.urlopen(token_request, timeout=120) as response:
        payload = json.loads(response.read())
    token = payload.get('token') or payload.get('access_token')
    if not token:
        raise AssertionError('Nexus issued no bearer token')
    return send('Bearer ' + token)


def prove_nexus(root, environment):
    """The same push against a disposable Nexus test instance named in the environment."""
    url = environment.get('PORTSTAMP_NEXUS_URL')
    user = environment.get('PORTSTAMP_NEXUS_USER')
    password = environment.get('PORTSTAMP_NEXUS_PASSWORD')
    if not (url and user and password):
        print('SKIP: set PORTSTAMP_NEXUS_URL/USER/PASSWORD for the real Nexus proof', flush=True)
        return
    parsed = urllib.parse.urlparse(url)
    if not parsed.netloc:
        raise SystemExit('PORTSTAMP_NEXUS_URL must name a scheme and authority')
    if parsed.hostname not in ('127.0.0.1', '::1', 'localhost'):
        raise SystemExit('the uploader permits oci+http only for a loopback registry; '
                         'point PORTSTAMP_NEXUS_URL at 127.0.0.1 or localhost')
    unique = f'portstamp-oci-{int(time.time())}-{os.getpid()}'
    artifact = environment.get('PORTSTAMP_NEXUS_ARTIFACT', unique)
    if re.fullmatch(r'[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*',
                    artifact) is None:
        raise SystemExit('PORTSTAMP_NEXUS_ARTIFACT must be a lowercase OCI repository name')
    nexus_request.artifact = artifact
    destination = f'oci+http://{parsed.netloc}/{artifact}'

    daemon = pipeline.Daemon(root)
    uploader = None
    try:
        keys = release.Keys(root)

        class Profiled:
            pass
        configured = Profiled()
        configured.destination = destination
        uploader = start_uploader(root, daemon, configured)
        uploader.write_profile(PROFILE, user, password)
        uploader.start()
        daemon.start('--release-trust', trust(root, keys, destination),
                     '--uploader-socket', str(uploader.socket),
                     definitions_age=DEFINITIONS_MAX_AGE)
        job = daemon.scan('oversized.bin')['job']
        record = authorize(daemon, keys, job, destination)
        reply = deliver(daemon, job, record['request']['id'])
        assert 'Error' not in reply, reply
        delivered = delivery(daemon, job, {'delivered'}, timeout=180)
        recorded = delivered['delivery']['oci_manifest_digest']
        assert re.fullmatch(r'sha256:[0-9a-f]{64}', recorded), delivered

        base_path = '/v2/' + urllib.parse.quote(artifact, safe='/._-')
        status, headers, manifest_bytes = nexus_request(
            url, user, password, 'GET', base_path + f'/manifests/job-{job}',
            headers={'Accept': MANIFEST_MEDIA_TYPE})
        assert status == 200, status
        manifest_digest = digest(manifest_bytes)
        assert manifest_digest == recorded, (manifest_digest, recorded)
        if 'docker-content-digest' in headers:
            assert headers['docker-content-digest'] == manifest_digest, headers
        document = json.loads(manifest_bytes)
        assert document['layers'], document
        fetched = {}
        for descriptor in [document['config']] + document['layers']:
            blob_path = base_path + '/blobs/' + urllib.parse.quote(
                descriptor['digest'], safe=':')
            status, blob_headers, blob = nexus_request(
                url, user, password, 'GET', blob_path)
            assert status == 200, status
            assert len(blob) == descriptor['size'], descriptor
            assert digest(blob) == descriptor['digest'], descriptor
            assert blob_headers.get('content-length') == str(descriptor['size']), \
                (descriptor, blob_headers)
            fetched[descriptor['digest']] = blob
        for layer in document['layers']:
            custody = layer['annotations']['org.portstamp.custody']
            index = int(custody.rsplit('/', 1)[-1])
            original = root / 'state' / 'jobs' / str(job) / 'original' / f'{index:04}'
            assert fetched[layer['digest']] == original.read_bytes(), layer
        receipt = json.loads(fetched[document['config']['digest']])
        assert receipt['job'] == job, receipt
        assert receipt['release']['authorization_id'] == record['request']['id'], receipt
        print(f'PASS: Nexus ({parsed.netloc}) accepted the multi-chunk push as '
              f'{artifact}:job-{job} and served bytes matching {recorded}', flush=True)
    except Exception:
        if daemon.log.exists():
            print(daemon.log.read_text(), file=sys.stderr)
        if (root / 'uploader.log').exists():
            print((root / 'uploader.log').read_text(), file=sys.stderr)
        raise
    finally:
        if uploader is not None:
            uploader.close()
        daemon.close()


def main():
    if '--nexus' in sys.argv:
        with tempfile.TemporaryDirectory(prefix='pstamp-oci-nexus-') as temp:
            prove_nexus(Path(temp), os.environ)
        return
    proofs = [
        prove_mock_strictness,
        prove_happy_path,
        prove_chunk_boundaries,
        prove_committed_blob_reuse,
        prove_expired_before_delivery,
        prove_expired_during_push,
        prove_dropped_patch_ack,
        prove_uploader_crash_resume,
        prove_jobd_restart_resume,
        prove_manifest_ack_lost,
        prove_manifest_durable_retry,
        prove_impossible_range,
        prove_custody_drift,
        prove_registry_digest_mismatch,
        prove_bad_token,
        prove_preflight_read_only,
        prove_repository_bearer_challenge,
        prove_repository_basic_challenge,
        prove_bearer_renewal,
        prove_untrusted_token_issuer,
        prove_allowlisted_token_issuer,
        prove_token_refusal,
        prove_flat_delivery_cleanup,
        prove_root_run_delivery_cleanup,
        prove_late_delivery_result_after_expiry_keeps_output,
        prove_explicit_cleanup_of_pre_upgrade_delivery,
        prove_pending_delivered_root_child_without_obligation_keeps_output,
        prove_explicit_cleanup_handles_unreadable_candidate,
        prove_cleanup_failure_does_not_stop_later_jobs,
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
        with tempfile.TemporaryDirectory(prefix='pstamp-oci-') as temp:
            root = Path(temp)
            registry = MockRegistry()
            daemon = pipeline.Daemon(root)
            uploader = None
            try:
                uploader = start_uploader(root, daemon, registry)
                proof(daemon, registry)
            except Exception:
                if daemon.log.exists():
                    print(daemon.log.read_text(), file=sys.stderr)
                if (root / 'uploader.log').exists():
                    print((root / 'uploader.log').read_text(), file=sys.stderr)
                raise
            finally:
                daemon.close()
                if uploader is not None:
                    uploader.close()
                registry.close()


if __name__ == '__main__':
    main()
