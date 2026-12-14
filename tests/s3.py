"""Proofs for the S3 delivery transport behind the uploader's destination boundary.

Each proof runs the real `portstamp-uploader` binary against a local mock S3 endpoint that
recomputes the SigV4 signature of every request with the fixture secret. Unsigned, mis-signed or
body-tampered requests get 403/400 and are recorded as violations, so the provenance proof covers
the whole push rather than just its happy path.

No jobd, database or ClamAV is needed: the delivery handoff is the same bounded Unix-socket frame
exchange jobd uses, sent here by a fixture client, and a fixture capablity verifier answers the
uploader's `DeliveryVerify` call. `tests/oci.py` proves the real jobd handoff end to end; these
proofs isolate the new transport, which must pass in an environment without a real destination.

What is exercised: the happy path with a manifest written after every part, empty files, exact
part boundaries and a final short part, two concurrent part uploads, resuming a killed attempt
from a verified part, a destination that contradicts a part checksum, a completion error inside
HTTP 200, a credential that fails the signature check, and custody drift refused before any
request. The proofs also assert the secret never reaches a log or the checkpoint state.

Run with `python3 -B tests/s3.py` after `cargo build --bins`. Pass `--only name[,name]` for a
subset.
"""

import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROJECT = Path(__file__).resolve().parent.parent
BINS = Path(os.environ.get('CARGO_TARGET_DIR', PROJECT / 'target')).resolve() / 'debug'

BUCKET = 'portstamp-release-fixture'
PREFIX = 'quarantine/releases'
ACCESS_KEY = 'portstamp-fixture-access-key'
SECRET_KEY = 'portstamp-fixture-secret-key-not-for-production'
TOKEN = f'{ACCESS_KEY}:{SECRET_KEY}'
REGION = 'us-east-1'
CHUNK_BYTES = 65536
JOB = 7
MANIFEST_FORMAT = 'portstamp-s3-delivery/1'

EMPTY_SHA256 = hashlib.sha256(b'').hexdigest()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def base64_sha256(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def read_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        block = conn.recv(size - len(data))
        if not block:
            raise EOFError('connection ended early')
        data.extend(block)
    return bytes(data)


def poll(predicate, timeout=20, interval=0.02):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError('timed out waiting for a condition')
        time.sleep(interval)


def aws_encode(data, keep_slash=False):
    out = []
    for byte in data:
        character = chr(byte)
        if (character.isalnum() and byte < 0x80) or character in '-._~' or (
                keep_slash and character == '/'):
            out.append(character)
        else:
            out.append(f'%{byte:02X}')
    return ''.join(out)


def canonical_query(raw):
    if not raw:
        return ''
    pairs = []
    for item in raw.split('&'):
        name, _, value = item.partition('=')
        pairs.append((aws_encode(urllib.parse.unquote_to_bytes(name)),
                      aws_encode(urllib.parse.unquote_to_bytes(value))))
    pairs.sort()
    return '&'.join(f'{name}={value}' for name, value in pairs)


def hmac_sha256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def authorization_for(method, path, query, headers, payload_sha256, secret, stamp,
                      access=ACCESS_KEY, region=REGION):
    signed_names = sorted(headers)
    canonical_headers = ''.join(
        f'{name}:{" ".join(headers[name].strip().split())}\n' for name in signed_names)
    signed = ';'.join(signed_names)
    canonical_request = '\n'.join(
        [method, path, query, canonical_headers, signed, payload_sha256])
    date = stamp[:8]
    scope = f'{date}/{region}/s3/aws4_request'
    to_sign = '\n'.join([
        'AWS4-HMAC-SHA256',
        stamp,
        scope,
        hashlib.sha256(canonical_request.encode()).hexdigest(),
    ])
    key = hmac_sha256(('AWS4' + secret).encode(), date.encode())
    key = hmac_sha256(key, region.encode())
    key = hmac_sha256(key, b's3')
    key = hmac_sha256(key, b'aws4_request')
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return (f'AWS4-HMAC-SHA256 Credential={access}/{scope},'
            f'SignedHeaders={signed},Signature={signature}')


class MockS3:
    """A strict, path-style S3 endpoint that verifies every SigV4 request itself."""

    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}
        self.put_log = []
        self.requests = []
        self.violations = []
        self.inflight = 0
        self.max_inflight = 0
        self.part_puts = 0
        self.part_heads = 0
        self.part_put_counts = {}
        self.part_head_counts = {}
        self.barrier = None
        self.barrier_prefix = None
        self.hold_part = None
        self.held = threading.Event()
        self.release = threading.Event()
        self.held_once = False
        self.wrong_checksum_suffix = None
        self.error_in_200_suffix = None
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), self.handler())
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()

    @property
    def endpoint(self):
        return f'http://127.0.0.1:{self.port}'

    @property
    def destination(self):
        return f's3://{BUCKET}/{PREFIX}'

    def object(self, key):
        with self.lock:
            return self.objects.get(key)

    def manifest(self):
        return self.object(f'{PREFIX}/job-{JOB}/manifest.json')

    def handler(self):
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def handle_one_request(self):
                # A proof may kill the uploader with a part request deliberately in flight; the
                # reset is expected and must not print a traceback from the mock.
                try:
                    super().handle_one_request()
                except (ConnectionResetError, BrokenPipeError, TimeoutError):
                    self.close_connection = True

            def reply(self, status, body=b'', headers=None):
                headers = headers or {}
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if not any(name.lower() == 'content-length' for name in headers):
                    self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if self.command != 'HEAD' and body:
                    try:
                        self.wfile.write(body)
                    except (BrokenPipeError, ConnectionResetError):
                        self.close_connection = True

            def error(self, status, code, message=''):
                body = (f'<Error><Code>{code}</Code>'
                        f'<Message>{message}</Message></Error>').encode()
                self.reply(status, body)

            def violation(self, detail):
                with mock.lock:
                    mock.violations.append(detail)
                self.reply(403, b'<Error><Code>SignatureDoesNotMatch</Code></Error>')

            def read_body(self):
                length = int(self.headers.get('Content-Length', '0'))
                return self.rfile.read(length) if length else b''

            def check(self, body):
                """Returns (bucket, key, payload_hash) or None after refusing the request."""
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                segments = path.lstrip('/').split('/', 1)
                if len(segments) != 2 or not segments[0] or not segments[1]:
                    self.reply(400, b'<Error><Code>InvalidRequest</Code></Error>')
                    return None
                bucket, key = segments
                if bucket != BUCKET:
                    self.reply(404, b'<Error><Code>NoSuchBucket</Code></Error>')
                    return None
                authorization = self.headers.get('Authorization')
                if not authorization:
                    with mock.lock:
                        mock.violations.append(('unsigned', self.command, path))
                    self.reply(403, b'<Error><Code>AccessDenied</Code></Error>')
                    return None
                match = re.fullmatch(
                    r'AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request,'
                    r'SignedHeaders=([^,]+),Signature=([0-9a-f]{64})', authorization)
                if match is None:
                    self.violation(('malformed', authorization[:64]))
                    return None
                access, date, region, signed_names, signature = match.groups()
                if access != ACCESS_KEY or region != REGION:
                    self.violation(('credential', access, region))
                    return None
                signed = signed_names.split(';')
                if signed != sorted(signed) or len(set(signed)) != len(signed):
                    self.violation(('signed-order', signed_names))
                    return None
                if not {'host', 'x-amz-content-sha256', 'x-amz-date'} <= set(signed):
                    self.violation(('signed-missing', signed_names))
                    return None
                if 'x-amz-checksum-sha256' in self.headers and \
                        'x-amz-checksum-sha256' not in signed:
                    self.violation(('checksum-unsigned', signed_names))
                    return None
                payload_hash = self.headers.get('x-amz-content-sha256')
                if payload_hash is None or not re.fullmatch(r'[0-9a-f]{64}', payload_hash):
                    self.violation(('payload-hash', payload_hash))
                    return None
                if payload_hash != hashlib.sha256(body).hexdigest():
                    self.violation(('payload-tampered', self.command, path))
                    return None
                stamp = self.headers.get('x-amz-date', '')
                if not re.fullmatch(r'\d{8}T\d{6}Z', stamp) or stamp[:8] != date:
                    self.violation(('date', stamp))
                    return None
                headers = {}
                for name in signed:
                    value = self.headers.get(name)
                    if value is None:
                        self.violation(('missing-header', name))
                        return None
                    headers[name] = value
                expected = authorization_for(
                    self.command, path, canonical_query(parsed.query), headers,
                    payload_hash, SECRET_KEY, stamp).rsplit('Signature=', 1)[1]
                if not hmac.compare_digest(expected, signature):
                    self.violation(('signature', self.command, path))
                    return None
                if self.command == 'PUT':
                    checksum = self.headers.get('x-amz-checksum-sha256')
                    if checksum != base64_sha256(body):
                        self.error(400, 'BadDigest', 'the checksum does not match the bytes')
                        return None
                return bucket, key, payload_hash

            def do_GET(self):
                body = b''
                parsed = self.check(body)
                if parsed is None:
                    return
                _, key, _ = parsed
                with mock.lock:
                    mock.requests.append(('GET', key))
                    entry = mock.objects.get(key)
                if entry is None:
                    return self.error(404, 'NoSuchKey', 'the object does not exist')
                self.reply(200, entry['data'], {
                    'ETag': entry['etag'],
                    'x-amz-checksum-sha256': entry['checksum'],
                })

            def do_HEAD(self):
                parsed = self.check(b'')
                if parsed is None:
                    return
                _, key, _ = parsed
                with mock.lock:
                    mock.requests.append(('HEAD', key))
                    entry = mock.objects.get(key)
                    if '/part-' in key:
                        mock.part_heads += 1
                        mock.part_head_counts[key] = mock.part_head_counts.get(key, 0) + 1
                if entry is None:
                    return self.reply(404)
                self.reply(200, b'', {
                    'Content-Length': str(len(entry['data'])),
                    'ETag': entry['etag'],
                    'x-amz-checksum-sha256': entry['checksum'],
                })

            def do_PUT(self):
                body = self.read_body()
                parsed = self.check(body)
                if parsed is None:
                    return
                _, key, _ = parsed
                is_part = '/part-' in key
                if is_part:
                    with mock.lock:
                        mock.inflight += 1
                        mock.max_inflight = max(mock.max_inflight, mock.inflight)
                        mock.part_put_counts[key] = mock.part_put_counts.get(key, 0) + 1
                try:
                    if (is_part and mock.barrier is not None
                            and (mock.barrier_prefix is None
                                 or key.startswith(mock.barrier_prefix))):
                        try:
                            mock.barrier.wait(timeout=15)
                        except threading.BrokenBarrierError:
                            pass
                    if is_part and mock.hold_part is not None and not mock.held_once:
                        if key.endswith(mock.hold_part):
                            with mock.lock:
                                mock.held_once = True
                            mock.held.set()
                            if not mock.release.wait(30):
                                return self.error(500, 'InternalError', 'hold timed out')
                    if mock.error_in_200_suffix and key.endswith(mock.error_in_200_suffix):
                        return self.reply(
                            200,
                            b'<Error><Code>InternalError</Code>'
                            b'<Message>completion failed</Message></Error>')
                    if self.headers.get('If-None-Match') == '*' and mock.object(key) is not None:
                        return self.error(412, 'PreconditionFailed',
                                          'the object already exists')
                    checksum = base64_sha256(body)
                    response_checksum = checksum
                    if mock.wrong_checksum_suffix and key.endswith(mock.wrong_checksum_suffix):
                        response_checksum = base64_sha256(b'not-the-uploaded-bytes')
                    etag = '"' + sha256(body) + '"'
                    with mock.lock:
                        mock.objects[key] = {
                            'data': body,
                            'etag': etag,
                            'checksum': checksum,
                        }
                        mock.put_log.append(key)
                        if is_part:
                            mock.part_puts += 1
                    self.reply(200, b'', {
                        'ETag': etag,
                        'x-amz-checksum-sha256': response_checksum,
                    })
                finally:
                    if is_part:
                        with mock.lock:
                            mock.inflight -= 1

        return Handler


def raw_request(mock, method, path, headers=None, body=b''):
    connection = http.client.HTTPConnection('127.0.0.1', mock.port, timeout=20)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def signed_raw(mock, method, key, body=b'', secret=SECRET_KEY, tamper=False):
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    path = f'/{BUCKET}/{key}'
    payload = hashlib.sha256(body).hexdigest()
    headers = {
        'host': f'127.0.0.1:{mock.port}',
        'x-amz-content-sha256': payload,
        'x-amz-date': stamp,
    }
    authorization = authorization_for(
        method, path, '', headers, payload, secret, stamp)
    if tamper:
        authorization = authorization[:-1] + ('0' if authorization[-1] != '0' else '1')
    headers['Authorization'] = authorization
    headers['x-amz-content-sha256'] = payload
    headers['x-amz-date'] = stamp
    return raw_request(mock, method, path, headers, body)


class MockJobd:
    """Answers only the capability verification the uploader makes before each request."""

    def __init__(self, path, manifest_sha256, expires_unix):
        self.path = path
        self.manifest_sha256 = manifest_sha256
        self.expires_unix = expires_unix
        self.verifications = 0
        self.lock = threading.Lock()
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(os.fspath(path))
        self.socket.listen(64)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def close(self):
        try:
            self.socket.close()
        except OSError:
            pass
        if self.path.exists():
            self.path.unlink()

    def serve(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(connection,), daemon=True).start()

    def handle(self, connection):
        try:
            with connection:
                connection.settimeout(30)
                (size,) = struct.unpack('>I', read_exact(connection, 4))
                request = json.loads(read_exact(connection, size))
                payload = request['payload']
                assert request['version'] == 1, request
                assert list(payload) == ['DeliveryVerify'], payload
                with self.lock:
                    self.verifications += 1
                reply = {
                    'version': 1,
                    'payload': {
                        'DeliveryVerified': {
                            'expires_unix': self.expires_unix,
                            'manifest_sha256': self.manifest_sha256,
                        },
                    },
                }
                body = json.dumps(reply).encode()
                connection.sendall(struct.pack('>I', len(body)) + body)
        except (EOFError, OSError, AssertionError, ValueError):
            pass


class Uploader:
    """The real uploader binary listening on its restricted socket."""

    def __init__(self, root, mock, jobd):
        self.root = root
        self.runtime = root / 'uploader'
        self.state = root / 'private-state'
        self.socket = self.runtime / 'uploader.sock'
        self.log = root / 'uploader.log'
        self.jobd = jobd
        self.mock = mock
        self.proc = None
        self.omit_endpoint = False
        self.runtime.mkdir(exist_ok=True)
        self.runtime.chmod(0o2750)
        self.state.mkdir(exist_ok=True)
        self.state.chmod(0o700)
        self.start()

    def start(self, extra_args=()):
        assert self.proc is None or self.proc.poll() is not None
        if self.socket.exists() or self.socket.is_symlink():
            self.socket.unlink()
        args = [
            str(BINS / 'portstamp-uploader'),
            '--socket', str(self.socket),
            '--jobd-socket', str(self.jobd.path),
            '--jobd-uid', str(os.geteuid()),
            '--request-timeout-secs', '120',
            '--state-dir', str(self.state),
            '--chunk-bytes', str(CHUNK_BYTES),
        ]
        if not self.omit_endpoint:
            args += ['--s3-endpoint', self.mock.endpoint, '--s3-region', REGION]
        args += list(extra_args)
        with self.log.open('ab') as log:
            self.proc = subprocess.Popen(args, stdout=log, stderr=log)

        def listening():
            if self.proc.poll() is not None:
                raise AssertionError(self.log.read_text())
            return True if self.socket.exists() else None

        poll(listening, timeout=10)

    def kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.proc = None

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        self.proc = None


def send_frame(connection, message, descriptors=()):
    body = json.dumps(message).encode()
    frame = struct.pack('>I', len(body)) + body
    if descriptors:
        array = struct.pack(f'{len(descriptors)}i', *descriptors)
        connection.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array)])
    else:
        connection.sendall(frame)


def receive_frame(connection):
    size = struct.unpack('>I', read_exact(connection, 4))[0]
    return json.loads(read_exact(connection, size))


def delivery_files(files):
    """Writes each (title, bytes) fixture and returns descriptors plus manifest rows."""
    descriptors = []
    rows = []
    for index, (title, data) in enumerate(files):
        created, name = tempfile.mkstemp(prefix=f's3-original-{index}-')
        os.close(created)
        path = Path(name)
        path.write_bytes(data)
        handle = path.open('rb')
        descriptors.append(handle)
        rows.append({
            'name': f'original/{index:04}',
            'title': title,
            'bytes': len(data),
            'sha256': sha256(data),
        })
    return descriptors, rows


def handoff(uploader, files, *, token=TOKEN, timeout=120, job=JOB, destination=None,
            receipt=None, receipt_sha256=None, file_sha256=None):
    """Sends one delivery handoff and returns the terminal Finished message."""
    destination = destination or uploader.mock.destination
    if receipt is None:
        receipt = json.dumps({
            'format': 'portstamp-receipt-fixture/1',
            'job': job,
            'detail': 'synthetic S3 delivery proof',
        }, separators=(',', ':')).encode()
    declared_receipt = receipt_sha256 or sha256(receipt)
    descriptors, rows = delivery_files(files)
    if file_sha256 is not None:
        rows[0]['sha256'] = file_sha256
    expires = int(time.time()) + 3600
    uploader.jobd.manifest_sha256 = uploader.jobd.manifest_sha256 or 'c' * 64
    header = {
        'job': job,
        'request_id': 'a' * 64,
        'job_request': 'request-fixture',
        'capability': 'b' * 64,
        'destination': destination,
        'expires_unix': expires,
        'manifest_sha256': uploader.jobd.manifest_sha256,
        'receipt_sha256': declared_receipt,
        'receipt_bytes': len(receipt),
        'policy_id': 'policy-fixture',
        'approver_key_sha256': 'd' * 64,
        'token': token,
        'original_count': len(rows),
    }
    uploader.jobd.expires_unix = expires
    created, name = tempfile.mkstemp(prefix='s3-receipt-')
    os.close(created)
    receipt_path = Path(name)
    receipt_path.write_bytes(receipt)
    receipt_handle = receipt_path.open('rb')
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    connection.connect(os.fspath(uploader.socket))
    try:
        send_frame(connection, {'Header': header})
        send_frame(connection, {'Receipt': {
            'bytes': len(receipt), 'sha256': declared_receipt,
        }}, [receipt_handle.fileno()])
        for offset in range(0, len(rows), 16):
            page = rows[offset:offset + 16]
            handles = descriptors[offset:offset + 16]
            send_frame(connection, {'Files': {'files': page}},
                       [handle.fileno() for handle in handles])
        send_frame(connection, {'End': None})
        accepted = receive_frame(connection)
        assert 'Accepted' in accepted, accepted
        finished = receive_frame(connection)
        assert list(finished) == ['Finished'], finished
        send_frame(connection, {'Recorded': None})
        # The uploader clears the checkpoint after jobd's durable recording. Wait for its end of
        # the connection so a provenance check does not race that cleanup.
        connection.settimeout(5)
        try:
            while connection.recv(1024):
                pass
        except (TimeoutError, OSError):
            pass
        return finished['Finished']
    finally:
        connection.close()
        receipt_handle.close()
        for handle in descriptors:
            handle.close()


def manifest_parts(manifest, custody):
    entry = next(entry for entry in manifest['files'] if entry['custody'] == custody)
    return entry['parts']


def expected_parts(data, chunk=CHUNK_BYTES):
    if not data:
        return [b'']
    return [data[offset:offset + chunk] for offset in range(0, len(data), chunk)]


def assert_manifest(mock, files, receipt):
    entry = mock.manifest()
    assert entry is not None, 'the manifest object was never written'
    document = json.loads(entry['data'])
    assert document['format'] == MANIFEST_FORMAT, document
    assert document['job'] == JOB, document
    assert document['destination'] == mock.destination, document
    assert document['receipt']['custody'] == 'receipt.json', document
    assert document['receipt']['bytes'] == len(receipt), document
    assert document['receipt']['sha256'] == sha256(receipt), document
    assert len(document['files']) == len(files), document
    for index, (title, data) in enumerate(files):
        file = document['files'][index]
        assert file['custody'] == f'original/{index:04}', file
        assert file['title'] == title, file
        assert file['bytes'] == len(data), file
        assert file['sha256'] == sha256(data), file
        parts = expected_parts(data)
        assert len(file['parts']) == len(parts), file
        offset = 0
        for number, part in enumerate(file['parts'], start=1):
            assert part['number'] == number, part
            expected_key = (f'{PREFIX}/.pending/job-{JOB}/objects/{sha256(data)}/'
                            f'part-{number:06}')
            assert part['key'] == expected_key, part
            assert part['offset'] == offset, part
            assert part['bytes'] == len(parts[number - 1]), part
            assert part['sha256'] == sha256(parts[number - 1]), part
            stored = mock.object(part['key'])
            assert stored is not None, part
            assert stored['data'] == parts[number - 1], part
            offset += part['bytes']
        assert offset == len(data), file
    receipt_parts = document['receipt']['parts']
    assert len(receipt_parts) == len(expected_parts(receipt)), document
    assert b''.join(mock.object(part['key'])['data'] for part in receipt_parts) == receipt
    return document


def assert_manifest_last(mock):
    manifest_key = f'{PREFIX}/job-{JOB}/manifest.json'
    assert mock.put_log, 'no object was written'
    assert mock.put_log[-1] == manifest_key, mock.put_log[-5:]
    assert mock.put_log.count(manifest_key) == 1, mock.put_log


def assert_no_manifest(mock):
    assert mock.manifest() is None, 'a refused delivery still committed a manifest'


def assert_clean_provenance(uploader):
    for name in ('uploader.log',):
        data = (uploader.root / name).read_bytes()
        assert SECRET_KEY.encode() not in data, name
        assert TOKEN.encode() not in data, name
    for path in uploader.state.rglob('*'):
        if path.is_file():
            assert SECRET_KEY.encode() not in path.read_bytes(), path
    bindings = [path for path in uploader.state.iterdir() if path.is_dir()]
    assert len(bindings) == 1, bindings

    def leftovers():
        return [path.name for path in bindings[0].iterdir()
                if path.name.startswith(('s3-', 'blob-')) or path.name == 'manifest']

    poll(lambda: leftovers() == [], timeout=10)


def prove_mock_strictness(mock):
    with mock.lock:
        mock.objects['strict.txt'] = {
            'data': b'hello',
            'etag': '"' + sha256(b'hello') + '"',
            'checksum': base64_sha256(b'hello'),
        }
    status, body = signed_raw(mock, 'GET', 'strict.txt')
    assert status == 200 and body == b'hello', (status, body)
    status, _ = raw_request(mock, 'GET', f'/{BUCKET}/strict.txt')
    assert status == 403, status
    status, _ = signed_raw(mock, 'GET', 'strict.txt', secret='wrong-secret')
    assert status == 403, status
    status, _ = signed_raw(mock, 'GET', 'strict.txt', tamper=True)
    assert status == 403, status
    assert len(mock.violations) >= 3, mock.violations
    print('PASS: the mock S3 endpoint refuses unsigned, mis-signed and tampered requests and '
          'accepts a correctly signed one', flush=True)


def prove_happy_path(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    files = [
        ('notes.txt', b'the quick brown fox\n' * 300),
        ('payload.bin', bytes(range(256)) * 900),
    ]
    receipt = json.dumps({'format': 'portstamp-receipt-fixture/1', 'job': JOB},
                         separators=(',', ':')).encode()
    try:
        finished = handoff(uploader, files, receipt=receipt)
        assert finished['digest'] is not None, finished
        assert finished['detail'] is None, finished
        document = assert_manifest(mock, files, receipt)
        assert finished['digest'] == 'sha256:' + sha256(mock.manifest()['data']), finished
        assert_manifest_last(mock)
        assert not mock.violations, mock.violations
        assert jobd.verifications >= 4, jobd.verifications
        # Two originals plus the receipt were written, and the commit was confirmed by a GET.
        assert any(method == 'GET' for method, _ in mock.requests)
        assert_clean_provenance(uploader)
        assert len(document['files'][1]['parts']) == 4, document
        print('PASS: originals and receipt are uploaded as checksum-verified parts, the manifest '
              'is written last, and every request carries a valid SigV4 signature', flush=True)
    finally:
        uploader.close()
        jobd.close()


def receipt_from(mock):
    document = json.loads(mock.manifest()['data'])
    return b''.join(mock.object(part['key'])['data']
                    for part in document['receipt']['parts'])


def prove_empty_file(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    files = [('empty.bin', b''), ('small.txt', b'x')]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        document = assert_manifest(mock, files, receipt_from(mock))
        empty_parts = document['files'][0]['parts']
        assert len(empty_parts) == 1, empty_parts
        assert empty_parts[0]['bytes'] == 0, empty_parts
        assert empty_parts[0]['sha256'] == EMPTY_SHA256, empty_parts
        stored = mock.object(empty_parts[0]['key'])
        assert stored is not None and stored['data'] == b'', stored
        assert_manifest_last(mock)
        print('PASS: an empty original is one zero-byte part object with the empty SHA-256, and '
              'still commits through the manifest', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_part_boundaries(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    exact = bytes(range(256)) * (CHUNK_BYTES // 256)
    files = [
        ('short-of-a-part.bin', exact[:-1]),
        ('exactly-one-part.bin', exact),
        ('one-byte-over.bin', exact + b'Z'),
    ]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        document = assert_manifest(mock, files, receipt_from(mock))
        counts = [len(entry['parts']) for entry in document['files']]
        assert counts == [1, 1, 2], counts
        assert document['files'][0]['parts'][0]['bytes'] == CHUNK_BYTES - 1, document
        assert document['files'][1]['parts'][0]['bytes'] == CHUNK_BYTES, document
        assert [part['bytes'] for part in document['files'][2]['parts']] == [
            CHUNK_BYTES, 1], document
        assert document['files'][2]['parts'][1]['offset'] == CHUNK_BYTES, document
        assert_manifest_last(mock)
        print('PASS: exact part sizes, a short first part and a one-byte final part are planned, '
              'uploaded and recorded at their exact offsets', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_concurrent_parts(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 4
    files = [('four-parts.bin', data)]
    prefix = f'{PREFIX}/.pending/job-{JOB}/objects/{sha256(data)}/'
    mock.barrier = threading.Barrier(2)
    mock.barrier_prefix = prefix
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        assert mock.max_inflight >= 2, mock.max_inflight
        assert sum(count for key, count in mock.part_put_counts.items()
                   if key.startswith(prefix)) == 4, mock.part_put_counts
        assert_manifest_last(mock)
        print('PASS: two transport parts are in flight at once and the manifest still follows '
              'every part', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_resume_after_kill(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 3
    files = [('three-parts.bin', data)]
    second_part = f'{PREFIX}/.pending/job-{JOB}/objects/{sha256(data)}/part-000002'
    mock.hold_part = '/part-000002'
    try:
        connection_error = []

        def first_attempt():
            try:
                handoff(uploader, files, timeout=30)
            except (EOFError, OSError, AssertionError) as error:
                connection_error.append(error)

        thread = threading.Thread(target=first_attempt, daemon=True)
        thread.start()
        assert mock.held.wait(30), 'the first attempt never reached the held part'
        poll(lambda: mock.object(f'{PREFIX}/.pending/job-{JOB}/objects/{sha256(data)}/'
                                 'part-000001') is not None, timeout=10)

        def part_one_is_durable():
            for path in uploader.state.rglob('s3-*.json'):
                try:
                    if 1 in json.loads(path.read_text())['done']:
                        return True
                except (OSError, ValueError, KeyError):
                    pass
            return False

        poll(part_one_is_durable, timeout=10)
        uploader.kill()
        mock.release.set()
        thread.join(timeout=10)
        assert connection_error, 'the killed attempt did not fail on the wire'
        mock.barrier = None
        uploader.start()

        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        first = f'{PREFIX}/.pending/job-{JOB}/objects/{sha256(data)}/part-000001'
        assert mock.part_put_counts.get(first) == 1, mock.part_put_counts
        assert mock.part_head_counts.get(first, 0) >= 1, mock.part_head_counts
        assert mock.object(second_part) is not None
        assert_manifest_last(mock)
        print('PASS: a killed attempt resumes from its durable part intent, rechecks the verified '
              'part with HEAD instead of re-uploading it, and commits once', flush=True)
    finally:
        mock.release.set()
        uploader.close()
        jobd.close()


def prove_wrong_checksum(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    mock.wrong_checksum_suffix = '/part-000001'
    files = [('notes.txt', b'the destination contradicts this part\n' * 20)]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert 'checksum' in finished['detail'].lower() or \
            'sha-256' in finished['detail'].lower(), finished
        assert_no_manifest(mock)
        assert SECRET_KEY not in finished['detail'], finished
        print('PASS: a part checksum that contradicts the uploaded bytes fails closed before any '
              'manifest can be committed', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_error_inside_200(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    mock.error_in_200_suffix = '/part-000001'
    files = [('notes.txt', b'the endpoint answers 200 with an error document\n')]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert 'inside HTTP 200' in finished['detail'], finished
        assert_no_manifest(mock)
        print('PASS: an error document inside HTTP 200 is parsed and refused, never treated as a '
              'successful part', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_custody_drift(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    files = [('notes.txt', b'this is not the authorized content')]
    try:
        finished = handoff(uploader, files, file_sha256=sha256(b'authorized content'))
        assert finished['digest'] is None, finished
        assert 'digest' in finished['detail'] or 'match' in finished['detail'], finished
        assert mock.requests == [], mock.requests
        assert_no_manifest(mock)
        print('PASS: an original that does not match its bound digest is refused before a single '
              'S3 request', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_manifest_never_overwritten(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    key = f'{PREFIX}/job-{JOB}/manifest.json'
    seeded = b'{"format":"another-delivery","job":7}'
    with mock.lock:
        mock.objects[key] = {
            'data': seeded,
            'etag': '"' + sha256(seeded) + '"',
            'checksum': base64_sha256(seeded),
        }
    files = [('notes.txt', b'a job prefix that already has a commit\n')]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert 'different manifest' in finished['detail'], finished
        assert mock.manifest()['data'] == seeded, mock.manifest()
        print('PASS: an existing manifest with different bytes is never overwritten; the '
              'conditional commit fails closed', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_bad_credential(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    files = [('notes.txt', b'wrong secret proof\n')]
    bad = f'{ACCESS_KEY}:wrong-secret-fixture'
    try:
        finished = handoff(uploader, files, token=bad)
        assert finished['digest'] is None, finished
        assert '403' in finished['detail'], finished
        assert 'wrong-secret-fixture' not in finished['detail'], finished
        assert_no_manifest(mock)
        log = (uploader.root / 'uploader.log').read_bytes()
        assert b'wrong-secret-fixture' not in log, log
        assert SECRET_KEY.encode() not in log, log
        print('PASS: a credential the endpoint refuses fails closed and neither secret reaches '
              'the detail or a log', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_missing_endpoint(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    uploader.close()
    uploader.omit_endpoint = True
    uploader.start()
    files = [('notes.txt', b'no endpoint proof\n')]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert '--s3-endpoint' in finished['detail'], finished
        assert mock.requests == [], mock.requests
        print('PASS: an s3:// delivery without a configured endpoint is refused before any '
              'request', flush=True)
    finally:
        uploader.close()
        jobd.close()


def main():
    proofs = [
        prove_mock_strictness,
        prove_happy_path,
        prove_empty_file,
        prove_part_boundaries,
        prove_concurrent_parts,
        prove_resume_after_kill,
        prove_wrong_checksum,
        prove_error_inside_200,
        prove_custody_drift,
        prove_bad_credential,
        prove_manifest_never_overwritten,
        prove_missing_endpoint,
    ]
    only = set()
    if '--only' in sys.argv:
        index = sys.argv.index('--only')
        if index + 1 >= len(sys.argv):
            raise SystemExit('--only needs comma-separated proof names')
        only = set(sys.argv[index + 1].split(','))
    if not (BINS / 'portstamp-uploader').exists():
        raise SystemExit(f'missing {BINS / "portstamp-uploader"}; run `cargo build --bins`')
    for proof in proofs:
        if only and proof.__name__ not in only:
            continue
        if proof is prove_mock_strictness:
            mock = MockS3()
            try:
                proof(mock)
            finally:
                mock.close()
            continue
        with tempfile.TemporaryDirectory(prefix='pstamp-s3-') as temp:
            root = Path(temp)
            mock = MockS3()
            try:
                proof(root, mock)
            except Exception:
                if (root / 'uploader.log').exists():
                    print((root / 'uploader.log').read_text(), file=sys.stderr)
                raise
            finally:
                mock.close()


if __name__ == '__main__':
    main()
