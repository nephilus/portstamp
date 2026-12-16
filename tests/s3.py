"""Proofs for the S3 delivery transport behind the uploader's destination boundary.

Each proof runs the real `portstamp-uploader` binary against a local mock S3 endpoint that
recomputes the SigV4 signature of every request with the fixture secret. Unsigned, mis-signed or
body-tampered requests get 403/400 and are recorded as violations, so the provenance proof covers
the whole push rather than just its happy path.

The mock implements native S3 multipart semantics: CreateMultipartUpload, UploadPart, ListParts
(with a page-size override for the pagination proof), CompleteMultipartUpload and
AbortMultipartUpload. Parts live only inside an upload session; an object appears in the object
namespace only when CompleteMultipartUpload succeeds, so a part is never separately GET-able.

No jobd, database or ClamAV is needed: the delivery handoff is the same bounded Unix-socket frame
exchange jobd uses, sent here by a fixture client, and a fixture capability verifier answers the
uploader's `DeliveryVerify` call. `tests/oci.py` proves the real jobd handoff end to end; these
proofs isolate the S3 transport, which must pass in an environment without a real destination.

What is exercised: the multipart happy path with the manifest written last, empty files, exact
part boundaries and a final short part, two concurrent parts, resuming a killed attempt from
ListParts, ListParts pagination, an object that is not GET-able before completion, abort of a
failed session, a destination that contradicts a part checksum, a completion error inside HTTP
200, a credential that fails the signature check, custody drift refused before any request, a
refused manifest overwrite and a session the endpoint no longer knows. The proofs also assert the
secret never reaches a log or the checkpoint state.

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
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROJECT = Path(__file__).resolve().parent.parent
BINS = Path(os.environ.get('CARGO_TARGET_DIR', PROJECT / 'target')).resolve() / 'debug'

BUCKET = 'portstamp-release-fixture'
PREFIX = 'quarantine/releases'
ACCESS_KEY = 'portstamp-fixture-access-key'
SECRET_KEY = 'portstamp-fixture-secret-key-not-for-production'
TOKEN = f'{ACCESS_KEY}:{SECRET_KEY}'
PROFILE = 'lab-s3'
REGION = 'us-east-1'
CHUNK_BYTES = 65536
JOB = 7
MANIFEST_FORMAT = 'portstamp-s3-delivery/2'
MANIFEST_VISIBILITY = 'manifest-commit-only'

EMPTY_SHA256 = hashlib.sha256(b'').hexdigest()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def base64_sha256(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def xml_escape(text):
    return (text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;').replace("'", '&apos;'))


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


def object_key(data):
    return f'{PREFIX}/job-{JOB}/objects/sha256/{sha256(data)}'


def manifest_key():
    return f'{PREFIX}/job-{JOB}/manifest.json'


class MockS3:
    """A strict, path-style S3 endpoint with native multipart upload semantics."""

    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}
        self.uploads = {}
        self.upload_sequence = 0
        self.uploads_created = []
        self.uploads_aborted = []
        self.completed = []
        self.commit_log = []
        self.list_calls = []
        self.requests = []
        self.violations = []
        self.inflight = 0
        self.max_inflight = 0
        self.part_attempt_counts = {}
        self.part_put_counts = {}
        self.list_page_size = None
        self.barrier = None
        self.barrier_key = None
        self.hold_key = None
        self.hold_part_number = None
        self.held = threading.Event()
        self.release = threading.Event()
        self.held_once = False
        self.wrong_checksum_suffix = None
        self.error_in_200_suffix = None
        self.fail_key = None
        self.fail_part_number = None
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
        return self.object(manifest_key())

    def upload_for(self, key):
        with self.lock:
            for upload_id, upload in self.uploads.items():
                if upload['key'] == key:
                    return upload_id, upload
        return None, None

    def stored_part_numbers(self, key):
        _, upload = self.upload_for(key)
        if upload is None:
            return []
        with self.lock:
            return sorted(upload['parts'])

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
                """Returns (bucket, key, query) or None after refusing the request."""
                parsed = urllib.parse.urlsplit(self.path)
                query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                path = parsed.path
                segments = path.lstrip('/').split('/', 1)
                # A bucket-level request (ListObjectsV2, HeadBucket) names the bucket root.
                if len(segments) != 2 or not segments[0]:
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
                return bucket, key, query

            def do_GET(self):
                parsed = self.check(b'')
                if parsed is None:
                    return
                _, key, query = parsed
                if 'uploadId' in query:
                    return self.list_parts(key, query)
                if key == '' and query.get('list-type') == ['2']:
                    with mock.lock:
                        mock.requests.append(('LIST', ''))
                    self.reply(200, (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<ListBucketResult><Name>' + BUCKET + '</Name>'
                        '<Prefix>' + xml_escape(query.get('prefix', [''])[0]) + '</Prefix>'
                        '<KeyCount>0</KeyCount><MaxKeys>1</MaxKeys>'
                        '<IsTruncated>false</IsTruncated></ListBucketResult>').encode(),
                        {'Content-Type': 'application/xml'})
                    return
                if key == '':
                    with mock.lock:
                        mock.requests.append(('HEAD', ''))
                    self.reply(200, b'')
                    return
                with mock.lock:
                    mock.requests.append(('GET', key))
                    entry = mock.objects.get(key)
                if entry is None:
                    return self.error(404, 'NoSuchKey', 'the object does not exist')
                self.reply(200, entry['data'], {
                    'ETag': entry['etag'],
                    'x-amz-checksum-sha256': entry['checksum'],
                })

            def list_parts(self, key, query):
                upload_id = query['uploadId'][0]
                try:
                    marker = int(query.get('part-number-marker', ['0'])[0])
                except ValueError:
                    return self.error(400, 'InvalidArgument', 'bad marker')
                with mock.lock:
                    mock.requests.append(('LIST', key))
                    mock.list_calls.append((key, marker))
                    upload = mock.uploads.get(upload_id)
                if upload is None or upload['key'] != key:
                    return self.error(404, 'NoSuchUpload', 'the upload does not exist')
                with mock.lock:
                    numbers = sorted(number for number in upload['parts'] if number > marker)
                    page_size = mock.list_page_size or 1000
                    page = numbers[:page_size]
                    truncated = len(numbers) > len(page)
                    next_marker = page[-1] if truncated else None
                    entries = [(number, upload['parts'][number]) for number in page]
                pieces = ['<ListPartsResult>',
                          f'<Bucket>{BUCKET}</Bucket>',
                          f'<Key>{xml_escape(key)}</Key>',
                          f'<UploadId>{xml_escape(upload_id)}</UploadId>',
                          f'<PartNumberMarker>{marker}</PartNumberMarker>',
                          f'<MaxParts>{page_size}</MaxParts>',
                          f'<IsTruncated>{"true" if truncated else "false"}</IsTruncated>']
                if next_marker is not None:
                    pieces.append(f'<NextPartNumberMarker>{next_marker}</NextPartNumberMarker>')
                for number, part in entries:
                    pieces.append(
                        f'<Part><PartNumber>{number}</PartNumber>'
                        f'<ETag>{xml_escape(part["etag"])}</ETag>'
                        f'<Size>{len(part["data"])}</Size>'
                        f'<ChecksumSHA256>{part["checksum"]}</ChecksumSHA256></Part>')
                pieces.append('</ListPartsResult>')
                self.reply(200, ''.join(pieces).encode(),
                           {'Content-Type': 'application/xml'})

            def do_HEAD(self):
                parsed = self.check(b'')
                if parsed is None:
                    return
                _, key, _ = parsed
                with mock.lock:
                    mock.requests.append(('HEAD', key))
                if key == '':
                    return self.reply(200, b'')
                    entry = mock.objects.get(key)
                if entry is None:
                    return self.reply(404)
                self.reply(200, b'', {
                    'Content-Length': str(len(entry['data'])),
                    'ETag': entry['etag'],
                    'x-amz-checksum-sha256': entry['checksum'],
                })

            def do_POST(self):
                body = self.read_body()
                parsed = self.check(body)
                if parsed is None:
                    return
                _, key, query = parsed
                if 'uploads' in query:
                    return self.create_multipart(key)
                if 'uploadId' in query:
                    return self.complete_multipart(key, query['uploadId'][0], body)
                return self.error(400, 'InvalidRequest', 'unknown POST operation')

            def create_multipart(self, key):
                with mock.lock:
                    mock.requests.append(('CREATE', key))
                    mock.upload_sequence += 1
                    upload_id = (f'upload-{mock.upload_sequence:08d}-'
                                 f'{sha256(str(mock.upload_sequence).encode())[:16]}')
                    mock.uploads[upload_id] = {'key': key, 'parts': {}}
                    mock.uploads_created.append((upload_id, key))
                response = (f'<InitiateMultipartUploadResult>'
                            f'<Bucket>{BUCKET}</Bucket>'
                            f'<Key>{xml_escape(key)}</Key>'
                            f'<UploadId>{upload_id}</UploadId>'
                            f'</InitiateMultipartUploadResult>')
                self.reply(200, response.encode(),
                           {'Content-Type': 'application/xml'})

            def complete_multipart(self, key, upload_id, body):
                with mock.lock:
                    mock.requests.append(('COMPLETE', key))
                    upload = mock.uploads.get(upload_id)
                if upload is None or upload['key'] != key:
                    return self.error(404, 'NoSuchUpload', 'the upload does not exist')
                if mock.error_in_200_suffix and key.endswith(mock.error_in_200_suffix):
                    return self.reply(
                        200,
                        b'<Error><Code>InternalError</Code>'
                        b'<Message>completion failed</Message></Error>')
                try:
                    root = ET.fromstring(body)
                    listed = [(int(element.findtext('PartNumber')),
                               element.findtext('ETag'))
                              for element in root.findall('Part')]
                except (ET.ParseError, TypeError, ValueError):
                    return self.error(400, 'MalformedXML', 'the completion body is not usable')
                with mock.lock:
                    uploaded = sorted(upload['parts'])
                    if [number for number, _ in listed] != uploaded:
                        return self.error(400, 'InvalidPart',
                                          'the completion does not list every part')
                    for number, etag in listed:
                        if upload['parts'][number]['etag'] != etag:
                            return self.error(400, 'InvalidPart',
                                              'the completion names a wrong ETag')
                    data = b''.join(upload['parts'][number]['data'] for number in uploaded)
                    etag = '"' + sha256(data) + f'-{len(uploaded)}"'
                    mock.objects[key] = {
                        'data': data,
                        'etag': etag,
                        'checksum': base64_sha256(data),
                    }
                    mock.commit_log.append(('object', key))
                    mock.completed.append({
                        'key': key,
                        'parts': [(number, len(upload['parts'][number]['data']))
                                  for number in uploaded],
                    })
                    del mock.uploads[upload_id]
                response = (f'<CompleteMultipartUploadResult>'
                            f'<Bucket>{BUCKET}</Bucket>'
                            f'<Key>{xml_escape(key)}</Key>'
                            f'<ETag>{xml_escape(etag)}</ETag>'
                            f'</CompleteMultipartUploadResult>')
                self.reply(200, response.encode(),
                           {'Content-Type': 'application/xml', 'ETag': etag})

            def do_PUT(self):
                body = self.read_body()
                parsed = self.check(body)
                if parsed is None:
                    return
                _, key, query = parsed
                if 'uploadId' in query and 'partNumber' in query:
                    try:
                        number = int(query['partNumber'][0])
                    except ValueError:
                        return self.error(400, 'InvalidArgument', 'bad part number')
                    return self.upload_part(key, query['uploadId'][0], number, body)
                if 'uploadId' in query:
                    return self.error(400, 'InvalidRequest', 'partNumber is required')
                with mock.lock:
                    mock.requests.append(('PUT', key))
                    if self.headers.get('If-None-Match') == '*' and mock.objects.get(key) is not None:
                        return self.error(412, 'PreconditionFailed',
                                          'the object already exists')
                    etag = '"' + sha256(body) + '"'
                    mock.objects[key] = {
                        'data': body,
                        'etag': etag,
                        'checksum': base64_sha256(body),
                    }
                    mock.commit_log.append(('manifest', key))
                self.reply(200, b'', {
                    'ETag': etag,
                    'x-amz-checksum-sha256': base64_sha256(body),
                })

            def upload_part(self, key, upload_id, number, body):
                with mock.lock:
                    mock.inflight += 1
                    mock.max_inflight = max(mock.max_inflight, mock.inflight)
                    mock.part_attempt_counts[(key, number)] = \
                        mock.part_attempt_counts.get((key, number), 0) + 1
                    upload = mock.uploads.get(upload_id)
                try:
                    if upload is None or upload['key'] != key:
                        return self.error(404, 'NoSuchUpload', 'the upload does not exist')
                    if mock.barrier is not None and (
                            mock.barrier_key is None or key == mock.barrier_key):
                        try:
                            mock.barrier.wait(timeout=15)
                        except threading.BrokenBarrierError:
                            pass
                    if (mock.hold_key == key and mock.hold_part_number == number
                            and not mock.held_once):
                        with mock.lock:
                            mock.held_once = True
                        mock.held.set()
                        if not mock.release.wait(30):
                            return self.error(500, 'InternalError', 'hold timed out')
                    if (mock.fail_key == key and mock.fail_part_number == number):
                        return self.error(503, 'SlowDown', 'the endpoint refuses this part')
                    response_checksum = base64_sha256(body)
                    if mock.wrong_checksum_suffix and key.endswith(mock.wrong_checksum_suffix):
                        response_checksum = base64_sha256(b'not-the-uploaded-bytes')
                    etag = '"' + sha256(body) + '"'
                    with mock.lock:
                        upload['parts'][number] = {
                            'data': body,
                            'etag': etag,
                            'checksum': base64_sha256(body),
                        }
                        mock.part_put_counts[(key, number)] = \
                            mock.part_put_counts.get((key, number), 0) + 1
                    self.reply(200, b'', {
                        'ETag': etag,
                        'x-amz-checksum-sha256': response_checksum,
                    })
                finally:
                    with mock.lock:
                        mock.inflight -= 1

            def do_DELETE(self):
                parsed = self.check(b'')
                if parsed is None:
                    return
                _, key, query = parsed
                if 'uploadId' not in query:
                    return self.error(400, 'InvalidRequest', 'uploadId is required')
                upload_id = query['uploadId'][0]
                with mock.lock:
                    mock.requests.append(('ABORT', key))
                    upload = mock.uploads.get(upload_id)
                    if upload is not None and upload['key'] == key:
                        del mock.uploads[upload_id]
                        mock.uploads_aborted.append((upload_id, key))
                    else:
                        upload = None
                if upload is None:
                    return self.error(404, 'NoSuchUpload', 'the upload does not exist')
                self.reply(204)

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
        self.omit_chunk_bytes = False
        self.profiles = root / 'profiles'
        self.runtime.mkdir(exist_ok=True)
        self.runtime.chmod(0o2750)
        self.state.mkdir(exist_ok=True)
        self.state.chmod(0o700)
        self.profiles.mkdir(exist_ok=True)
        self.profiles.chmod(0o700)
        self.write_profile(PROFILE, ACCESS_KEY, SECRET_KEY)
        self.start()

    def write_profile(self, name, access_key, secret_key, destination=None):
        path = self.profiles / f'{name}.json'
        path.write_text(json.dumps({
            'format': 'portstamp-destination-profile/1',
            'destination': destination or self.mock.destination,
            'access_key_id': access_key,
            'secret_access_key': secret_key,
        }), encoding='utf-8')
        path.chmod(0o600)
        return path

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
            '--profile-dir', str(self.profiles),
        ]
        if self.omit_chunk_bytes:
            args = [a for i, a in enumerate(args)
                    if not (a == '--chunk-bytes' or (i > 0 and args[i - 1] == '--chunk-bytes'))]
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


def handoff(uploader, files, *, profile=PROFILE, timeout=120, job=JOB, destination=None,
            receipt=None, receipt_sha256=None, file_sha256=None, acknowledge=True):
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
        'profile': profile,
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
        if acknowledge:
            send_frame(connection, {'Recorded': None})
            # The uploader clears the checkpoint after jobd's durable recording. Wait for its
            # end of the connection so a provenance check does not race that cleanup.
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


def assert_manifest(mock, files, receipt):
    entry = mock.manifest()
    assert entry is not None, 'the manifest object was never written'
    document = json.loads(entry['data'])
    assert document['format'] == MANIFEST_FORMAT, document
    assert document['visibility'] == MANIFEST_VISIBILITY, document
    assert document['job'] == JOB, document
    assert document['destination'] == mock.destination, document
    receipt_entry = document['receipt']
    assert receipt_entry['custody'] == 'receipt.json', document
    assert receipt_entry['bytes'] == len(receipt), document
    assert receipt_entry['sha256'] == sha256(receipt), document
    assert receipt_entry['key'] == object_key(receipt), document
    stored_receipt = mock.object(receipt_entry['key'])
    assert stored_receipt is not None and stored_receipt['data'] == receipt, receipt_entry
    assert 'parts' not in receipt_entry, receipt_entry
    assert len(document['files']) == len(files), document
    for index, (title, data) in enumerate(files):
        file = document['files'][index]
        assert file['custody'] == f'original/{index:04}', file
        assert file['title'] == title, file
        assert file['bytes'] == len(data), file
        assert file['sha256'] == sha256(data), file
        assert file['key'] == object_key(data), file
        assert 'parts' not in file, file
        stored = mock.object(file['key'])
        assert stored is not None and stored['data'] == data, file
    committed = {manifest_key(), receipt_entry['key']} | {
        entry['key'] for entry in document['files']}
    for key in list(mock.objects):
        assert '/part-' not in key, f'a part object exists at {key}'
        assert key in committed, f'an object outside the committed set exists at {key}'
    return document


def assert_manifest_last(mock):
    assert mock.commit_log, 'no object was written'
    assert mock.commit_log[-1] == ('manifest', manifest_key()), mock.commit_log[-5:]
    assert sum(1 for kind, _ in mock.commit_log if kind == 'manifest') == 1, mock.commit_log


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


def receipt_from(mock):
    document = json.loads(mock.manifest()['data'])
    stored = mock.object(document['receipt']['key'])
    assert stored is not None
    return stored['data']


def completed_for(mock, key):
    return next((entry for entry in mock.completed if entry['key'] == key), None)


def checkpoint_progress(uploader, digest):
    """Returns the s3 progress record for one object, if a valid one exists."""
    for path in uploader.state.rglob('s3-*.json'):
        try:
            progress = json.loads(path.read_text())
            if progress['key'].endswith(digest):
                return progress
        except (OSError, ValueError, KeyError):
            pass
    return None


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
        assert any(method == 'GET' for method, _ in mock.requests)
        committed = {manifest_key(), document['receipt']['key']} | {
            entry['key'] for entry in document['files']}
        assert set(mock.objects) == committed, mock.objects
        assert len(mock.completed) == len(files) + 1, mock.completed
        assert_clean_provenance(uploader)
        print('PASS: each original and the receipt is one native multipart object, the manifest '
              'is written last naming final whole objects, and every request is SigV4-signed',
              flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_empty_file(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    files = [('empty.bin', b''), ('small.txt', b'x')]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        document = assert_manifest(mock, files, receipt_from(mock))
        empty = document['files'][0]
        assert empty['bytes'] == 0, empty
        assert empty['sha256'] == EMPTY_SHA256, empty
        assert mock.object(empty['key'])['data'] == b'', empty
        completed = completed_for(mock, empty['key'])
        assert completed == {'key': empty['key'], 'parts': [(1, 0)]}, completed
        assert_manifest_last(mock)
        print('PASS: an empty original completes as one zero-byte multipart object with the empty '
              'SHA-256 and still commits through the manifest', flush=True)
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
        sizes = []
        for entry, (_, data) in zip(document['files'], files):
            completed = completed_for(mock, entry['key'])
            assert completed is not None, entry
            sizes.append([size for _, size in completed['parts']])
            assert mock.object(entry['key'])['data'] == data, entry
        assert sizes == [[CHUNK_BYTES - 1], [CHUNK_BYTES], [CHUNK_BYTES, 1]], sizes
        assert_manifest_last(mock)
        print('PASS: exact part sizes, a short first part and a one-byte final part are planned, '
              'uploaded and completed as one object each', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_concurrent_parts(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 4
    key = object_key(data)
    files = [('four-parts.bin', data)]
    mock.barrier = threading.Barrier(2)
    mock.barrier_key = key
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        assert mock.max_inflight == 2, mock.max_inflight
        assert sum(count for (part_key, _), count in mock.part_put_counts.items()
                   if part_key == key) == 4, mock.part_put_counts
        assert mock.object(key)['data'] == data, 'the object was not one completed assembly'
        assert_manifest_last(mock)
        print('PASS: two transport parts are in flight at once, the object appears only at '
              'completion, and the manifest still follows every object', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_resume_after_kill(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 3
    key = object_key(data)
    files = [('three-parts.bin', data)]
    mock.hold_key = key
    mock.hold_part_number = 2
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
        poll(lambda: 1 in mock.stored_part_numbers(key), timeout=10)

        def part_one_is_durable():
            for path in uploader.state.rglob('s3-*.json'):
                try:
                    progress = json.loads(path.read_text())
                    if 1 in progress['done']:
                        return True
                except (OSError, ValueError, KeyError):
                    pass
            return False

        poll(part_one_is_durable, timeout=10)
        uploader.kill()
        mock.release.set()
        thread.join(timeout=10)
        assert connection_error, 'the killed attempt did not fail on the wire'
        # The mock stores the released part even though its client is gone, so the retry can
        # reconcile it from ListParts.
        poll(lambda: 2 in mock.stored_part_numbers(key), timeout=10)
        uploader.start()

        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        assert mock.list_calls, 'the retry did not reconcile the existing multipart session'
        assert mock.part_put_counts.get((key, 1)) == 1, mock.part_put_counts
        assert mock.part_put_counts.get((key, 2)) == 1, mock.part_put_counts
        assert mock.object(key)['data'] == data, 'the resumed object does not hold the bytes'
        assert not mock.uploads, mock.uploads
        assert_manifest_last(mock)
        print('PASS: a killed attempt resumes its multipart session from ListParts, skips the '
              'parts the endpoint already stored, and completes the one object', flush=True)
    finally:
        mock.release.set()
        uploader.close()
        jobd.close()


def prove_mismatched_part_reuploaded(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 3
    key = object_key(data)
    files = [('three-parts.bin', data)]
    mock.hold_key = key
    mock.hold_part_number = 2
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
        poll(lambda: 1 in mock.stored_part_numbers(key), timeout=10)
        progress = poll(lambda: checkpoint_progress(uploader, sha256(data)), timeout=10)
        uploader.kill()
        mock.release.set()
        thread.join(timeout=10)
        assert connection_error, 'the killed attempt did not fail on the wire'
        poll(lambda: 2 in mock.stored_part_numbers(key), timeout=10)
        # The endpoint now reports a part whose stored size contradicts the plan. Size is the
        # reconciliation criterion, so the retry must re-upload it instead of trusting it.
        with mock.lock:
            upload = mock.uploads[progress['upload_id']]
            upload['parts'][2]['data'] = b'X'
        uploader.start()

        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        assert mock.list_calls, 'the retry did not reconcile the existing multipart session'
        assert mock.part_put_counts.get((key, 2)) == 2, mock.part_put_counts
        assert mock.part_put_counts.get((key, 1)) == 1, mock.part_put_counts
        assert mock.object(key)['data'] == data, 'the re-uploaded part was not committed'
        assert_manifest_last(mock)
        print('PASS: a stored part whose size contradicts the plan is not trusted; it is '
              're-uploaded and the completed object holds the exact bytes', flush=True)
    finally:
        mock.release.set()
        uploader.close()
        jobd.close()


def prove_list_parts_pagination(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 6
    key = object_key(data)
    files = [('six-parts.bin', data)]
    mock.hold_key = key
    mock.hold_part_number = 5
    mock.list_page_size = 2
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
        poll(lambda: len(mock.stored_part_numbers(key)) >= 4, timeout=10)
        uploader.kill()
        mock.release.set()
        thread.join(timeout=10)
        assert connection_error, 'the killed attempt did not fail on the wire'
        poll(lambda: len(mock.stored_part_numbers(key)) >= 5, timeout=10)
        uploader.start()

        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        markers = [marker for part_key, marker in mock.list_calls if part_key == key]
        assert len(markers) >= 2, mock.list_calls
        assert markers == sorted(set(markers)), markers
        assert markers[0] == 0, markers
        for number in range(1, 5):
            assert mock.part_put_counts.get((key, number)) == 1, mock.part_put_counts
        assert mock.object(key)['data'] == data, 'the paginated resume did not complete'
        assert not mock.uploads, mock.uploads
        assert_manifest_last(mock)
        print('PASS: ListParts pagination is followed across pages with an advancing marker and '
              'every stored part is skipped', flush=True)
    finally:
        mock.release.set()
        uploader.close()
        jobd.close()


def prove_missing_upload_recreated(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 3
    key = object_key(data)
    files = [('three-parts.bin', data)]
    mock.hold_key = key
    mock.hold_part_number = 2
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
        poll(lambda: 1 in mock.stored_part_numbers(key), timeout=10)

        def old_upload_id():
            for path in uploader.state.rglob('s3-*.json'):
                try:
                    progress = json.loads(path.read_text())
                    if progress['key'].endswith(sha256(data)):
                        return progress['upload_id']
                except (OSError, ValueError, KeyError):
                    pass
            return None

        upload_id = poll(old_upload_id, timeout=10)
        uploader.kill()
        mock.release.set()
        thread.join(timeout=10)
        assert connection_error, 'the killed attempt did not fail on the wire'
        # Drop the session behind the checkpoint's back: the retry must see NoSuchUpload and
        # create a fresh upload instead of reusing or silently forgetting the dead id.
        with mock.lock:
            assert mock.uploads.pop(upload_id) is not None, upload_id
        uploader.start()

        finished = handoff(uploader, files)
        assert finished['digest'] is not None, finished
        assert len([entry for entry in mock.uploads_created if entry[1] == key]) >= 2, \
            mock.uploads_created
        assert mock.part_put_counts.get((key, 1)) == 2, mock.part_put_counts
        assert mock.object(key)['data'] == data, 'the fresh upload did not complete'
        assert_manifest_last(mock)
        print('PASS: a checkpointed upload id the endpoint no longer knows is treated as gone '
              'and a fresh multipart session is created', flush=True)
    finally:
        mock.release.set()
        uploader.close()
        jobd.close()


def prove_object_not_gettable_before_complete(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = bytes(range(256)) * (CHUNK_BYTES // 256) * 3
    key = object_key(data)
    files = [('three-parts.bin', data)]
    mock.hold_key = key
    mock.hold_part_number = 3
    result = []
    errors = []

    def run():
        try:
            result.append(handoff(uploader, files, timeout=30))
        except (EOFError, OSError, AssertionError) as error:
            errors.append(error)

    try:
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        assert mock.held.wait(30), 'the attempt never reached the held part'
        status, body = signed_raw(mock, 'GET', key)
        assert status == 404, (status, body)
        assert mock.object(key) is None, 'the final object exists before completion'
        old_part = (f'{PREFIX}/.pending/job-{JOB}/objects/{sha256(data)}/part-000001')
        status, _ = signed_raw(mock, 'GET', old_part)
        assert status == 404, status
        assert not any('/part-' in name for name in mock.objects), mock.objects
        assert completed_for(mock, key) is None, mock.completed
        mock.release.set()
        thread.join(timeout=30)
        assert not errors, errors
        assert result and result[0]['digest'] is not None, result
        status, body = signed_raw(mock, 'GET', key)
        assert status == 200 and body == data, (status, len(body))
        assert_manifest_last(mock)
        print('PASS: the object does not exist before CompleteMultipartUpload, no part is '
              'separately GET-able, and the final object is one exact readback', flush=True)
    finally:
        mock.release.set()
        uploader.close()
        jobd.close()


def prove_abort_on_failure(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = b'an endpoint that refuses one transport part\n' * 30
    key = object_key(data)
    files = [('notes.txt', data)]
    mock.fail_key = key
    mock.fail_part_number = 1
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert '503' in finished['detail'] or 'SlowDown' in finished['detail'], finished
        assert mock.part_attempt_counts.get((key, 1)) == 4, mock.part_attempt_counts
        aborted = [entry for entry in mock.uploads_aborted if entry[1] == key]
        assert aborted, mock.uploads_aborted
        assert not mock.uploads, 'the failed multipart session was not aborted'
        assert mock.object(key) is None, 'a failed upload created an object'
        assert_no_manifest(mock)
        poll(lambda: not list(uploader.state.rglob('s3-*.json')), timeout=10)
        print('PASS: a failing part is attempted a bounded number of times and the session is '
              'aborted before its checkpoint is dropped', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_wrong_checksum(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = b'the destination contradicts this part\n' * 20
    key = object_key(data)
    mock.wrong_checksum_suffix = f'/{sha256(data)}'
    files = [('notes.txt', data)]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert 'checksum' in finished['detail'].lower() or \
            'sha-256' in finished['detail'].lower(), finished
        assert_no_manifest(mock)
        assert mock.object(key) is None, 'a checksum mismatch still published an object'
        assert any(entry[1] == key for entry in mock.uploads_aborted), mock.uploads_aborted
        assert SECRET_KEY not in finished['detail'], finished
        print('PASS: a part checksum that contradicts the uploaded bytes fails closed, aborts the '
              'session and never commits a manifest', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_error_inside_200(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    data = b'the endpoint answers 200 with an error document\n'
    key = object_key(data)
    mock.error_in_200_suffix = f'/{sha256(data)}'
    files = [('notes.txt', data)]
    try:
        finished = handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert 'inside HTTP 200' in finished['detail'], finished
        assert_no_manifest(mock)
        assert mock.object(key) is None, 'a completion error still published an object'
        assert any(entry[1] == key for entry in mock.uploads_aborted), mock.uploads_aborted
        print('PASS: an error document inside HTTP 200 from CompleteMultipartUpload is parsed '
              'and refused, and the session is aborted', flush=True)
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
    key = manifest_key()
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


def preflight(uploader, *, profile=PROFILE, destination=None, nonce=None, timeout=30):
    nonce = nonce or os.urandom(16).hex()
    frame = {'Preflight': {
        'nonce': nonce,
        'profile': profile,
        'destination': destination or uploader.mock.destination,
    }}
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    connection.connect(os.fspath(uploader.socket))
    try:
        send_frame(connection, frame)
        reply = receive_frame(connection)
    finally:
        connection.close()
    assert 'PreflightResult' in reply, reply
    return reply['PreflightResult']


def prove_preflight_read_only(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    try:
        before = len(mock.requests)
        outcome = preflight(uploader)
        assert outcome['verdict'] == 'pass', outcome
        assert outcome['scheme'] == 's3' and outcome['profile'] == PROFILE, outcome
        assert outcome['destination'] == mock.destination, outcome
        evidence = json.loads(outcome['evidence'])
        assert outcome['evidence_sha256'] == sha256(outcome['evidence'].encode()), outcome
        assert evidence['scheme'] == 's3' and evidence['status'] == 200, evidence
        during = mock.requests[before:]
        assert during and all(method in ('LIST', 'HEAD') for method, _ in during), during
        assert not any(method in ('PUT', 'CREATE', 'COMPLETE', 'ABORT')
                       for method, _ in during), during
        assert not mock.uploads and not mock.uploads_created, mock.uploads
        assert mock.manifest() is None
        print('PASS: the S3 preflight is a signed read-only list/head with no multipart init, '
              'put or manifest', flush=True)

        # A profile is bound to its configured destination: a preflight for another destination
        # is refused even with a valid credential.
        before = len(mock.requests)
        wrong = preflight(uploader, destination='s3://another-bucket/other-prefix')
        assert wrong['verdict'] == 'refused' and 'another destination' in wrong['detail'], wrong
        assert len(mock.requests) == before, mock.requests[before:]
        print('PASS: a profile is refused for a destination other than the one it was written for',
              flush=True)

        # The uploader refuses a nonce it has already answered.
        nonce = os.urandom(16).hex()
        first = preflight(uploader, nonce=nonce)
        assert first['verdict'] == 'pass', first
        replay = preflight(uploader, nonce=nonce)
        assert replay['verdict'] == 'refused' and 'already used' in replay['detail'], replay
        print('PASS: a preflight nonce is single-use at the uploader', flush=True)

        # Unknown schemes are refused before a profile or credential is used.
        before = len(mock.requests)
        unknown = preflight(uploader, profile='missing', destination='ftp://example/x')
        assert unknown['verdict'] == 'refused', unknown
        assert len(mock.requests) == before, mock.requests[before:]
        print('PASS: an unknown scheme is refused before any credential or endpoint is touched',
              flush=True)

        # A profile whose stored credential the endpoint refuses fails closed without leaking it.
        uploader.write_profile('bad-s3', ACCESS_KEY, 'wrong-secret-fixture')
        uploader.close()
        uploader.start()
        bad = preflight(uploader, profile='bad-s3')
        assert bad['verdict'] == 'refused', bad
        assert 'wrong-secret-fixture' not in bad['detail'], bad
        assert 'wrong-secret-fixture' not in bad['evidence'], bad
        log = (uploader.root / 'uploader.log').read_bytes()
        assert b'wrong-secret-fixture' not in log, log
        profile = uploader.profiles / 'bad-s3.json'
        assert profile_stat_mode(profile) == 0o600, oct(profile_stat_mode(profile))
        print('PASS: a refused profile credential fails the S3 preflight without reaching a log '
              'or the evidence', flush=True)

        # Startup refuses a group/world-readable profile and a destination carrying userinfo
        # before any advertisement exists.
        mode_bad = uploader.write_profile('mode-bad', ACCESS_KEY, 'wrong-secret-fixture')
        mode_bad.chmod(0o644)
        text = expect_start_refused(uploader, '0600 or 0400', 'wrong-secret-fixture')
        assert 'wrong-secret-fixture' not in text, text
        mode_bad.chmod(0o600)
        mode_bad.unlink()
        dest_bad = uploader.write_profile(
            'dest-bad', ACCESS_KEY, 'wrong-secret-fixture',
            destination='oci://user:wrong-secret-fixture@registry.example/repo')
        text = expect_start_refused(uploader, 'unsupported URL components', 'wrong-secret-fixture')
        assert 'wrong-secret-fixture' not in text, text
        dest_bad.unlink()
        uploader.start()
        print('PASS: uploader startup refuses a 0644 profile and a destination carrying userinfo '
              'without advertising or logging the secret', flush=True)
    finally:
        uploader.close()
        jobd.close()


def expect_start_refused(uploader, needle, secret):
    uploader.close()
    try:
        uploader.start()
    except AssertionError as error:
        text = str(error)
        assert needle in text, text
        return text
    raise AssertionError(f'uploader started despite {needle}')


def profile_stat_mode(path):
    return path.stat().st_mode & 0o777


def prove_bad_credential(root, mock):
    jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = Uploader(root, mock, jobd)
    files = [('notes.txt', b'wrong secret proof\n')]
    uploader.write_profile('bad-s3', ACCESS_KEY, 'wrong-secret-fixture')
    uploader.close()
    uploader.start()
    try:
        finished = handoff(uploader, files, profile='bad-s3')
        assert finished['digest'] is None, finished
        assert '403' in finished['detail'], finished
        assert 'wrong-secret-fixture' not in finished['detail'], finished
        assert_no_manifest(mock)
        assert not mock.uploads_created, mock.uploads_created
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
        prove_mismatched_part_reuploaded,
        prove_list_parts_pagination,
        prove_missing_upload_recreated,
        prove_object_not_gettable_before_complete,
        prove_abort_on_failure,
        prove_wrong_checksum,
        prove_error_inside_200,
        prove_custody_drift,
        prove_bad_credential,
        prove_preflight_read_only,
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
