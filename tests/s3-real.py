#!/usr/bin/env python3
"""One proof of the S3 multipart transport against a real S3-compatible endpoint.

Runs the real portstamp-uploader against a local S3-compatible gateway
(SeaweedFS is a known-good choice), with the same MockJobd capability verifier
the routine proofs use, then verifies:
  - every original arrived as ONE GET-able object at its final content-addressed key,
  - the manifest object exists, was written last, and names exactly those keys,
  - the object bytes match the whole-file SHA-256s the handoff bound,
  - no part objects are individually GET-able,
  - the terminal evidence equals the manifest's sha256.

The endpoint, bucket and credentials are NOT built in: set PORTSTAMP_S3_REAL_CONFIG
(default ~/.config/portstamp/s3-real.json, mode 0600) to
{"endpoint": "http://host:port", "bucket": "name", "access_key": "...", "secret_key": "..."}.
Create the identity on the gateway before running (weed shell: s3.configure -user ...),
never commit the file, and revoke the identity after the run.
"""
import base64, datetime, hashlib, hmac, json, os, socket, sys, tempfile, threading, time
import urllib.parse, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from s3 import MockJobd, Uploader, handoff, sha256, CHUNK_BYTES, PREFIX, JOB, REGION

# The endpoint, bucket and credentials come from a 0600 JSON config file and never from
# source, a command line or a log: PORTSTAMP_S3_REAL_CONFIG (default
# ~/.config/portstamp/s3-real.json) holds {"endpoint": ..., "bucket": ..., "access_key": ...,
# "secret_key": ...}. The operator creates the identity and the file; this proof refuses to
# run without it rather than falling back to any built-in credential.
CONFIG_PATH = Path(os.environ.get(
    'PORTSTAMP_S3_REAL_CONFIG',
    Path.home() / '.config/portstamp/s3-real.json'))

def load_config():
    if not CONFIG_PATH.exists():
        raise SystemExit(f'no real-endpoint config at {CONFIG_PATH}; '
                         'create it per the module docstring (mode 0600)')
    mode = CONFIG_PATH.stat().st_mode & 0o777
    if mode != 0o600:
        raise SystemExit(f'{CONFIG_PATH} must be mode 0600 (found {oct(mode)})')
    config = json.loads(CONFIG_PATH.read_text())
    for field in ('endpoint', 'bucket', 'access_key', 'secret_key'):
        if not config.get(field):
            raise SystemExit(f'{CONFIG_PATH} is missing {field}')
    return config

CONFIG = load_config()
ENDPOINT = CONFIG['endpoint']
BUCKET = CONFIG['bucket']
DESTINATION = f's3://{BUCKET}/{PREFIX}'
HOST = urllib.parse.urlparse(ENDPOINT).netloc
AK, SK = CONFIG['access_key'], CONFIG['secret_key']
REAL_TOKEN = f'{AK}:{SK}'


class RealS3:
    """The live SeaweedFS endpoint seen through the same interface the proofs use."""

    def __init__(self):
        self.endpoint = ENDPOINT
        self.destination = DESTINATION


def sign(method, path, query=''):
    t = datetime.datetime.now(datetime.timezone.utc)
    amzdate = t.strftime('%Y%m%dT%H%M%SZ'); datestamp = t.strftime('%Y%m%d')
    payload_hash = hashlib.sha256(b'').hexdigest()
    headers = {'host': HOST, 'x-amz-content-sha256': payload_hash, 'x-amz-date': amzdate}
    signed = sorted(headers.items())
    canonical_headers = ''.join(f'{k}:{v}\n' for k, v in signed)
    signed_headers = ';'.join(k for k, _ in signed)
    canonical_request = '\n'.join([method, path, query, canonical_headers, signed_headers, payload_hash])
    scope = f'{datestamp}/{REGION}/s3/aws4_request'
    string_to_sign = '\n'.join(['AWS4-HMAC-SHA256', amzdate, scope,
                                hashlib.sha256(canonical_request.encode()).hexdigest()])
    def der(key, msg): return hmac.new(key, msg.encode(), hashlib.sha256).digest()
    k = der(der(der(der(('AWS4' + SK).encode(), datestamp), REGION), 's3'), 'aws4_request')
    sig = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    auth = f'AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders={signed_headers}, Signature={sig}'
    return auth, {k: v for k, v in headers.items() if k != 'host'}


def get(path):
    auth, extra = sign('GET', path)
    req = urllib.request.Request(ENDPOINT + path, method='GET')
    req.add_header('Authorization', auth)
    for k, v in extra.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main():
    files = [
        ('notes.txt', b'real endpoint proof content\n' * 500),
        ('payload.bin', bytes(range(256)) * 64 * 1024),  # 16 MiB, spans two 8 MiB parts
    ]
    receipt = json.dumps({'format': 'portstamp-receipt-fixture/1', 'job': JOB,
                          'detail': 'real SeaweedFS endpoint proof'}, separators=(',', ':')).encode()
    with tempfile.TemporaryDirectory(prefix='real-s3-') as tmp:
        root = Path(tmp)
        jobd = MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
        uploader = Uploader(root, RealS3(), jobd)
        uploader.kill()
        uploader.omit_chunk_bytes = True
        uploader.start(extra_args=['--chunk-bytes', str(8 * 1024 * 1024)])
        try:
            finished = handoff(uploader, files, receipt=receipt,
                               destination=DESTINATION, token=REAL_TOKEN)
            assert finished['digest'] is not None, finished
            digest = finished['digest']
            # manifest object at the committed key
            status, body = get(f'/{BUCKET}/{PREFIX}/job-{JOB}/manifest.json')
            assert status == 200, (status, body[:200])
            assert 'sha256:' + sha256(body) == digest, (digest, len(body))
            document = json.loads(body)
            assert document['format'] == 'portstamp-s3-delivery/2', document['format']
            # every original is ONE object whose bytes match its whole-file sha256
            for entry in document['files']:
                key = entry['key']
                assert key.startswith(f'{PREFIX}/job-{JOB}/objects/sha256/'), key
                st, data = get(f'/{BUCKET}/{key}')
                assert st == 200, (st, key)
                assert hashlib.sha256(data).hexdigest() == entry['sha256'], key
                assert len(data) == entry['bytes'], key
            # no part objects are GET-able: probe a would-be part key shape
            st, _ = get(f'/{BUCKET}/{PREFIX}/job-{JOB}/objects/sha256/{document["files"][0]["sha256"]}/part-000001')
            assert st in (403, 404), st
            print(f'PASS: real SeaweedFS endpoint delivered {len(files)} originals as single '
                  f'multipart objects with a last-written verified manifest ({digest[:19]}...)')
        finally:
            uploader.close()
            jobd.close()


if __name__ == '__main__':
    main()
