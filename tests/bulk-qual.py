#!/usr/bin/env python3
"""Bulk-lane transport qualification at real size, per the README qualification gates.

For each transport (nfs, s3, oci) this drives the REAL release uploader against a
real-size original and records, as evidence rows on stdout (JSONL):
  - upload: wall time and throughput for one full delivery of the fixture,
  - resume: a second delivery of the SAME job whose uploader was SIGKILLed only after
    its checkpoint recorded durable partial progress (the driver observes the
    checkpoint file, not a timer); the restart resumes from that state,
  - readback: a full consumer-side pass over the delivered bytes verifying the
    whole-file SHA-256 the handoff bound, for every backend.

One delivery per phase, per backend: the resumed attempt IS the killed attempt's
delivery, continued — the uploader's state directory is kept across the kill so the
checkpoint (keyed by request_id + destination + manifest) is what resumes, never a
fresh re-delivery. Destinations are cleaned by the caller between legs; disk holds
one destination copy plus the fixture at a time.

Credentials/destinations come from a 0600 JSON config (never arguments in logs):
  PORTSTAMP_BULK_QUAL_CONFIG (default ~/.config/portstamp/bulk-qual.json):
    {"fixture": "/path/to/original-0000",
     "fixture_sha256": "..." (optional, .sha256 sidecar used otherwise),
     "workdir": "/var/tmp/bulk-qual/work" (checkpoint state survives here),
     "nfs_root": "/mnt/where/the/export/is/mounted",
     "s3_endpoint": "http://127.0.0.1:19000", "s3_bucket": "name",
     "s3_access_key": "...", "s3_secret_key": "...",
     "oci_url": "oci://host:port/repository", "oci_user": "...", "oci_password": "..."}
Only the keys a requested leg needs are required.
"""
import base64, datetime, hashlib, hmac, json, os, shutil, signal, socket, struct, sys, tempfile, time
import urllib.parse, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from s3 import (MockJobd, Uploader, handoff, sha256, poll, send_frame, receive_frame)

MIB = 1024 * 1024
JOB = int(os.environ.get('PORTSTAMP_BULK_QUAL_JOB', '900001'))
# unique job numbering per campaign: destination prefixes are job-scoped, so two runs
# sharing a job id collide (a leftover manifest makes the adapter correctly refuse)
CHUNK_BYTES = int(os.environ.get('PORTSTAMP_BULK_QUAL_CHUNK_BYTES', 128 * MIB))
# the transport chunk, not a scanner chunk; overridable so a small shape-test fixture
# still spans several chunks
REGION = 'us-east-1'
CONFIG_PATH = Path(os.environ.get(
    'PORTSTAMP_BULK_QUAL_CONFIG',
    Path.home() / '.config/portstamp/bulk-qual.json'))
CHECKPOINT_POLL = 0.2            # seconds between checkpoint observations


def load_config(legs):
    if not CONFIG_PATH.exists():
        raise SystemExit(f'no config at {CONFIG_PATH} (mode 0600, see module docstring)')
    mode = CONFIG_PATH.stat().st_mode & 0o777
    if mode != 0o600:
        raise SystemExit(f'{CONFIG_PATH} must be mode 0600 (found {oct(mode)})')
    config = json.loads(CONFIG_PATH.read_text())
    required = {'nfs': ('fixture', 'workdir', 'nfs_root'),
                's3': ('fixture', 'workdir', 's3_endpoint', 's3_bucket',
                       's3_access_key', 's3_secret_key'),
                'oci': ('fixture', 'workdir', 'oci_url', 'oci_user', 'oci_password')}
    for leg in legs:
        for field in required[leg]:
            if not config.get(field):
                raise SystemExit(f'{CONFIG_PATH} is missing {field} (needed by the {leg} leg)')
    return config


def emit(row):
    row['leg'] = getattr(emit, 'leg', None)
    print(json.dumps(row, sort_keys=True), flush=True)


def fixture_digest(config):
    recorded = config.get('fixture_sha256')
    if recorded:
        return recorded
    sidecar = Path(config['fixture'] + '.sha256')
    if sidecar.exists():
        return sidecar.read_text().split()[0]
    raise SystemExit('fixture digest unknown: set fixture_sha256 or write a .sha256 sidecar')


class DestDir:
    """A destination seen through the same interface the proofs' mocks use."""

    def __init__(self, destination, endpoint=None):
        self.destination = destination
        self.endpoint = endpoint or 'http://127.0.0.1:9'


class LegContext:
    """One delivery per job: destination, credentials, and persistent state.

    The state directory lives under the configured workdir and is kept across the
    kill; the uploader's checkpoint (keyed by request_id + destination +
    manifest_sha256) is what the restarted process resumes from.
    """

    def __init__(self, leg, config, job):
        self.leg = leg
        self.config = config
        self.job = job
        self.work = Path(config['workdir']) / f'{leg}-job-{job}'
        self.work.mkdir(parents=True, exist_ok=True)
        self.runtime = self.work / 'uploader'
        self.state = self.work / 'private-state'
        self.runtime.mkdir(exist_ok=True)
        self.runtime.chmod(0o2750)
        self.state.mkdir(exist_ok=True)
        self.state.chmod(0o700)
        self.log = self.work / 'uploader.log'
        if leg == 'nfs':
            (Path(config['nfs_root']) / leg).mkdir(parents=True, exist_ok=True)
            self.destination = f"nfs://{config['nfs_root']}/{leg}"
        elif leg == 's3':
            self.destination = f"s3://{config['s3_bucket']}/{leg}"
        else:
            self.destination = config['oci_url']

    def token(self):
        if self.leg == 'nfs':
            return 'unused:nfs'
        if self.leg == 's3':
            return f"{self.config['s3_access_key']}:{self.config['s3_secret_key']}"
        return f"{self.config['oci_user']}:{self.config['oci_password']}"

    def uploader(self, jobd):
        """A harness Uploader bound to this context's persistent runtime and state."""
        uploader = Uploader.__new__(Uploader)
        uploader.root = self.work
        uploader.runtime = self.runtime
        uploader.state = self.state
        uploader.socket = self.runtime / 'uploader.sock'
        uploader.log = self.log
        uploader.jobd = jobd
        uploader.mock = DestDir(self.destination, self.config.get('s3_endpoint')
                                if self.leg == 's3' else None)
        uploader.proc = None
        uploader.omit_endpoint = self.leg != 's3'
        uploader.omit_chunk_bytes = True
        uploader.start(extra_args=['--chunk-bytes', str(CHUNK_BYTES)])
        return uploader

    def checkpoint_files(self):
        """Progress records the uploader durably wrote for this delivery."""
        found = []
        for name in os.listdir(self.state):
            if name.startswith(('.tmp-',)):
                continue
            path = self.state / name
            if path.is_dir():
                for inner in os.listdir(path):
                    if inner.endswith('.json'):
                        found.append(path / inner)
        return found


def attempt(ctx, digest, fixture_stat, *, kill_on_progress=False):
    """One handoff attempt through a fresh uploader process on the persistent state.

    kill_on_progress: SIGKILL the uploader once its checkpoint directory holds a
    durable progress record for the original (observed, not timed). Returns
    (finished_message_or_None, killed_after_bytes).
    """
    config = ctx.config
    jobd = MockJobd(ctx.work / f'jobd-{time.time_ns()}.sock', 'f' * 64,
                    int(time.time()) + 4 * 3600)
    uploader = ctx.uploader(jobd)
    try:
        handle = open(config['fixture'], 'rb')
        rows = [{'name': 'original/0000', 'title': 'bulk-qual-fixture',
                 'bytes': fixture_stat.st_size, 'sha256': digest}]
        receipt = json.dumps({'format': 'portstamp-receipt-fixture/1', 'job': ctx.job,
                              'detail': f'bulk qualification {ctx.leg} leg job {ctx.job}'},
                             separators=(',', ':')).encode()
        expires = int(time.time()) + 3600
        jobd.manifest_sha256 = 'f' * 64
        jobd.expires_unix = expires
        created, name = tempfile.mkstemp(prefix='bulk-receipt-')
        os.close(created)
        Path(name).write_bytes(receipt)
        receipt_handle = open(name, 'rb')
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(3600)
        connection.connect(os.fspath(uploader.socket))
        killed_bytes = None
        try:
            header = {'job': ctx.job, 'request_id': 'e' * 64, 'job_request': 'bulk-qual',
                      'capability': 'a' * 64, 'destination': ctx.destination,
                      'expires_unix': expires, 'manifest_sha256': 'f' * 64,
                      'receipt_sha256': sha256(receipt), 'receipt_bytes': len(receipt),
                      'policy_id': 'bulk-qual', 'approver_key_sha256': 'b' * 64,
                      'token': ctx.token(), 'original_count': 1}
            send_frame(connection, {'Header': header})
            send_frame(connection, {'Receipt': {'bytes': len(receipt), 'sha256': sha256(receipt)}},
                       [receipt_handle.fileno()])
            send_frame(connection, {'Files': {'files': rows}}, [handle.fileno()])
            send_frame(connection, {'End': None})
            accepted = receive_frame(connection)
            assert 'Accepted' in accepted, accepted
            if kill_on_progress:
                # Kill only after the checkpoint durably records partial progress of the
                # payload: the observed record, not a timer, decides the moment.
                def durable_progress():
                    for record in ctx.checkpoint_files():
                        # only the original's progress counts: the receipt's own record
                        # appears first and is not payload progress
                        try:
                            progress = json.loads(record.read_text())
                        except (OSError, ValueError):
                            continue
                        payload = progress.get('NfsProgress') or progress.get('S3Progress') \
                            or progress.get('UploadProgress') or progress
                        if not isinstance(payload, dict):
                            continue
                        location = payload.get('location', '')
                        if digest not in location and digest not in record.name:
                            continue
                        # NFS and S3 record a byte count or done-part list; an OCI blob
                        # session records confirmed/submitted byte counts instead.
                        # Durable progress first: NFS records done bytes, S3 a done-part
                        # list, an OCI session its confirmed byte count. A record's
                        # total `bytes` field says the write FINISHED, not where it
                        # is; using it as the kill trigger fires only after completion.
                        done = payload.get('done') or payload.get('confirmed')
                        if not isinstance(done, (int, list)) or not done:
                            done = payload.get('bytes')
                        if isinstance(done, int) and done > 0:
                            # Only PARTIAL progress counts: a full-size record proves
                            # the payload write already finished, so a kill then would
                            # not interrupt the delivery. (NFS writes `bytes: size` —
                            # the total — from the first chunk sync, so the fallback
                            # to that field below is exactly why the total is
                            # rejected here.)
                            if done >= fixture_stat.st_size:
                                return None
                            return done
                        if isinstance(done, list) and done:
                            return len(done)
                    return None
                killed_bytes = poll(durable_progress, timeout=3600, interval=CHECKPOINT_POLL)
                # A full-progress record must fail the run, not emit a resume row: an
                # "interruption" that killed an already-finished delivery is a false
                # gate. (A slower watcher would simply have watched the whole upload.)
                assert killed_bytes is not None, (
                    'kill gate never observed PARTIAL progress for the original: '
                    'no interruption happened')
                uploader.proc.send_signal(signal.SIGKILL)
                exit_status = uploader.proc.wait(timeout=10)
                # send_signal() silently skips an already-exited child; only the exit
                # status proves the SIGKILL landed on a live process.
                assert exit_status == -signal.SIGKILL, (
                    f'uploader exited with {exit_status} before the kill landed; '
                    'no interruption happened')
                return None, killed_bytes
            finished = receive_frame(connection)
            assert list(finished) == ['Finished'], finished
            send_frame(connection, {'Recorded': None})
            connection.settimeout(5)
            try:
                while connection.recv(1024):
                    pass
            except (TimeoutError, OSError):
                pass
            return finished['Finished'], None
        finally:
            connection.close()
            receipt_handle.close()
            handle.close()
            Path(name).unlink(missing_ok=True)
    finally:
        uploader.kill()
        jobd.close()


def readback_file(path, expected_digest, expected_size, opener=None):
    """Consumer-side full readback and hash of a delivered object."""
    h = hashlib.sha256()
    size = 0
    t0 = time.time()
    stream = opener(path) if opener else open(path, 'rb', buffering=0)
    with stream as f:
        while True:
            block = f.read(8 * MIB)
            if not block:
                break
            h.update(block)
            size += len(block)
    return {'phase': 'readback', 'bytes': size,
            'sha256': h.hexdigest(), 'matches': h.hexdigest() == expected_digest,
            'size_matches': size == expected_size, 'secs': round(time.time() - t0, 1)}


PHASE = os.environ.get('PORTSTAMP_BULK_QUAL_PHASE', 'all')  # all | baseline | resume


def run_leg(leg, config):
    emit.leg = leg
    fixture_stat = os.stat(config['fixture'])
    digest = fixture_digest(config)
    # phase 1: full upload of its own job (timed)
    if PHASE in ('all', 'baseline'):
        ctx = LegContext(leg, config, JOB + 10)
        t0 = time.time()
        finished, _ = attempt(ctx, digest, fixture_stat)
        upload_secs = time.time() - t0
        emit({'phase': 'upload', 'bytes': fixture_stat.st_size, 'chunk_bytes': CHUNK_BYTES,
              'secs': round(upload_secs, 1),
              'mib_per_s': round(fixture_stat.st_size / MIB / upload_secs, 1),
              'terminal_digest': finished['digest'],
              'detail': finished.get('detail')})
        readback(leg, config, JOB + 10, digest, fixture_stat, finished)
    # The verified baseline copy is removed before the interruption leg: the disk holds
    # one 400 GiB destination copy at a time. The evidence rows above already record it.
    if PHASE == 'all':
        cleanup_delivery(leg, config, JOB + 10)
    if PHASE in ('all', 'resume'):
        # A second full write needs the payload's worth of free space on the fixture's
        # filesystem (the destination backends live on the same volume); measured, not
        # assumed from logical deletes.
        usage = os.statvfs(os.path.dirname(os.path.abspath(config['fixture'])))
        free = usage.f_bavail * usage.f_frsize
        assert free > fixture_stat.st_size, (
            f'only {free} bytes free for a second {fixture_stat.st_size}-byte delivery; '
            'the destination did not reclaim the baseline copy')
    # phase 2: one delivery, killed on observed durable progress, resumed to completion
    if PHASE == 'baseline':
        return
    ctx = LegContext(leg, config, JOB + 11)
    _, killed_bytes = attempt(ctx, digest, fixture_stat, kill_on_progress=True)
    t0 = time.time()
    resumed, _ = attempt(ctx, digest, fixture_stat)
    resume_secs = time.time() - t0
    assert resumed['digest'] is not None, resumed
    emit({'phase': 'resume', 'killed_after_bytes': killed_bytes,
          'killed_fraction': round(killed_bytes / fixture_stat.st_size, 4),
          'secs': round(resume_secs, 1),
          'terminal_digest': resumed['digest']})
    readback(leg, config, JOB + 11, digest, fixture_stat, resumed)


def cleanup_delivery(leg, config, job):
    """Removes one delivery's destination copy after its evidence was recorded."""
    if leg == 'nfs':
        shutil.rmtree(Path(config['nfs_root']) / leg / f'job-{job}', ignore_errors=True)
    elif leg == 's3':
        s3_delete_prefix(config, f'{leg}/job-{job}')
    else:
        oci_delete_prefix(config, job)
    emit({'phase': 'cleanup', 'job': job})


def readback(leg, config, job, digest, fixture_stat, finished):
    """Consumer-side verification of the delivered bytes, per backend."""
    if leg == 'nfs':
        leg_dir = Path(config['nfs_root']) / leg
        manifest = json.loads((leg_dir / f'job-{job}' / 'manifest.json').read_text())
        row = readback_file(leg_dir / manifest['files'][0]['key'],
                            digest, fixture_stat.st_size)
        row['manifest_names'] = [f['key'] for f in manifest['files']]
    elif leg == 's3':
        row = s3_readback(config, job, digest, fixture_stat)
    else:
        row = oci_readback(config, job, digest, fixture_stat, finished)
    emit(row)
    assert row['matches'] and row['size_matches'], row


def s3_signed_get(config, key):
    """A SigV4-signed GET request object for one key."""
    return _s3_request(config, 'GET', f'/{config["s3_bucket"]}/{key}', '')


def s3_request(config, method, path, query):
    """One SigV4-signed S3 request; returns (status, body bytes)."""
    req = _s3_request(config, method, path, query)
    import urllib.error
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _s3_request(config, method, path, query):
    endpoint = config['s3_endpoint'].rstrip('/')
    host = urllib.parse.urlparse(endpoint).netloc
    ak, sk = config['s3_access_key'], config['s3_secret_key']
    now = datetime.datetime.now(datetime.timezone.utc)
    amzdate = now.strftime('%Y%m%dT%H%M%SZ'); datestamp = now.strftime('%Y%m%d')
    payload_hash = hashlib.sha256(b'').hexdigest()
    headers = {'host': host, 'x-amz-content-sha256': payload_hash, 'x-amz-date': amzdate}
    signed = sorted(headers.items())
    canonical = ''.join(f'{k}:{v}\n' for k, v in signed)
    signed_headers = ';'.join(k for k, _ in signed)
    request = '\n'.join([method, path, query, canonical, signed_headers, payload_hash])
    scope = f'{datestamp}/{REGION}/s3/aws4_request'
    string = '\n'.join(['AWS4-HMAC-SHA256', amzdate, scope,
                        hashlib.sha256(request.encode()).hexdigest()])
    def der(key_, msg): return hmac.new(key_, msg.encode(), hashlib.sha256).digest()
    k = der(der(der(der(('AWS4' + sk).encode(), datestamp), REGION), 's3'), 'aws4_request')
    sig = hmac.new(k, string.encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(f'{endpoint}{path}' + (f'?{query}' if query else ''),
                                 method=method)
    req.add_header('Authorization', f'AWS4-HMAC-SHA256 Credential={ak}/{scope}, '
                                    f'SignedHeaders={signed_headers}, Signature={sig}')
    for k2, v in headers.items():
        if k2 != 'host':
            req.add_header(k2, v)
    return req


def s3_readback(config, job, digest, fixture_stat):
    """GET the object at its final content-addressed key and hash the whole body."""
    # the manifest names the final key; fetch it first
    import urllib.error
    manifest_key = f's3/job-{job}/manifest.json'
    req = s3_signed_get(config, manifest_key)
    with urllib.request.urlopen(req, timeout=60) as r:
        manifest = json.loads(r.read())
    object_key = manifest['files'][0]['key']

    # stream the body through the hashing reader
    h = hashlib.sha256()
    size = 0
    t0 = time.time()
    with urllib.request.urlopen(s3_signed_get(config, object_key), timeout=600) as r:
        while True:
            block = r.read(8 * MIB)
            if not block:
                break
            h.update(block)
            size += len(block)
    return {'phase': 'readback', 'bytes': size, 'sha256': h.hexdigest(),
            'matches': h.hexdigest() == digest,
            'size_matches': size == fixture_stat.st_size,
            'secs': round(time.time() - t0, 1),
            'manifest_names': [f['key'] for f in manifest['files']]}


def s3_delete_prefix(config, prefix):
    """Deletes every object under a prefix, then verifies the destination reclaimed it."""
    import xml.etree.ElementTree as ET
    ns = '{http://s3.amazonaws.com/doc/2006-03-01/}'
    keys = []
    marker = ''
    while True:
        query = f'list-type=2&prefix={urllib.parse.quote(prefix)}'
        if marker:
            query += f'&start-after={urllib.parse.quote(marker)}'
        status, body = s3_request(config, 'GET', f'/{config["s3_bucket"]}', query)
        assert status == 200, (status, body[:200])
        root = ET.fromstring(body)
        page = [k.text for k in root.findall(f'{ns}Contents/{ns}Key')]
        keys += page
        truncated = root.find(f'{ns}IsTruncated')
        if truncated is not None and truncated.text == 'true' and page:
            marker = page[-1]
        else:
            break
    assert keys, f'cleanup found no objects under {prefix}: the listing is wrong'
    for key in keys:
        status, _ = s3_request(config, 'DELETE', f'/{config["s3_bucket"]}/{key}', '')
        assert status in (200, 204), (status, key)
    # a delete the destination did not reclaim is not a cleanup: re-list and require
    # the prefix to be gone, then require the backing volume's used space to have
    # dropped by at least the deleted payload
    def reclaimed():
        status, body = s3_request(config, 'GET', f'/{config["s3_bucket"]}', query)
        if status != 200:
            return None
        root = ET.fromstring(body)
        return True if not root.findall(f'{ns}Contents') else None
    poll(reclaimed, timeout=300, interval=1)
    return len(keys)


def oci_delete_prefix(config, job):
    """zot has no multi-delete API. This never deletes under a live registry: the
    storage is reset by the OPERATOR between phases (stop zot, empty its dedicated
    volume, restart) while the baseline evidence rows already record the result.
    Running the interruption phase is a separate driver invocation with
    PORTSTAMP_BULK_QUAL_PHASE=resume after that reset."""
    emit({'phase': 'cleanup-deferred', 'job': job,
          'note': 'stop zot, empty its volume, restart, then run phase=resume'})


def oci_readback(config, job, digest, fixture_stat, finished):
    """OCI readback: GET the committed manifest, then stream the bound blob layer."""
    import urllib.request
    endpoint = config['oci_url'].replace('oci+http://', 'http://').replace('oci://', 'https://')
    parsed = urllib.parse.urlparse(endpoint)
    host = parsed.netloc
    repository = parsed.path.lstrip('/')
    auth = base64.b64encode(f"{config['oci_user']}:{config['oci_password']}"
                            .encode()).decode()
    base = (f"{parsed.scheme}://{host}/v2/{repository}").rstrip('/')
    accept = 'application/vnd.oci.image.manifest.v1+json'
    # The terminal digest names the committed manifest; fetch it to find the layer
    manifest_digest = finished['digest']
    req = urllib.request.Request(f'{base}/manifests/{manifest_digest}',
                                 headers={'Accept': accept,
                                          'Authorization': f'Basic {auth}'})
    with urllib.request.urlopen(req, timeout=60) as r:
        manifest = json.loads(r.read())
    layer = manifest['layers'][0]
    # A full-stream blob GET can hit the endpoint's write i/o timeout against a hashing
    # consumer (zot cuts mid-body); ranged requests carry the same bytes without it.
    h = hashlib.sha256()
    size = 0
    t0 = time.time()
    pos = 0
    range_bytes = 4 * 1024 ** 3
    while pos < fixture_stat.st_size:
        end = min(pos + range_bytes, fixture_stat.st_size) - 1
        req = urllib.request.Request(
            f'{base}/blobs/{layer["digest"]}',
            headers={'Authorization': f'Basic {auth}',
                     'Range': f'bytes={pos}-{end}'})
        with urllib.request.urlopen(req, timeout=600) as r:
            while True:
                block = r.read(64 * MIB)
                if not block:
                    break
                h.update(block)
                size += len(block)
        pos = end + 1
    return {'phase': 'readback', 'bytes': size, 'sha256': h.hexdigest(),
            'matches': h.hexdigest() == digest,
            'size_matches': size == fixture_stat.st_size,
            'secs': round(time.time() - t0, 1),
            'layer_digest': layer['digest']}


def main():
    legs = sys.argv[1:] or ['nfs', 's3', 'oci']
    config = load_config(legs)
    for leg in legs:
        run_leg(leg, config)
    print(json.dumps({'format': 'portstamp-bulk-qual/1', 'legs': sorted(legs),
                      'job': JOB, 'status': 'legs-complete'}), flush=True)


if __name__ == '__main__':
    main()
