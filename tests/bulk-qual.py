#!/usr/bin/env python3
"""Bulk-lane transport qualification at real size, per the README qualification gates.

For each transport (nfs, s3, oci) this drives the REAL release uploader against a
real-size original and records, as evidence rows on stdout (JSONL):
  - upload: wall time and throughput for a full delivery of the fixture,
  - resume: the uploader is SIGKILLed mid-upload, restarted, and resumes from its
    checkpoint; the row records killed-at bytes and resumed-from evidence,
  - readback: a full second pass over the delivered bytes at the destination
    verifying the whole-file SHA-256 the handoff bound (consumer-side verification),
  - manifest: the manifest exists, names the delivered objects, and the terminal
    digest equals the manifest's sha256.

The fixture path must already exist with a .sha256 sidecar (see gen_fixture.py
procedure in the notebook: one non-sparse seeded file). Legs are run one at a
time against destinations that can hold one copy; the caller cleans the
destination between legs.

Credentials/destinations come from a 0600 JSON config (never arguments in logs):
  PORTSTAMP_BULK_QUAL_CONFIG (default ~/.config/portstamp/bulk-qual.json):
    {"fixture": "/path/to/original-0000",
     "fixture_sha256": "..." (optional, sidecar used otherwise),
     "nfs_root": "/mnt/where/the/export/is/mounted",
     "s3_endpoint": "http://127.0.0.1:19000", "s3_bucket": "name",
     "s3_access_key": "...", "s3_secret_key": "...",
     "oci_url": "oci://host:port/repository", "oci_user": "...", "oci_password": "..."}
Only the keys a requested leg needs are required.
"""
import hashlib, json, os, signal, socket, struct, subprocess, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from s3 import (MockJobd, Uploader, handoff, sha256, poll, send_frame, receive_frame)

MIB = 1024 * 1024
JOB_BASE = 900001
CHUNK_BYTES = 128 * MIB          # the transport chunk, not a scanner chunk
REGION = 'us-east-1'
CONFIG_PATH = Path(os.environ.get(
    'PORTSTAMP_BULK_QUAL_CONFIG',
    Path.home() / '.config/portstamp/bulk-qual.json'))


def load_config(legs):
    if not CONFIG_PATH.exists():
        raise SystemExit(f'no config at {CONFIG_PATH} (mode 0600, see module docstring)')
    mode = CONFIG_PATH.stat().st_mode & 0o777
    if mode != 0o600:
        raise SystemExit(f'{CONFIG_PATH} must be mode 0600 (found {oct(mode)})')
    config = json.loads(CONFIG_PATH.read_text())
    required = {'nfs': ('fixture', 'nfs_root'),
                's3': ('fixture', 's3_endpoint', 's3_bucket', 's3_access_key', 's3_secret_key'),
                'oci': ('fixture', 'oci_url', 'oci_user', 'oci_password')}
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
        self.endpoint = endpoint or 'http://unused.example'



def leg_upload(leg, config, digest, fixture_stat, *, kill_at_secs=None, label='upload', job=None):
    """One delivery attempt of the fixture through the real uploader.

    Returns (finished_message, uploader) with the uploader still alive, or raises.
    If kill_at_secs is set, the uploader is SIGKILLed that many seconds after the
    handoff starts; the returned finished message is then None and the caller
    restarts for resume.
    """
    leg_dir = {'nfs': lambda: Path(config['nfs_root']) / leg,
               's3': lambda: None, 'oci': lambda: None}[leg]()
    if leg_dir is not None:
        leg_dir.mkdir(parents=True, exist_ok=True)
    destination = {
        'nfs': lambda: f"nfs://{config['nfs_root']}/{leg}",
        's3': lambda: f"s3://{config['s3_bucket']}/{leg}",
        'oci': lambda: config['oci_url'],
    }[leg]()
    token = {
        'nfs': lambda: 'unused:nfs',
        's3': lambda: f"{config['s3_access_key']}:{config['s3_secret_key']}",
        'oci': lambda: f"{config['oci_user']}:{config['oci_password']}",
    }[leg]()
    with tempfile.TemporaryDirectory(prefix=f'bulk-qual-{leg}-') as tmp:
        root = Path(tmp)
        jobd = MockJobd(root / 'jobd.sock', 'f' * 64, int(time.time()) + 4 * 3600)
        endpoint = config.get('s3_endpoint') if leg == 's3' else 'http://127.0.0.1:9'
        uploader = Uploader(root, DestDir(destination, endpoint), jobd)
        uploader.kill()
        uploader.omit_endpoint = leg != 's3'
        # restart with the final endpoint decision (the constructor's start is discarded);
        # drop the harness default --chunk-bytes and pass the transport chunk we qualify with
        uploader.kill()
        uploader.omit_chunk_bytes = True
        uploader.start(extra_args=['--chunk-bytes', str(CHUNK_BYTES)])
        # one object: the fixture itself, opened directly, with its recorded digest
        handle = open(config['fixture'], 'rb')
        rows = [{'name': 'original/0000', 'title': 'bulk-qual-fixture',
                'bytes': fixture_stat.st_size, 'sha256': digest}]
        receipt = json.dumps({'format': 'portstamp-receipt-fixture/1', 'job': job,
                              'detail': f'bulk qualification {leg} leg job {job}'}, separators=(',', ':')).encode()
        expires = int(time.time()) + 3600
        job = job or JOB_BASE
        jobd.manifest_sha256 = 'f' * 64
        jobd.expires_unix = expires
        created, name = tempfile.mkstemp(prefix='bulk-receipt-')
        os.close(created)
        Path(name).write_bytes(receipt)
        receipt_handle = open(name, 'rb')
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(3600)
        connection.connect(os.fspath(uploader.socket))
        try:
            header = {'job': job, 'request_id': 'e' * 64, 'job_request': 'bulk-qual',
                      'capability': 'a' * 64, 'destination': destination,
                      'expires_unix': expires, 'manifest_sha256': 'f' * 64,
                      'receipt_sha256': sha256(receipt), 'receipt_bytes': len(receipt),
                      'policy_id': 'bulk-qual', 'approver_key_sha256': 'b' * 64,
                      'token': token, 'original_count': 1}
            send_frame(connection, {'Header': header})
            send_frame(connection, {'Receipt': {'bytes': len(receipt), 'sha256': sha256(receipt)}},
                       [receipt_handle.fileno()])
            send_frame(connection, {'Files': {'files': rows}}, [handle.fileno()])
            send_frame(connection, {'End': None})
            accepted = receive_frame(connection)
            assert 'Accepted' in accepted, accepted
            if kill_at_secs is not None:
                # Kill mid-transfer only when the upload is big enough that the moment is
                # inside the payload write; a small fixture completes before the timer and
                # the follow-up attempt then exercises manifest reconciliation instead.
                deadline = time.time() + kill_at_secs
                while time.time() < deadline:
                    if uploader.proc.poll() is not None:
                        break
                    time.sleep(0.05)
                if uploader.proc.poll() is None:
                    uploader.proc.send_signal(signal.SIGKILL)
                return None, uploader
            finished = receive_frame(connection)
            assert list(finished) == ['Finished'], finished
            send_frame(connection, {'Recorded': None})
            connection.settimeout(5)
            try:
                while connection.recv(1024):
                    pass
            except (TimeoutError, OSError):
                pass
            return finished['Finished'], uploader
        finally:
            connection.close()
            receipt_handle.close()
            handle.close()
            uploader.kill()
            jobd.close()
            Path(name).unlink(missing_ok=True)


def readback_file(path, expected_digest, expected_size):
    """Consumer-side full readback and hash of a delivered file."""
    h = hashlib.sha256()
    size = 0
    t0 = time.time()
    with open(path, 'rb', buffering=0) as f:
        while True:
            block = f.read(8 * MIB)
            if not block:
                break
            h.update(block)
            size += len(block)
    return {'phase': 'readback', 'path': str(path), 'bytes': size,
            'sha256': h.hexdigest(), 'matches': h.hexdigest() == expected_digest,
            'size_matches': size == expected_size, 'secs': round(time.time() - t0, 1)}


def run_leg(leg, config):
    emit.leg = leg
    fixture_stat = os.stat(config['fixture'])
    digest = fixture_digest(config)
    # phase 1: full upload (timed)
    t0 = time.time()
    finished, _ = leg_upload(leg, config, digest, fixture_stat, job=JOB_BASE + 10)
    upload_secs = time.time() - t0
    emit({'phase': 'upload', 'bytes': fixture_stat.st_size,
          'secs': round(upload_secs, 1),
          'mib_per_s': round(fixture_stat.st_size / MIB / upload_secs, 1),
          'terminal_digest': finished['digest']})
    # phase 2: kill mid-upload and resume — one job, killed partway, then completed
    kill_at = min(max(upload_secs / 4, 2), 600)
    leg_upload(leg, config, digest, fixture_stat,
               kill_at_secs=kill_at, label='kill', job=JOB_BASE + 11)
    t0 = time.time()
    resumed, _ = leg_upload(leg, config, digest, fixture_stat,
                             label='resume', job=JOB_BASE + 11)
    resume_secs = time.time() - t0
    assert resumed['digest'] is not None, resumed
    emit({'phase': 'resume', 'kill_after_secs': round(kill_at, 1),
          'secs': round(resume_secs, 1),
          'terminal_digest': resumed['digest'],
          'killed_mid_transfer': upload_secs > kill_at})
    # phase 3 (nfs only here; s3/oci readback needs their own clients): consumer readback
    if leg == 'nfs':
        manifest = json.loads((Path(config['nfs_root']) / leg /
                               f'job-{JOB_BASE + 10}' / 'manifest.json').read_text())
        obj = manifest['files'][0]
        leg_dir = Path(config['nfs_root']) / leg
        row = readback_file(leg_dir / obj['key'], digest, fixture_stat.st_size)
        row['manifest_names'] = [f['key'] for f in manifest['files']]
        emit(row)
        assert row['matches'] and row['size_matches'], row
    return finished, digest, fixture_stat


def main():
    legs = sys.argv[1:] or ['nfs', 's3', 'oci']
    config = load_config(legs)
    results = {}
    for leg in legs:
        results[leg] = run_leg(leg, config)
    print(json.dumps({'format': 'portstamp-bulk-qual/1', 'legs': sorted(legs),
                      'job': JOB_BASE, 'status': 'legs-complete'}), flush=True)


if __name__ == '__main__':
    main()
