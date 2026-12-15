"""Proofs for the NFS/POSIX-directory delivery transport behind the uploader boundary.

The transport is exercised through the real uploader binary and its restricted socket, with the
same capability handoff the S3 proofs use. The destination is an ordinary directory on the dev
laptop: on an appliance it is the mount point of the approved export. No mount privilege is
required or requested here.

Covered: content-addressed write-once object paths, resumable part files, the hidden part never
appearing at the final key, manifest-last commit with link-without-replace, resume from a killed
attempt, resume of a manifest a previous attempt committed, refusal to overwrite a different
manifest or different object bytes, custody drift before any destination write, and a missing
destination directory.
"""

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import s3  # noqa: E402  shared bounded-handoff harness

PROJECT = s3.PROJECT
BINS = s3.BINS
JOB = s3.JOB
CHUNK_BYTES = s3.CHUNK_BYTES
TOKEN = s3.TOKEN
MANIFEST_FORMAT = 'portstamp-nfs-delivery/1'
MANIFEST_VISIBILITY = 'manifest-commit-only'


class MockNfs:
    """A fresh destination directory; the S3 harness only needs a destination string."""

    def __init__(self, root):
        self.root = root / 'destination'
        self.root.mkdir()
        self.destination = f'nfs://{self.root}'
        # s3.Uploader always passes --s3-endpoint. It is validated but never used for an nfs://
        # destination, so any loopback origin is harmless.
        self.endpoint = 'http://127.0.0.1:9'


class SlowJobd(s3.MockJobd):
    """Widens the window between capability guards so a kill lands mid-object."""

    def __init__(self, path, manifest_sha256, expires_unix, delay=0.002):
        self.delay = delay
        super().__init__(path, manifest_sha256, expires_unix)

    def handle(self, connection):
        time.sleep(self.delay)
        super().handle(connection)


def job_dir(mock):
    return mock.root / f'job-{JOB}'


def objects_dir(mock):
    return job_dir(mock) / 'objects' / 'sha256'


def object_path(mock, data):
    return objects_dir(mock) / s3.sha256(data)


def manifest_path(mock):
    return job_dir(mock) / 'manifest.json'


def manifest_bytes(mock):
    path = manifest_path(mock)
    return path.read_bytes() if path.exists() else None


def part_files(mock):
    directory = objects_dir(mock)
    if not directory.exists():
        return []
    return sorted(directory.glob('.nfs-partial-*'))


def progress_record(uploader, size):
    for path in uploader.state.rglob('nfs-*.json'):
        try:
            record = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if record.get('bytes') == size:
            return record
    return None


def assert_manifest(mock, files, receipt):
    data = manifest_bytes(mock)
    assert data is not None, 'the manifest was never written'
    document = json.loads(data)
    assert document['format'] == MANIFEST_FORMAT, document
    assert document['visibility'] == MANIFEST_VISIBILITY, document
    assert document['job'] == JOB, document
    assert document['destination'] == mock.destination, document
    receipt_entry = document['receipt']
    assert receipt_entry['custody'] == 'receipt.json', document
    assert receipt_entry['bytes'] == len(receipt), receipt_entry
    assert receipt_entry['sha256'] == s3.sha256(receipt), receipt_entry
    assert receipt_entry['key'] == f'job-{JOB}/objects/sha256/{s3.sha256(receipt)}'
    stored_receipt = mock.root / receipt_entry['key']
    assert stored_receipt.read_bytes() == receipt, receipt_entry
    assert len(document['files']) == len(files), document
    for index, (title, payload) in enumerate(files):
        entry = document['files'][index]
        assert entry['custody'] == f'original/{index:04}', entry
        assert entry['title'] == title, entry
        assert entry['bytes'] == len(payload), entry
        assert entry['sha256'] == s3.sha256(payload), entry
        assert entry['key'] == f'job-{JOB}/objects/sha256/{s3.sha256(payload)}', entry
        stored = mock.root / entry['key']
        assert stored.read_bytes() == payload, entry
    committed = {f'job-{JOB}/manifest.json', receipt_entry['key']} | {
        entry['key'] for entry in document['files']}
    actual = set()
    for path in job_dir(mock).rglob('*'):
        if path.is_file():
            actual.add(path.relative_to(mock.root).as_posix())
    assert actual == committed, (actual, committed)
    return document


def assert_manifest_last(mock):
    manifest = manifest_path(mock).stat()
    objects = [path.stat() for path in objects_dir(mock).iterdir()
               if path.is_file() and not path.name.startswith('.')]
    assert objects, 'no object was published'
    assert manifest.st_mtime_ns >= max(stat.st_mtime_ns for stat in objects), \
        'an object was published after the manifest'


def assert_terminal_evidence(mock, finished):
    assert finished['digest'] == 'sha256:' + s3.sha256(manifest_bytes(mock)), finished
    assert finished['detail'] is None, finished


def assert_clean_provenance(uploader):
    for name in ('uploader.log',):
        data = (uploader.root / name).read_bytes()
        assert s3.SECRET_KEY.encode() not in data, name
        assert TOKEN.encode() not in data, name
    for path in uploader.state.rglob('*'):
        if path.is_file():
            data = path.read_bytes()
            assert s3.SECRET_KEY.encode() not in data, path
            assert TOKEN.encode() not in data, path
    bindings = [path for path in uploader.state.iterdir() if path.is_dir()]
    assert len(bindings) == 1, bindings

    def leftovers():
        return [path.name for path in bindings[0].iterdir()
                if path.name.startswith(('nfs-', 'blob-')) or path.name == 'manifest']

    s3.poll(lambda: leftovers() == [], timeout=10)


def prove_happy_path(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    files = [
        ('multi-chunk.bin',
         (bytes(range(256)) * ((CHUNK_BYTES * 3 + 123) // 256 + 1))[:CHUNK_BYTES * 3 + 123]),
        ('notes.txt', b'the quick brown fox\n' * 300),
    ]
    receipt = json.dumps({'format': 'portstamp-receipt-fixture/1', 'job': JOB},
                         separators=(',', ':')).encode()
    try:
        finished = s3.handoff(uploader, files, receipt=receipt)
        assert_terminal_evidence(mock, finished)
        document = assert_manifest(mock, files, receipt)
        assert_manifest_last(mock)
        assert not part_files(mock), part_files(mock)
        assert document['files'][0]['bytes'] == len(files[0][1]), document
        assert jobd.verifications >= 4, jobd.verifications
        assert_clean_provenance(uploader)
        print('PASS: each original and the receipt is one file at a content-addressed path, the '
              'manifest is written last naming final objects, and the terminal evidence is the '
              'manifest digest', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_empty_file(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    files = [('empty.bin', b''), ('small.txt', b'x')]
    try:
        finished = s3.handoff(uploader, files)
        assert_terminal_evidence(mock, finished)
        document = assert_manifest(mock, files, s3_manifest_receipt(mock))
        empty = document['files'][0]
        assert empty['bytes'] == 0, empty
        assert empty['sha256'] == s3.EMPTY_SHA256, empty
        assert object_path(mock, b'').read_bytes() == b'', empty
        assert_manifest_last(mock)
        print('PASS: an empty original is published as one zero-byte content-addressed file and '
              'still commits through the manifest', flush=True)
    finally:
        uploader.close()
        jobd.close()


def s3_manifest_receipt(mock):
    document = json.loads(manifest_bytes(mock))
    return (mock.root / document['receipt']['key']).read_bytes()


def prove_no_partial_visible_before_completion(root, mock):
    jobd = SlowJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600, delay=0.002)
    uploader = s3.Uploader(root, mock, jobd)
    data = bytes(range(256)) * (1024 * 64)
    files = [('large.bin', data)]
    result = []
    errors = []

    def run():
        try:
            result.append(s3.handoff(uploader, files, timeout=60))
        except (EOFError, OSError, AssertionError) as error:
            errors.append(error)

    try:
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        s3.poll(lambda: part_files(mock) != [], timeout=30, interval=0.001)
        partial = part_files(mock)[0]
        assert partial.name.startswith('.nfs-partial-'), partial
        assert partial.parent == objects_dir(mock), partial
        assert not object_path(mock, data).exists(), 'the final key exists before publication'
        assert manifest_bytes(mock) is None, 'the manifest exists before the object'
        staged = partial.read_bytes()
        assert data.startswith(staged), 'the hidden part is not a prefix of the authorized bytes'
        assert 0 < len(staged) < len(data), len(staged)
        thread.join(timeout=60)
        assert not errors, errors
        assert result and result[0]['digest'] is not None, result
        assert object_path(mock, data).read_bytes() == data, 'the final object is not exact'
        assert not part_files(mock), part_files(mock)
        assert_manifest_last(mock)
        print('PASS: while an object is being written its bytes exist only in a hidden part file; '
              'the final key and the manifest appear only at completion', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_resume_after_kill(root, mock):
    jobd = SlowJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600, delay=0.003)
    uploader = s3.Uploader(root, mock, jobd)
    data = bytes(range(256)) * (1024 * 64)
    files = [('resumed.bin', data)]
    errors = []

    def first_attempt():
        try:
            s3.handoff(uploader, files, timeout=30)
        except (EOFError, OSError, AssertionError) as error:
            errors.append(error)

    try:
        thread = threading.Thread(target=first_attempt, daemon=True)
        thread.start()
        record = s3.poll(
            lambda: progress_record(uploader, len(data)), timeout=30, interval=0.001)
        assert 0 < record['done'] < len(data) // 2, record
        assert record['part_bytes'] == CHUNK_BYTES, record
        assert record['location'].endswith(s3.sha256(data)), record
        partial = part_files(mock)[0]
        staged_inode = partial.stat().st_ino
        uploader.kill()
        thread.join(timeout=10)
        assert errors, 'the killed attempt did not fail'
        assert not object_path(mock, data).exists(), 'a killed attempt published the object'
        assert manifest_bytes(mock) is None, 'a killed attempt committed the manifest'

        restored = progress_record(uploader, len(data))
        assert restored['done'] == record['done'], (record, restored)
        uploader.start()

        finished = s3.handoff(uploader, files)
        assert_terminal_evidence(mock, finished)
        assert object_path(mock, data).read_bytes() == data, 'the resumed object is not exact'
        assert object_path(mock, data).stat().st_ino == staged_inode, \
            'the retry rewrote the object instead of resuming the staged part'
        assert not part_files(mock), part_files(mock)
        assert_manifest_last(mock)
        print('PASS: a killed attempt resumes its hidden part file from the checkpointed byte '
              'position, truncates unacknowledged bytes and publishes the same inode', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_committed_manifest_resumes(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    files = [('notes.txt', b'a committed release survives a lost acknowledgement\n' * 40)]
    try:
        first = s3.handoff(uploader, files, acknowledge=False)
        assert first['digest'] is not None, first
        committed = manifest_bytes(mock)
        inode = manifest_path(mock).stat().st_ino
        mtime = manifest_path(mock).stat().st_mtime_ns
        assert committed is not None
        uploader.kill()
        uploader.start()

        second = s3.handoff(uploader, files)
        assert second['digest'] == first['digest'], (first, second)
        assert manifest_bytes(mock) == committed, 'the retry rewrote the committed manifest'
        assert manifest_path(mock).stat().st_ino == inode, 'the manifest was replaced'
        assert manifest_path(mock).stat().st_mtime_ns == mtime, 'the manifest was touched'
        assert_manifest_last(mock)
        print('PASS: a retry after a lost acknowledgement confirms the pinned manifest bytes '
              'instead of writing a second manifest', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_resume_refuses_missing_member(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    files = [('notes.txt', b'a committed release whose object disappears\n' * 30)]
    try:
        first = s3.handoff(uploader, files, acknowledge=False)
        assert first['digest'] is not None, first
        committed = manifest_bytes(mock)
        object_path(mock, files[0][1]).unlink()
        uploader.kill()
        uploader.start()

        second = s3.handoff(uploader, files)
        assert second['digest'] is None, second
        assert 'no longer holds' in second['detail'], second
        assert manifest_bytes(mock) == committed, 'the manifest was rewritten over missing bytes'
        print('PASS: a resume refuses to resend a pinned manifest naming an object the '
              'destination lost, leaving the committed bytes untouched', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_manifest_never_overwritten(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    job_dir(mock).mkdir(parents=True)
    seeded = b'{"format":"another-delivery","job":7}'
    manifest_path(mock).write_bytes(seeded)
    files = [('notes.txt', b'a job prefix that already has a commit\n')]
    try:
        finished = s3.handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert 'different manifest' in finished['detail'], finished
        assert manifest_bytes(mock) == seeded, 'the existing manifest was overwritten'
        print('PASS: an existing manifest with different bytes is never overwritten; the '
              'link-without-replace commit fails closed', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_tampered_object_refused(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    data = b'the destination contradicts the content address\n' * 40
    target = object_path(mock, data)
    target.parent.mkdir(parents=True)
    seeded = b'X' * len(data)
    target.write_bytes(seeded)
    files = [('notes.txt', data)]
    try:
        finished = s3.handoff(uploader, files)
        assert finished['digest'] is None, finished
        assert 'different bytes' in finished['detail'], finished
        assert target.read_bytes() == seeded, 'a mismatched object was replaced'
        assert manifest_bytes(mock) is None, 'a refused delivery committed a manifest'
        print('PASS: different bytes already present at the content-addressed path fail closed '
              'and are never replaced', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_custody_drift(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    files = [('notes.txt', b'this is not the authorized content')]
    try:
        finished = s3.handoff(uploader, files,
                              file_sha256=s3.sha256(b'authorized content'))
        assert finished['digest'] is None, finished
        assert 'digest' in finished['detail'] or 'match' in finished['detail'], finished
        assert not job_dir(mock).exists(), 'a refused delivery wrote into the destination'
        assert manifest_bytes(mock) is None
        print('PASS: an original that does not match its bound digest is refused before a '
              'single destination write', flush=True)
    finally:
        uploader.close()
        jobd.close()


def prove_missing_destination(root, mock):
    jobd = s3.MockJobd(root / 'jobd.sock', 'c' * 64, int(time.time()) + 3600)
    uploader = s3.Uploader(root, mock, jobd)
    files = [('notes.txt', b'no mounted directory proof\n')]
    missing = f'nfs://{root}/not-mounted'
    try:
        finished = s3.handoff(uploader, files, destination=missing)
        assert finished['digest'] is None, finished
        assert 'mounted directory must exist' in finished['detail'], finished
        assert manifest_bytes(mock) is None
        print('PASS: a destination directory that does not exist is refused instead of being '
              'created on the local filesystem', flush=True)
    finally:
        uploader.close()
        jobd.close()


def main():
    proofs = [
        prove_happy_path,
        prove_empty_file,
        prove_no_partial_visible_before_completion,
        prove_resume_after_kill,
        prove_committed_manifest_resumes,
        prove_resume_refuses_missing_member,
        prove_manifest_never_overwritten,
        prove_tampered_object_refused,
        prove_custody_drift,
        prove_missing_destination,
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
        with tempfile.TemporaryDirectory(prefix='pstamp-nfs-') as temp:
            root = Path(temp)
            mock = MockNfs(root)
            try:
                proof(root, mock)
            except Exception:
                if (root / 'uploader.log').exists():
                    print((root / 'uploader.log').read_text(), file=sys.stderr)
                raise


if __name__ == '__main__':
    main()
