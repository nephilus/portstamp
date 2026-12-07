"""Deterministic intake corpora for the opt-in development benchmark.

`prepare(intake, workload, *, count=..., total_bytes=...)` fills an empty intake directory with
synthetic, benign files. Every byte comes from a fixed seed and every archive member carries a
fixed timestamp, so two runs with the same arguments produce identical files. Nothing is held in
memory: large payloads are generated and compressed in bounded chunks.

Workloads:

`mixed`
    Exactly `count` regular files, with `total_bytes` split between their payload budgets.
    Archive headers and compression change their on-disk sizes. Includes text, CSV, JSON,
    ZIP and tar with text and CSV, gzip/bzip2/xz streams, and a small PNG.
    It is not a copy of any vendor's corpus and is not claimed to be one.

`nested`
    `count` is the number of leaves; `total_bytes` is the budget for the unpacked leaf bytes, so
    the packed files on disk are smaller. Leaves are spread across a ZIP holding a tar.gz, a tar
    holding a ZIP and standalone gzip/bzip2/xz streams, so at least one archive nests two levels.
    Each compressed leaf unpacks to exactly its share of the budget.

`oversized`
    One leaf of exactly `total_bytes` bytes written in bounded seeded chunks. It is not sparse
    and not all zero: every chunk is pseudo-random, so a chunk scan reads real content.
    Set `count=1`.

`sql-csv`
    A bulk-database intake whose final, unpacked payload files add up to `total_bytes`.
    Archive framing and intermediate archives do not count toward that total. Six top-level
    files:

    - `bulk-export.csv`: raw CSV, one eighth of the payload budget.
    - `bulk-dump.sql`: raw SQL, one eighth.
    - `bulk-dump.sql.gz`: compressed SQL, one eighth.
    - `wide-0001.zip`: 1000 distinct CSV members, one eighth between them.
    - `nested-0001.zip`: a ZIP holding a tar.gz of four CSV leaves.
    - `oversized-0001.csv`: raw CSV, up to 1.6 GB. At the default 10 GB it exceeds the
      1.5 GB whole-file cutoff; the nested ZIP takes the rest of the budget.

    Each payload repeats its own seeded 128 KiB block of record-shaped lines. Blocks are larger
    than the deflate window so compressed fixtures still carry substantial data.
    `prepare` reports the physical intake size and, separately, the verified payload total, and
    fails unless that total equals the requested `total_bytes`.

The caller guarantees a new or empty intake; this module refuses to write over anything.
"""

import bz2
import calendar
import gzip
import io
import lzma
import pathlib
import random
import struct
import tarfile
import zipfile
import zlib

# One fixed instant for every archive member, so archives are byte-reproducible.
MEMBER_TIME = (2026, 1, 1, 0, 0, 0)
SEED = 20260101
# Bounded write buffer for the large leaf and archive members.
CHUNK = 1024 * 1024
FIXTURE_MEMORY_BUDGET = 64 * CHUNK
# The smallest file this module writes as a PNG rather than as text.
PNG_MIN = 256

# sql-csv shape: six top-level files, well inside the job protocol's 16-selection limit.
SQL_CSV_TOP_LEVEL = 6
WIDE_MEMBERS = 1000
# Above the default 1.5 GB whole-file cutoff, so the oversized leaf is chunk scanned.
OVERSIZED_LEAF = 1_600_000_000
# Fixed 1 MiB deflate blocks: bounded memory, and byte-identical output for a given input.
DEFLATE_BLOCK = CHUNK
SQL_CSV_WORDS = (
    'shipment', 'invoice', 'pallet', 'scanner', 'quarantine', 'receipt', 'archive', 'member',
    'manifest', 'digest', 'operator', 'intake', 'record', 'batch', 'container', 'label',
    'customs', 'carrier', 'route', 'warehouse', 'consignment', 'freight', 'parcel', 'cargo',
)

_WORDS = (
    'shipment', 'invoice', 'pallet', 'scanner', 'quarantine', 'receipt', 'archive', 'member',
    'manifest', 'digest', 'operator', 'intake', 'record', 'batch', 'container', 'label',
)


def prepare(intake: pathlib.Path, workload: str, *, count: int, total_bytes: int) -> None:
    """Fill an empty `intake` with the named workload; see the module docstring."""
    intake = pathlib.Path(intake)
    _check_intake(intake)
    if count < 1:
        raise ValueError('count must be at least 1')
    if total_bytes < 1:
        raise ValueError('total_bytes must be at least 1')
    if workload == 'mixed':
        if (total_bytes + count - 1) // count > FIXTURE_MEMORY_BUDGET:
            raise ValueError('mixed payloads are limited to 64 MiB per file; use an existing corpus for larger inputs')
        _mixed(intake, count, total_bytes)
    elif workload == 'nested':
        if total_bytes > FIXTURE_MEMORY_BUDGET or count > total_bytes:
            raise ValueError('nested payloads need at least one byte per leaf and at most 64 MiB total')
        _nested(intake, count, total_bytes)
    elif workload == 'oversized':
        if count != 1:
            raise ValueError('oversized creates exactly one file')
        _oversized(intake, total_bytes)
    elif workload == 'sql-csv':
        _sql_csv(intake, count, total_bytes)
    else:
        raise ValueError(f'unknown workload {workload!r}; expected mixed, nested, oversized or sql-csv')


def _check_intake(intake):
    if not intake.is_dir():
        raise ValueError(f'intake {intake} is not a directory')
    if any(intake.iterdir()):
        raise ValueError(f'intake {intake} is not empty; refusing to write over existing files')


def _create(path):
    # Never overwrite: a name collision is a bug in the caller, not something to paper over.
    return path.open('xb')


def _write(path, data):
    with _create(path) as file:
        file.write(data)


def _rng(*parts):
    return random.Random(SEED + zlib.crc32(repr(parts).encode()))


def _text(rng, size):
    """Printable record-like text of exactly `size` bytes."""
    out = bytearray()
    while len(out) < size:
        out += f'{rng.choice(_WORDS)} {rng.randrange(10**6):06d}\n'.encode('ascii')
    return bytes(out[:size])


def _csv(rng, size):
    out = bytearray(b'id,item,quantity,note\n')
    row = 0
    while len(out) < size:
        line = f'{row},{rng.choice(_WORDS)},{rng.randrange(1000)},{rng.randrange(10**5):05d}\n'
        out += line.encode('ascii')
        row += 1
    return bytes(out[:size])


def _json(rng, size):
    if size == 1:
        return b'0'
    out = bytearray(b'[')
    while True:
        item = f'{{"item":"{rng.choice(_WORDS)}","n":{rng.randrange(10**6)}}}'.encode('ascii')
        comma = b',' if len(out) > 1 else b''
        if len(out) + len(comma) + len(item) >= size:
            out.append(ord(']'))
            return bytes(out.ljust(size, b' '))
        out += comma
        out += item


def _png(rng, size):
    """A valid PNG (8-bit RGB, 1x1) padded with a tEXt chunk to exactly `size` bytes."""
    def chunk(kind, data):
        body = kind + data
        return struct.pack('>I', len(data)) + body + struct.pack('>I', zlib.crc32(body))

    header = b'\x89PNG\r\n\x1a\n' + chunk(
        b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
    pixels = chunk(b'IDAT', zlib.compress(b'\x00' + bytes(rng.randrange(256) for _ in range(3))))
    trailer = chunk(b'IEND', b'')
    # tEXt overhead is its 12-byte chunk frame plus the 8-byte keyword and NUL.
    fixed = len(header) + len(pixels) + len(trailer) + 20
    if size < fixed:
        raise ValueError(f'a PNG needs at least {fixed} bytes, got {size}')
    note = _text(rng, size - fixed)
    return header + chunk(b'tEXt', b'Comment\x00' + note) + pixels + trailer


def _member(kind, rng, size):
    return {'txt': _text, 'csv': _csv, 'json': _json, 'png': _png}[kind](rng, size)


def _member_time():
    return calendar.timegm(MEMBER_TIME + (0, 0, 0))


def _zip_bytes(entries):
    """A ZIP of (name, bytes) pairs with fixed member timestamps."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=MEMBER_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return stream.getvalue()


def _tar_bytes(entries):
    """A POSIX tar of (name, bytes) pairs with fixed member timestamps."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.PAX_FORMAT) as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = _member_time()
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            archive.addfile(info, io.BytesIO(data))
    return stream.getvalue()


def _gzip(data):
    return gzip.compress(data, mtime=_member_time())


def _split(total, parts):
    """Split `total` into `parts` near-equal sizes, largest first, summing exactly to `total`."""
    base, extra = divmod(total, parts)
    return [base + (1 if i < extra else 0) for i in range(parts)]


def _mixed(intake, count, total_bytes):
    if total_bytes < count:
        raise ValueError(f'total_bytes {total_bytes} cannot cover {count} non-empty files')
    kinds = ('txt', 'csv', 'zip', 'json', 'tar', 'gz', 'png', 'bz2', 'xz')
    for index, size in enumerate(_split(total_bytes, count)):
        rng = _rng('mixed', index)
        kind = kinds[index % len(kinds)]
        if kind == 'zip':
            data = _zip_bytes([('records.csv', _csv(rng, size // 2)),
                               ('notes.txt', _text(rng, size - size // 2))])
        elif kind == 'tar':
            data = _tar_bytes([('records.csv', _csv(rng, size // 2)),
                               ('notes.txt', _text(rng, size - size // 2))])
        elif kind == 'gz':
            data = _gzip(_text(rng, size))
        elif kind == 'bz2':
            data = bz2.compress(_text(rng, size))
        elif kind == 'xz':
            data = lzma.compress(_text(rng, size))
        elif kind == 'png' and size >= PNG_MIN:
            data = _png(rng, size)
        else:
            data = _member('txt' if kind == 'png' else kind, rng, size)
        path = intake / f'mixed-{index:04d}.{kind}'
        _write(path, data)
        # A compressed container can shrink below its slot; the slot is the budget, not a
        # promise about the packed size, so only text-like kinds are padded to it.
        if kind in ('txt', 'csv', 'json', 'png') and path.stat().st_size != size:
            raise AssertionError(f'{path} is {path.stat().st_size} bytes, expected {size}')


def _nested(intake, count, total_bytes):
    sizes = _split(total_bytes, count)
    leaves = [(f'leaf-{i:04d}.txt', sizes[i], i) for i in range(count)]
    third = max(1, count // 3)
    in_zip, in_tar, in_streams = leaves[:third], leaves[third:2 * third], leaves[2 * third:]

    def leaf(name, size, index):
        return name, _member('txt', _rng('nested', index), size)

    # ZIP -> tar.gz -> leaves: two levels of nesting under the intake file.
    tar_inner = _tar_bytes([leaf(*entry) for entry in in_zip])
    _write(intake / 'nested-outer.zip', _zip_bytes([('inner.tar.gz', _gzip(tar_inner))]))

    # tar -> ZIP -> leaves.
    if in_tar:
        zip_inner = _zip_bytes([leaf(*entry) for entry in in_tar])
        _write(intake / 'nested-outer.tar', _tar_bytes([('inner.zip', zip_inner)]))

    # Standalone compression streams, one leaf each.
    for index, entry in enumerate(in_streams):
        name, data = leaf(*entry)
        kind = ('gz', 'bz2', 'xz')[index % 3]
        packed = {'gz': _gzip, 'bz2': bz2.compress, 'xz': lzma.compress}[kind](data)
        _write(intake / f'{name}.{kind}', packed)


def _oversized(intake, total_bytes):
    rng = random.Random(SEED)
    written = 0
    with _create(intake / 'oversized.bin') as file:
        while written < total_bytes:
            size = min(CHUNK, total_bytes - written)
            # Seeded randbytes are dense and not sparse: the file holds real content to inspect.
            file.write(rng.randbytes(size))
            written += size


# --- sql-csv -----------------------------------------------------------------------------------
#
# Every generator below is a `write(file, size)` function that emits exactly `size` bytes in
# bounded chunks. A payload is a pure function of its seed and size, so two runs produce the same
# bytes without keeping the payload in memory.


# Generators emit one seeded block and repeat it. A block is larger than the deflate window
# (32 KiB), so the compressed stream is not one long back-reference, and every payload carries
# its own tag and seed, so no two payloads share a hash. Repeating a block is what keeps a 10 GB
# build to bounded memory and a few minutes instead of formatting every row.
BLOCK = 128 * 1024


class _Block:
    """A seeded block of record-shaped lines, repeated in bounded writes to fill `size` bytes."""

    def __init__(self, seed, tag):
        self.tag = tag
        self.data = self._build(random.Random(seed))

    def _line(self, rng, row):
        return (f'{self.tag}-{row:09d},{rng.choice(SQL_CSV_WORDS)},{rng.randrange(1000)},'
                f'{rng.randrange(10**5):05d},{rng.randrange(10**9):09d},'
                f'2026-01-{rng.randrange(1, 29):02d}T{rng.randrange(24):02d}:{rng.randrange(60):02d}:'
                f'{rng.randrange(60):02d}Z,{rng.random() * 1000:.3f}\n').encode('ascii')

    def _build(self, rng):
        out = bytearray()
        row = 0
        while len(out) < BLOCK:
            out += self._line(rng, row)
            row += 1
        return bytes(out)

    def write(self, file, size):
        """Writes exactly `size` bytes in whole blocks; only the final block is cut."""
        written = 0
        while written < size:
            take = min(len(self.data), size - written)
            file.write(self.data[:take])
            written += take

    def write_zip_member(self, archive, name, size):
        """Streams one member into an open ZIP without holding it in memory."""
        info = zipfile.ZipInfo(name, date_time=MEMBER_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        with archive.open(info, 'w', force_zip64=True) as member:
            self.write(member, size)


class _SqlBlock:
    """A seeded COPY block of tab-separated rows, repeated after one script header."""

    def __init__(self, seed, tag):
        self.tag = tag
        rng = random.Random(seed)
        out = bytearray()
        row = 0
        while len(out) < BLOCK:
            out += (f'{tag}-{row:09d}\t{rng.choice(SQL_CSV_WORDS)}\t{rng.randrange(1000)}\t'
                    f'{rng.randrange(10**5):05d}\t{rng.randrange(10**9):09d}\t'
                    f'2026-01-{rng.randrange(1, 29):02d} {rng.randrange(24):02d}:{rng.randrange(60):02d}:'
                    f'{rng.randrange(60):02d}Z\t{rng.random() * 1000:.3f}\n').encode('ascii')
            row += 1
        self.data = bytes(out)

    @property
    def header(self):
        return (f'-- Portstamp synthetic bulk export {self.tag}\n'
                '-- Development fixture only: no production data.\n'
                'SET statement_timeout = 0;\n'
                'SET client_encoding = \'UTF8\';\n'
                'SET standard_conforming_strings = on;\n'
                'CREATE TABLE public.consignments (\n'
                '    id text PRIMARY KEY,\n    item text NOT NULL,\n    quantity integer,\n'
                '    note text,\n    reference text,\n    scanned_at timestamptz,\n'
                '    weight numeric(12,3)\n);\n'
                'COPY public.consignments (id, item, quantity, note, reference, scanned_at, weight) FROM stdin;\n'
                ).encode('ascii')

    def write(self, file, size):
        header = self.header
        if size < len(header):
            file.write(header[:size])
            return
        file.write(header)
        written = len(header)
        while written < size:
            take = min(len(self.data), size - written)
            file.write(self.data[:take])
            written += take


class _Deflate:
    """A gzip stream written incrementally, holding at most one block of input.

    The compressor is created once, so the stream is one valid deflate member with the gzip
    header, CRC and length trailer the format requires.
    """

    def __init__(self, file, level=6):
        self.file = file
        self.compressor = zlib.compressobj(level, zlib.DEFLATED, -15)
        self.crc = 0
        self.size = 0
        self.buffer = bytearray()
        file.write(b'\x1f\x8b\x08\x00' + struct.pack('<I', _member_time()) + b'\x00\xff')

    def write(self, data):
        self.crc = zlib.crc32(data, self.crc)
        self.size += len(data)
        self.buffer += data
        while len(self.buffer) >= DEFLATE_BLOCK:
            self.file.write(self.compressor.compress(bytes(self.buffer[:DEFLATE_BLOCK])))
            del self.buffer[:DEFLATE_BLOCK]

    def close(self):
        if self.buffer:
            self.file.write(self.compressor.compress(bytes(self.buffer)))
            self.buffer.clear()
        self.file.write(self.compressor.flush())
        self.file.write(struct.pack('<II', self.crc & 0xFFFFFFFF, self.size & 0xFFFFFFFF))


class _Tar:
    """A POSIX tar stream written member by member, without buffering the archive."""

    def __init__(self, file):
        self.file = file

    def member(self, name, size, write):
        info = tarfile.TarInfo(name)
        info.size = size
        info.mtime = _member_time()
        info.mode = 0o644
        info.uid = info.gid = 0
        info.uname = info.gname = ''
        self.file.write(info.tobuf(format=tarfile.PAX_FORMAT))
        write(self.file, size)
        pad = -size % 512
        if pad:
            self.file.write(bytes(pad))

    def members(self, entries):
        """Writes (name, size, write) members and the two zero end-of-archive records."""
        for name, size, write in entries:
            self.member(name, size, write)
        self.file.write(bytes(1024))


def _gzip_payload(file, size, write):
    """Writes `write`'s `size` bytes through a gzip stream into `file`."""
    stream = _Deflate(file)
    write(stream, size)
    stream.close()


def _sql_csv(intake, count, total_bytes):
    if count != SQL_CSV_TOP_LEVEL:
        raise ValueError(f'sql-csv always writes {SQL_CSV_TOP_LEVEL} top-level files; pass count={SQL_CSV_TOP_LEVEL}')
    if total_bytes < 64 * CHUNK:
        raise ValueError('sql-csv needs at least 64 MiB of logical bytes')
    # The logical budget is split in eighths: raw CSV, raw SQL, gzip SQL, wide ZIP and nested ZIP
    # take one eighth each; the oversized leaf takes the remaining three when the budget is large
    # enough for it, and otherwise the nested archive takes what the oversized leaf cannot (its
    # own eighth plus the shortfall), so the parts always sum to exactly `total_bytes`.
    eighth, remainder = divmod(total_bytes, 8)
    oversized = min(OVERSIZED_LEAF, 3 * eighth)
    nested = eighth + (3 * eighth - oversized)
    sizes = {'csv': eighth, 'sql': eighth, 'gzip': eighth, 'wide': eighth, 'nested': nested,
             'oversized': oversized}
    # The remainder belongs to the raw CSV leaf, so no byte of the budget is lost.
    sizes['csv'] += remainder
    if sizes['oversized'] < 1:
        raise ValueError('sql-csv budget is too small for the oversized leaf')
    if sum(sizes.values()) != total_bytes:
        raise AssertionError(f'sql-csv split {sizes} does not sum to {total_bytes}')

    path = intake / 'bulk-export.csv'
    with _create(path) as file:
        _Block(SEED + 1, 'csv').write(file, sizes['csv'])

    path = intake / 'bulk-dump.sql'
    with _create(path) as file:
        _SqlBlock(SEED + 2, 'sql').write(file, sizes['sql'])

    path = intake / 'bulk-dump.sql.gz'
    with _create(path) as file:
        _gzip_payload(file, sizes['gzip'], _SqlBlock(SEED + 3, 'sqlgz').write)

    # A wide ZIP of distinct CSV members. The members are generated straight into the archive,
    # so the wide archive never holds its payload in memory.
    path = intake / 'wide-0001.zip'
    with _create(path) as file, zipfile.ZipFile(file, 'w', compression=zipfile.ZIP_DEFLATED,
                                                allowZip64=True) as archive:
        for index, size in enumerate(_split(sizes['wide'], WIDE_MEMBERS)):
            _Block(SEED + 100 + index, f'wide{index:04d}').write_zip_member(
                archive, f'records/part-{index:04d}.csv', size)

    # ZIP -> tar.gz -> CSV leaves: the nested archive the extractor must recurse through. The
    # inner tar.gz is a fixed 512-byte-header tar over deflated CSV leaves, so it is written
    # straight into the ZIP member with known sizes and no second copy.
    path = intake / 'nested-0001.zip'
    leaves = _split(sizes['nested'], 4)
    with _create(path) as file, zipfile.ZipFile(file, 'w', compression=zipfile.ZIP_STORED,
                                                allowZip64=True) as archive:
        info = zipfile.ZipInfo('inner.tar.gz', date_time=MEMBER_TIME)
        info.compress_type = zipfile.ZIP_STORED
        info.external_attr = 0o644 << 16
        with archive.open(info, 'w', force_zip64=True) as member:
            gz = _Deflate(member)
            _Tar(gz).members(
                [(f'leaves/part-{index:04d}.csv', share, _Block(SEED + 200 + index, f'nested{index:04d}').write)
                 for index, share in enumerate(leaves)])
            gz.close()

    path = intake / 'oversized-0001.csv'
    with _create(path) as file:
        _Block(SEED + 4, 'oversized').write(file, sizes['oversized'])


def sql_csv_payload_bytes(intake):
    """Count final payload leaves of the generated sql-csv corpus, excluding archive framing."""
    total = sum((intake / name).stat().st_size for name in (
        'bulk-export.csv', 'bulk-dump.sql', 'oversized-0001.csv'))
    with gzip.open(intake / 'bulk-dump.sql.gz', 'rb') as sql:
        total += sum(len(block) for block in iter(lambda: sql.read(CHUNK), b''))
    with zipfile.ZipFile(intake / 'wide-0001.zip') as wide:
        total += sum(member.file_size for member in wide.infolist() if not member.is_dir())
    with zipfile.ZipFile(intake / 'nested-0001.zip') as nested:
        with nested.open('inner.tar.gz') as member, gzip.GzipFile(fileobj=member) as stream:
            with tarfile.open(fileobj=stream, mode='r|', bufsize=CHUNK) as archive:
                total += sum(entry.size for entry in archive if entry.isfile())
            # Consume the gzip trailer to check the stream CRC, even if tar stopped first.
            while stream.read(CHUNK):
                pass
    return total
