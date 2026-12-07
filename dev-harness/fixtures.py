import gzip
import io
from pathlib import Path
import random
import sys
import tarfile
import zipfile

DEFINITION = 'Portstamp.Dev.NeverMatchesFixture:0:*:7f35331f835663a2146dab9341c7e3ba'


def tar_bytes(name, content):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as archive:
        entry = tarfile.TarInfo(name)
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))
    return stream.getvalue()


def populate(root):
    intake = root / 'intake'
    definitions = root / 'definitions'
    intake.mkdir(exist_ok=True)
    definitions.mkdir(exist_ok=True)
    (definitions / 'report-only.ndb').write_text(DEFINITION + '\n', encoding='ascii')
    (intake / 'notes.txt').write_text('Synthetic Portstamp intake notes.\n', encoding='ascii')
    (intake / 'empty.txt').touch()
    with zipfile.ZipFile(intake / 'nested.zip', 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('shipment/', b'')
        archive.writestr('shipment/records.tar.gz', gzip.compress(tar_bytes('item.txt', b'Fixture only.\n')))
        archive.writestr('shipment/count.txt', b'Item count: 1\n')
    (intake / 'oversized.bin').write_bytes(random.Random(2026).randbytes(160 * 1024))
    return intake, definitions


if __name__ == '__main__':
    populate(Path(sys.argv[1]))
