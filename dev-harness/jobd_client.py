"""Client for the jobd protocol: one length-prefixed JSON frame each way.

The frame is a 4-byte big-endian length followed by a UTF-8 JSON envelope
`{"version": 1, "payload": request}`. The controller refuses a frame longer than
`MAX_FRAME` bytes, so the client enforces the same bound before sending and on
every reply it reads.
"""

import json
import os
import socket
import struct

# Mirrors `MAX_FRAME` in src/protocol.rs.
MAX_FRAME = 256 * 1024
VERSION = 1


def read_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        block = conn.recv(size - len(data))
        if not block:
            raise EOFError('response ended early')
        data.extend(block)
    return data


def call(path, cmd, *, reply_timeout=2, **fields):
    """Send `cmd` with `fields` to the jobd socket at `path` and return the reply payload.

    Errors the controller reports come back as the payload, e.g. `{'Error': '...'}`, so
    callers inspect the reply rather than catching an exception.
    """
    request = {cmd: fields} if fields else cmd
    body = json.dumps({'version': VERSION, 'payload': request}).encode()
    if not 0 < len(body) <= MAX_FRAME:
        raise ValueError(f'request frame of {len(body)} bytes exceeds {MAX_FRAME}')
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(reply_timeout)
        conn.connect(os.fspath(path))
        conn.sendall(struct.pack('>I', len(body)) + body)
        (size,) = struct.unpack('>I', read_exact(conn, 4))
        if not 0 < size <= MAX_FRAME:
            raise ValueError(f'reply frame of {size} bytes exceeds {MAX_FRAME}')
        envelope = json.loads(read_exact(conn, size))
    if envelope['version'] != VERSION:
        raise ValueError(f'unsupported protocol version {envelope["version"]}')
    return envelope['payload']
