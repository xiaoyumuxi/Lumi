"""One memory-bounded diff. Only replay our own output, never a downloaded patch."""
import hashlib
from pathlib import Path
import sys

import bsdiff4


def generate(old, new, patch):
    bsdiff4.file_diff(old, new, patch)
    with patch.open('rb') as stream:
        header = stream.read(32)
    if (len(header) != 32 or header[:8] != b'BSDIFF40' or
            int.from_bytes(header[24:], 'little') != new.stat().st_size):
        raise ValueError('Invalid BSDIFF40 header')
    replay = patch.with_suffix('.replay')
    bsdiff4.file_patch(old, replay, patch)
    with replay.open('rb') as actual, new.open('rb') as expected:
        if hashlib.file_digest(actual, 'sha256').digest() != hashlib.file_digest(expected, 'sha256').digest():
            raise ValueError('Replay SHA256 differs')
        actual.seek(0)
        expected.seek(0)
        while True:
            chunk = expected.read(1024 * 1024)
            if chunk != actual.read(1024 * 1024):
                raise ValueError('Replay bytes differ')
            if not chunk:
                break
    replay.unlink()


if __name__ == '__main__':
    if sys.platform == 'linux':
        import resource
        limit = 5 * 1024 ** 3
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    generate(*map(Path, sys.argv[1:]))
