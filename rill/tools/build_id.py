"""Derive a distinct public compatibility ID for a CI host/module pair."""
import hashlib
import os
from pathlib import Path
import subprocess


def build_id():
    fields = [b'rill-native-v2/release/no-default-features',
              subprocess.check_output(['rustc', '-vV']),
              Path(__file__).resolve().parents[1].joinpath('Cargo.lock').read_bytes(),
              *(Path(__file__).resolve().parents[1].joinpath('modules', name, 'Cargo.lock').read_bytes()
                for name in ('direct', 'vless', 'hy2'))]
    for name in ('GITHUB_REPOSITORY', 'GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT',
                 'RILL_MODULE_PUBLIC_KEY', 'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS'):
        fields.append(os.environ.get(name, '').encode())
    return hashlib.sha256(b'\0'.join(fields)).hexdigest()


if __name__ == '__main__':
    print(build_id())
