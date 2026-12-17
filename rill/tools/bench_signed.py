"""Build a disposable dual-mode Release host and compare static/signed Direct."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sign_module import LIBRARIES


def main():
    seed = 'RILL_MODULE_SIGNING_SEED'
    if seed in os.environ:
        raise RuntimeError('Never pass signing credentials to benchmarks')
    key = Ed25519PrivateKey.generate()
    root = Path(__file__).resolve().parents[1]
    target = next(line[6:] for line in subprocess.check_output(
        ['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        dest = Path(tmp)
        env = dict(os.environ, CARGO_TARGET_DIR=str(dest), RILL_BUILD_ID=secrets.token_hex(32),
                   RILL_MODULE_PUBLIC_KEY=key.public_key().public_bytes_raw().hex())
        for options in (['-p', 'rill'], ['--manifest-path', 'modules/direct/Cargo.toml']):
            subprocess.run(['cargo', 'build', '--quiet', '--release', '--locked', *options],
                           cwd=root, env=env, check=True)
        package = dest / 'package'
        subprocess.run([sys.executable, '-B', 'tools/sign_module.py', '--output', package,
                        '--target', target, '--library', dest / 'release' / LIBRARIES[target]],
                       cwd=root, env={**env, seed: key.private_bytes_raw().hex()}, check=True)
        return subprocess.run([sys.executable, '-B', root / 'tools/bench_relay.py', *sys.argv[1:],
                               '--binary', dest / 'release/rill', '--module-dir', package]).returncode


if __name__ == '__main__':
    sys.exit(main())
