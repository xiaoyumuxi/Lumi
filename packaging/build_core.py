"""Build the desktop core with a fresh, process-local transport overlay."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


CORE = Path(__file__).resolve().parents[1] / 'core'
TAGS = ('with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,'
        'with_tailscale,badlinkname,tfogo_checklinkname0')
LINK = '-checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=1.14.9'


def build_core(output, *, test=False, package=False, env=None):
    env = dict(os.environ if env is None else env, GOWORK='off', GOFLAGS='')

    def run(*args):
        subprocess.run(args, cwd=CORE, env=env, check=True)

    run('go', 'mod', 'download')
    with tempfile.TemporaryDirectory(prefix='lumi-') as tmp:
        overlay = Path(tmp).resolve() / 'overlay.json'
        run(sys.executable, 'transportpatch/generate.py', '--output', overlay)
        link = '-s -w ' + LINK if package else LINK
        flags = ['-mod=readonly', '-overlay', overlay, '-tags', TAGS, '-ldflags', link]
        if test:
            run('go', 'test', *flags, './...')
        build_flags = ['-trimpath', '-buildvcs=false'] if test or package else []
        run('go', 'build', *flags, *build_flags, '-o', output, './cmd/nexa-core')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--test', action='store_true', help='test before building in CI')
    args = parser.parse_args()
    binary = 'nexa-core.exe' if os.name == 'nt' else 'nexa-core'
    build_core(CORE / 'bin' / binary, test=args.test)
