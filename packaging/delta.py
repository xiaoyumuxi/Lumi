"""Append verified BSDIFF40 assets to one published Lumi tag; never create a release."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import release_assets as ra

# bsdiff builds a suffix array in RAM. Bound both inputs and run one child at a time.
MAX_INPUT = 192 * 1024 * 1024


def generate(old, new, patch):
    subprocess.run([sys.executable, '-I', str(Path(__file__).with_name('bsdiff_worker.py')),
                    old, new, patch], check=True, timeout=1200,
                   env={k: os.environ[k] for k in ('PATH', 'SYSTEMROOT') if k in os.environ})
    return ra.worthwhile(patch.stat().st_size, new.stat().st_size)


def build(history, tag, files, root):
    outputs = []
    baselines = {}
    for suffix, old_tag in ra.previous(history, tag).items():
        name = ra.installers(tag)[suffix]
        old_name = ra.installers(old_tag)[suffix]
        folder = root / old_tag
        if old_tag not in baselines:
            baselines[old_tag] = ra.source_files(history, old_tag, folder, baseline=True)
        prior = baselines[old_tag][old_name]
        if max(files[name]['size'], prior['size']) > MAX_INPUT:
            print('Full only (memory limit):', name)
            continue
        old = ra.download(prior, folder)
        new = ra.download(files[name], root)
        patch = root / f'{name}.from-{old_tag[1:]}.bsdiff'
        if generate(old, new, patch):
            outputs.append(patch)
            print(patch.name, patch.stat().st_size, 'bytes')
        else:
            print('Full only (patch >= 90%):', name)
        old.unlink()
        new.unlink()
    if outputs:
        sums = root / ra.PATCH_SUMS
        sums.write_bytes(''.join(f'{ra.sha256(p)}  {p.name}\n' for p in sorted(outputs)).encode('ascii'))
        outputs.append(sums)
    return outputs


def publish(tag):
    if os.getenv('GITHUB_ACTIONS'):
        ra.require(os.getenv('GITHUB_REPOSITORY') == ra.SOURCE and
                   (os.getenv('GITHUB_REF') == 'refs/heads/main' or
                    (os.getenv('GITHUB_EVENT_NAME') in ('release', 'push') and
                     os.getenv('GITHUB_REF') == 'refs/tags/' + tag)),
                   'Only the trusted main workflow or this release tag may write')
    full = set(ra.installers(tag).values()) | {ra.SUMS}
    history = ra.releases(ra.SOURCE)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        files = ra.source_files(history, tag, root / 'source')
        outputs = [] if tag == 'v0.0.1' else build(history, tag, files, root)
        expected = {n: files[n]['digest'] for n in full}
        expected.update({p.name: 'sha256:' + ra.sha256(p) for p in outputs})
        ra.require(files.keys() <= expected.keys(), 'Unexpected existing patch')
        if not outputs:
            print('No eligible patches; keeping full installers.')
            return
        # The release may have changed while the suffix arrays were being built.
        item = ra.verify_uploaded(ra.SOURCE, history[tag], {n: a['digest'] for n, a in files.items()})
        ra.upload_missing(ra.SOURCE, item, files, outputs)
        ra.verify_uploaded(ra.SOURCE, item, expected)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tag')
    publish(parser.parse_args().tag)
