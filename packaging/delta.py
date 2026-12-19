"""Append verified update manifests/deltas (or legacy BSDIFF40 installer patches) to one published Lumi tag."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import zipfile

import release_assets as ra

# bsdiff builds a suffix array in RAM. Bound both inputs and run one child at a time.
MAX_INPUT = 192 * 1024 * 1024
APP_ID = 'io.github.xiaoyumuxi.lumi'
ROOTS = {'macOS-arm64': 'Lumi.app', 'Windows-x64': 'Lumi'}


def generate(old, new, patch):
    subprocess.run([sys.executable, '-I', str(Path(__file__).with_name('bsdiff_worker.py')),
                    old, new, patch], check=True, timeout=1200,
                   env={k: os.environ[k] for k in ('PATH', 'SYSTEMROOT') if k in os.environ})
    return ra.worthwhile(patch.stat().st_size, new.stat().st_size)


def inspect_update_zip(path):
    entries = {}
    with zipfile.ZipFile(path, 'r') as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0o777
            mode = 0o755 if (mode & 0o111) else 0o644
            data = zf.read(info.filename)
            entries[info.filename] = (mode, len(data), hashlib.sha256(data).hexdigest())
    return entries


def build_zip_delta(old_zip, new_zip, old_entries, new_entries, dst_zip, work_dir):
    bases = {}
    with zipfile.ZipFile(old_zip, 'r') as ozf, zipfile.ZipFile(new_zip, 'r') as nzf, \
            zipfile.ZipFile(dst_zip, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as dzf:
        for rel in sorted(new_entries):
            mode, new_size, new_sha = new_entries[rel]
            old_meta = old_entries.get(rel)
            if old_meta and old_meta[2] == new_sha:
                continue  # Unchanged file: copied directly from installed app.
            new_bytes = nzf.read(rel)
            used_patch = False
            if old_meta and old_meta[1] > 0 and new_size > 0 and max(old_meta[1], new_size) <= MAX_INPUT:
                old_bytes = ozf.read(rel)
                old_tmp = work_dir / 'old.bin'
                new_tmp = work_dir / 'new.bin'
                patch_tmp = work_dir / 'patch.bsdiff'
                old_tmp.write_bytes(old_bytes)
                new_tmp.write_bytes(new_bytes)
                try:
                    subprocess.run(
                        [sys.executable, '-I', str(Path(__file__).with_name('bsdiff_worker.py')),
                         old_tmp, new_tmp, patch_tmp],
                        check=True, timeout=1200,
                        env={k: os.environ[k] for k in ('PATH', 'SYSTEMROOT') if k in os.environ},
                    )
                    patch_bytes = patch_tmp.read_bytes()
                    if len(patch_bytes) < len(new_bytes):
                        info = zipfile.ZipInfo(rel + '.bsdiff', date_time=(2026, 1, 1, 0, 0, 0))
                        info.compress_type = zipfile.ZIP_DEFLATED
                        info.external_attr = (stat.S_IFREG | 0o644) << 16
                        dzf.writestr(info, patch_bytes)
                        bases[rel] = old_meta[2]
                        used_patch = True
                finally:
                    for p in (old_tmp, new_tmp, patch_tmp):
                        if p.exists():
                            p.unlink()
            if not used_patch:
                info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (stat.S_IFREG | mode) << 16
                dzf.writestr(info, new_bytes)
    return bases


def sign_manifest(manifest_obj, dst_envelope, work_dir):
    signer = os.getenv('LUMI_UPDATESIGN', '').strip()
    ra.require(bool(signer) and Path(signer).is_file(), 'LUMI_UPDATESIGN binary required to sign update manifests')
    ra.require(bool(os.getenv('LUMI_UPDATE_KEY', '').strip()), 'LUMI_UPDATE_KEY secret required')
    raw_path = work_dir / 'manifest.json'
    raw_path.write_bytes(json.dumps(manifest_obj, separators=(',', ':'), sort_keys=True).encode('utf-8'))
    subprocess.run([signer, str(raw_path), str(dst_envelope)], check=True, timeout=60)
    raw_path.unlink()


def build_updates(history, tag, files, root):
    uzips = ra.update_zips(tag)
    present_plats = [plat for plat, name in uzips.items() if name in files]
    if not present_plats:
        return []
    outputs = []
    prev_map = ra.previous_update(history, tag)
    baselines = {}
    sum_entries = {}
    for plat in present_plats:
        full_name = uzips[plat]
        full_path = ra.download(files[full_name], root)
        sum_entries[full_name] = files[full_name]['digest'][7:]
        windows = plat == 'Windows-x64' and ra.version(tag) >= (0, 1, 0)
        if windows:
            public = ra.updater_public()
            with zipfile.ZipFile(full_path) as zf:
                ra.windows_layout(zf, tag, public)
        new_entries = inspect_update_zip(full_path)
        manifest = {
            'schema': 1,
            'app': APP_ID,
            'version': tag[1:],
            'platform': plat,
            'root': ROOTS[plat],
            'files': [
                {'path': rel, 'mode': mode, 'size': size, 'sha256': sha}
                for rel, (mode, size, sha) in sorted(new_entries.items())
            ],
            'full': {
                'name': full_name,
                'size': full_path.stat().st_size,
                'sha256': ra.sha256(full_path),
            },
        }
        old_tag = prev_map.get(plat)
        if old_tag:
            old_name = ra.update_zips(old_tag)[plat]
            folder = root / ('u_' + old_tag)
            if old_tag not in baselines:
                baselines[old_tag] = ra.source_files(history, old_tag, folder, baseline=True)
            old_path = ra.download(baselines[old_tag][old_name], folder)
            if windows:
                with zipfile.ZipFile(old_path) as zf:
                    if not ra.windows_layout(zf, old_tag, public, baseline=True):
                        print('Update full only (Windows layout changed):', full_name)
                        old_tag = None
        if old_tag:
            old_entries = inspect_update_zip(old_path)
            delta_name = f'Lumi-{tag[1:]}-{plat}.from-{old_tag[1:]}.update.zip'
            delta_path = root / delta_name
            work_dir = root / ('work_' + plat)
            work_dir.mkdir(exist_ok=True)
            bases = build_zip_delta(old_path, full_path, old_entries, new_entries, delta_path, work_dir)
            if ra.worthwhile(delta_path.stat().st_size, full_path.stat().st_size):
                delta_sha = ra.sha256(delta_path)
                manifest['delta'] = {
                    'from': old_tag[1:],
                    'name': delta_name,
                    'size': delta_path.stat().st_size,
                    'sha256': delta_sha,
                    'bases': bases,
                }
                outputs.append(delta_path)
                sum_entries[delta_name] = delta_sha
                print(delta_name, delta_path.stat().st_size, 'bytes')
            else:
                delta_path.unlink()
                print('Update full only (delta >= 90%):', full_name)
            old_path.unlink()

        env_name = ra.update_manifests(tag)[plat]
        env_path = root / env_name
        sign_dir = root / ('sign_' + plat)
        sign_dir.mkdir(exist_ok=True)
        sign_manifest(manifest, env_path, sign_dir)
        outputs.append(env_path)
        sum_entries[env_name] = ra.sha256(env_path)
        full_path.unlink()

    sums = root / ra.UPDATE_SUMS
    sums.write_bytes(''.join(f'{sum_entries[n]}  {n}\n' for n in sorted(sum_entries)).encode('ascii'))
    outputs.append(sums)
    return outputs


def build(history, tag, files, root):
    if set(ra.update_zips(tag).values()) & files.keys():
        # Desktop updates use signed .update.zip archives. Android still updates
        # by patching the installed APK, which the package installer verifies.
        outputs = build_updates(history, tag, files, root)
        outputs += build_installer_patches(history, tag, files, root, ('Android-arm64.apk',))
        return outputs
    return build_installer_patches(history, tag, files, root, ra.PLATFORMS)


def build_installer_patches(history, tag, files, root, suffixes):
    outputs = []
    baselines = {}
    for suffix, old_tag in ra.previous(history, tag).items():
        if suffix not in suffixes or ra.installers(tag)[suffix] not in files:
            continue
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
    base_names = set(ra.installers(tag).values()) | {ra.SUMS} | set(ra.update_zips(tag).values())
    history = ra.releases(ra.SOURCE)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        files = ra.source_files(history, tag, root / 'source')
        base_names.update(ra.nsh_names(tag, ra.nsh_previous(history, tag)))
        outputs = [] if tag == 'v0.0.1' else build(history, tag, files, root)
        expected = {n: files[n]['digest'] for n in (base_names & files.keys())}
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
