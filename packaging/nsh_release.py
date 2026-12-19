"""Stage full Lumi applications for NSH 0.10.0; never publish or overwrite releases."""
import argparse
import gzip
import json
import tarfile
from contextlib import ExitStack
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

import release_assets as ra

ROOT = Path(__file__).resolve().parent.parent
BINARIES = ('Lumi', 'lumi-core', 'rill', 'lumi-tailscale', 'lumi-tun-helper')


def config(entry, tag):
    app = json.loads((entry / 'nsh.json').read_bytes())
    ra.require(ra.version(tag) >= (0, 1, 0) and app['version'] == tag[1:]
               and app['id'] == ra.APP_ID and app['name'] == 'Lumi', 'Unexpected NSH app')
    updater = app['updater']
    ra.require(set(updater) == {'github', 'publicKey'} and updater['github'] == ra.PUBLIC
               and updater['publicKey'], 'Expected signed public Lumi feed')
    return updater


def archive(source, target, plat, tag, updater):
    """The legacy ZIP starts *inside* the installation. NSH needs one enclosing folder."""
    mac = plat == 'macOS-arm64'
    root = 'Lumi.app' if mac else 'Lumi'
    resources = 'Contents/Resources/nsh/'
    required = {'Contents/MacOS/' + n for n in (*BINARIES, 'Lumi-ui')}
    with zipfile.ZipFile(source) as src, ExitStack() as stack:
        if mac:
            ra.require(all(p.startswith('Contents/') for p in ra.app_entries(src)), 'Unsafe app ZIP entry')
            stream = stack.enter_context(gzip.GzipFile(filename='', mode='wb', mtime=0,
                                                       fileobj=stack.enter_context(target.open('xb'))))
            dst = stack.enter_context(tarfile.open(fileobj=stream, mode='w|'))
        else:
            ra.windows_layout(src, tag, updater['publicKey'])
            dst = stack.enter_context(zipfile.ZipFile(target, 'x'))
        for item in sorted(src.infolist(), key=lambda i: i.filename):
            path = item.filename
            mode = item.external_attr >> 16
            if mac and path in required:
                ra.require(item.file_size and mode & 0o111, 'Missing executable mode: ' + path)
                required.remove(path)
            if mac:
                member = tarfile.TarInfo(root + '/' + path)
                member.mode = mode & 0o777
                member.size = item.file_size
                with src.open(item) as reader:
                    dst.addfile(member, reader)
                continue
            out = zipfile.ZipInfo(root + '/' + path, (2026, 1, 1, 0, 0, 0))
            out.create_system = 3
            out.external_attr = (stat.S_IFREG | (mode & 0o777)) << 16
            out.compress_type = zipfile.ZIP_DEFLATED
            with src.open(item) as reader, dst.open(out, 'w') as writer:
                shutil.copyfileobj(reader, writer)
        if not mac:
            return
        ra.require(not required and resources + 'bundle.nshc' not in src.namelist(), 'Incomplete Rust app')
        ra.require({'Contents/Info.plist', 'Contents/_CodeSignature/CodeResources'} <= set(src.namelist()),
                   'Incomplete macOS bundle')
        for name, fields in [('app.json', {'name': 'Lumi'}), ('assets/nsh-updater.json', updater)]:
            meta = json.loads(src.read(resources + name))
            expected = dict(fields, id=ra.APP_ID, version=tag[1:])
            ra.require(all(meta.get(k) == v for k, v in expected.items()), 'Wrong packaged ' + name)


def verify(dist, tag, old, public):
    required = set(ra.installers(tag).values()) | set(ra.update_zips(tag).values()) | {ra.SUMS}
    allowed = required | ra.nsh_names(tag, old)
    files = {}
    for path in dist.iterdir():
        ra.require(path.name in allowed and not path.is_symlink() and path.is_file()
                   and path.stat().st_size, 'Unexpected or empty release file')
        files[path.name] = dict(size=path.stat().st_size, digest='sha256:' + ra.sha256(path))
    ra.require(required | {ra.LATEST, ra.SIGNATURE} <= files.keys(), 'Missing release files')
    sums = sorted(files[n]['digest'][7:] + '  ' + n for n in ra.installers(tag).values())
    ra.require(sorted((dist / ra.SUMS).read_text().splitlines()) == sums, 'Incorrect installer hashes')
    ra.verify_nsh(tag, old, files, dist, public)
    with zipfile.ZipFile(dist / ra.update_zips(tag)['Windows-x64']) as source, \
            zipfile.ZipFile(dist / ra.nsh_archives(tag)['windows-x86_64']) as native:
        ra.windows_layout(source, tag, public)
        ra.windows_layout(native, tag, public, native=True)
        ra.require({'Lumi/' + n for n in source.namelist()} == set(native.namelist()),
                   'Windows archive members differ')
        for name in source.namelist():
            with source.open(name) as left, native.open('Lumi/' + name) as right:
                while chunk := left.read(1024 * 1024):
                    ra.require(chunk == right.read(len(chunk)), 'Windows archive content differs')
                ra.require(not right.read(1), 'Windows archive content differs')
    return files


def changelog_notes(entry, tag):
    changelog = entry / 'CHANGELOG.md'
    if not changelog.is_file():
        return None
    text = changelog.read_text(encoding='utf-8')
    match = re.search(rf'^##\s+{re.escape(tag)}(?:\b[^\n]*)?\n(.*?)(?=^##\s+|\Z)', text, re.M | re.S)
    if not match:
        return None
    body = match.group(1).strip()
    return body or None


def build(entry, dist, tag, history, secret):
    updater = config(entry, tag)
    public = updater['publicKey']
    ra.require(secret and secret.strip(), 'Missing NSH_UPDATER_KEY')
    ra.require(subprocess.check_output(['nsh', '--version']).split()[:2] == [b'nsh', b'0.10.0'],
               'Expected NSH 0.10.0')
    old = ra.nsh_previous(history, tag)
    with tempfile.TemporaryDirectory(dir=entry / 'packaging') as folder:
        work = Path(folder)
        args = ['nsh', 'update-manifest', '--entry', entry, '--out', dist, '--base-url', ra.nsh_base(tag)]
        notes = changelog_notes(entry, tag)
        if notes:
            notes_file = work / 'notes.md'
            notes_file.write_text(notes + '\n', encoding='utf-8')
            args.extend(['--notes', notes_file])
        if old:
            prior = ra.source_files(history, old, work, public=public)
            for platform, name in ra.nsh_archives(old).items():
                previous = ra.download(prior[name], work)
                if platform == 'windows-x86_64':
                    with zipfile.ZipFile(previous) as zf:
                        if not ra.windows_layout(zf, old, public, native=True, baseline=True):
                            print('Previous Windows layout differs; full archive only.')
                            continue
                args.extend(['--previous', previous])
        else:
            print('No signed NSH baseline; publishing full archives only.')
        for plat, platform in ra.NSH_PLATFORMS.items():
            target = dist / ra.nsh_archives(tag)[platform]
            archive(dist / ra.update_zips(tag)[plat], target, plat, tag, updater)
            args.append(target)
        key = work / 'sign.secret'
        with os.fdopen(os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as stream:
            stream.write(secret.strip())
        # Never forward CLI diagnostics from a signing invocation or pass key material in argv.
        result = subprocess.run([*args, '--key', key], capture_output=True, timeout=1200,
                                env={'PATH': os.environ['PATH'], 'HOME': os.environ['HOME'], 'TMPDIR': str(work)})
        ra.require(result.returncode == 0, 'NSH update-manifest failed')
    return verify(dist, tag, old, public)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['build', 'verify-draft'])
    parser.add_argument('tag')
    args = parser.parse_args()
    secret = os.environ.pop('NSH_UPDATER_KEY', None)
    tag = args.tag
    public = config(ROOT, tag)['publicKey']
    dist = ROOT / 'dist'
    history = ra.releases(ra.SOURCE)
    ra.require(not any(ra.stable(item) and ra.version(t) >= ra.version(tag) for t, item in history.items()),
               'Not a new stable version')
    if args.command == 'build':
        ra.require(tag not in history, 'Release already exists')
        files = build(ROOT, dist, tag, history, secret)
        # The upload step consumes only this closed, validated list, never a dist/* glob.
        with (ROOT / 'release-assets.txt').open('x') as stream:
            for name in sorted(files):
                print('dist/' + name, file=stream)
    else:
        files = verify(dist, tag, ra.nsh_previous(history, tag), public)
        draft = history[tag]
        ra.require(draft['draft'] is True and draft['target_commitish'] == os.environ['GITHUB_SHA'],
                   'Unexpected release draft')
        uploaded = ra.verify_uploaded(ra.SOURCE, draft, {n: a['digest'] for n, a in files.items()})
        ra.require(uploaded['target_commitish'] == os.environ['GITHUB_SHA'] and
                   all(files[a['name']]['size'] == a['size'] for a in uploaded['assets']), 'Draft changed')


if __name__ == '__main__':
    main()
