"""Real CLI and offline GitHub fixtures. Only disposable keys under packaging/."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import mirror
import nsh_release as nr
import release_assets as ra


class NativeReleaseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=nr.ROOT / 'packaging')))
        (self.root / 'packaging').mkdir()
        (self.root / 'App.tsx').touch()
        subprocess.run(['nsh', 'keygen', 'test'], cwd=self.root, check=True, capture_output=True)
        self.public = (self.root / 'test.pub').read_text().strip()
        self.secret = (self.root / 'test.secret').read_text()
        self.updater = dict(github=ra.PUBLIC, publicKey=self.public)
        self.common = os.urandom(32000)
        pins = {k: hashlib.sha256(k.encode()).hexdigest() for k in ra.WINTUN_SHA256}
        self.enterContext(patch.object(ra, 'WINTUN_SHA256', pins))
        self.history = {'v0.0.7': dict(draft=False, prerelease=False, published_at='date',
                                       assets=[dict(name=n) for n in ra.update_zips('v0.0.7').values()])}

    def stage(self, tag):
        dist = self.root / tag
        dist.mkdir()
        app = dict(id=ra.APP_ID, version=tag[1:], name='Lumi')
        (self.root / 'nsh.json').write_text(json.dumps(dict(app, updater=self.updater)))
        for n in ra.installers(tag).values():
            (dist / n).write_bytes(b'installer')
        (dist / ra.SUMS).write_text(''.join(ra.sha256(dist / n) + '  ' + n + '\n'
                                           for n in ra.installers(tag).values()))
        for plat, name in ra.update_zips(tag).items():
            mac = plat == 'macOS-arm64'
            resources = 'Contents/Resources/nsh/' if mac else 'nsh/'
            binaries = (['Contents/MacOS/' + n for n in (*nr.BINARIES, 'Lumi-ui')] if mac else
                        [n + '.exe' for n in (*nr.BINARIES, 'Lumi-ui')])
            with zipfile.ZipFile(dist / name, 'w') as z:
                for path in binaries:
                    info = zipfile.ZipInfo(path)
                    info.external_attr = (stat.S_IFREG | 0o755) << 16
                    z.writestr(info, self.common + tag.encode())
                if mac:
                    z.writestr('Contents/Info.plist', b'plist')
                    z.writestr('Contents/_CodeSignature/CodeResources', b'signature')
                else:
                    for path in ra.WINTUN_SHA256:
                        z.writestr(path, path.encode())
                z.writestr(resources + 'app.json', json.dumps(app))
                z.writestr(resources + 'assets/nsh-updater.json', json.dumps(dict(app, **self.updater)))
        return dist

    def test_first_release_and_previous(self):
        tag = 'v0.1.0'
        dist = self.stage(tag)
        files = nr.build(self.root, dist, tag, self.history, self.secret)
        self.assertEqual(len(files), 10)
        manifest = json.loads((dist / ra.LATEST).read_bytes())
        self.assertEqual(set(manifest['platforms']), {'macos-aarch64', 'windows-x86_64'})
        self.assertFalse(any('deltas' in a for a in manifest['platforms'].values()))
        with tarfile.open(dist / 'Lumi-0.1.0-macos-aarch64.tar.gz') as app:
            self.assertTrue(all(n.startswith('Lumi.app/Contents/') for n in app.getnames()))
            self.assertEqual(app.getmember('Lumi.app/Contents/MacOS/rill').mode, 0o755)
        with zipfile.ZipFile(dist / 'Lumi-0.1.0-windows-x86_64.zip') as app:
            self.assertTrue(all(n.startswith('Lumi/') for n in app.namelist()))
            self.assertEqual(set(app.namelist()), {'Lumi/' + p for p in (
                'Lumi.exe', 'Lumi-ui.exe', 'lumi-core.exe', 'rill.exe', 'lumi-tailscale.exe',
                'lumi-tun-helper.exe', 'nsh/app.json', 'nsh/assets/nsh-updater.json',
                'wintun/amd64/wintun.dll', 'wintun/LICENSE.txt')})
            self.assertEqual(app.read('Lumi/lumi-tailscale.exe'), self.common + tag.encode())
        assets = []
        for i, (name, meta) in enumerate(files.items(), 1):
            assets.append(dict(meta, id=i, name=name, state='uploaded',
                               url=f'https://api.github.com/repos/{ra.SOURCE}/releases/assets/{i}',
                               browser_download_url=f'https://github.com/{ra.SOURCE}/releases/download/{tag}/{name}'))
        self.history[tag] = dict(id=1, tag_name=tag, draft=False, prerelease=False,
                                 published_at='date', assets=assets)

        def api(repo, endpoint, *args, output):
            self.assertEqual(repo, ra.SOURCE)
            name = next(a['name'] for a in assets if endpoint == f"/assets/{a['id']}")
            output.write((dist / name).read_bytes())

        # A mirror must independently verify the signed feed even when no upload is needed.
        mirrored = dict(self.history[tag], assets=[dict(a, url=a['url'].replace(ra.SOURCE, ra.PUBLIC),
                        browser_download_url=a['browser_download_url'].replace(ra.SOURCE, ra.PUBLIC))
                        for a in assets])
        with patch.dict(os.environ, GITHUB_REPOSITORY=ra.PUBLIC, NSH_UPDATER_PUBLIC_KEY=self.public), \
                patch.object(ra, 'api', api), patch.object(ra, 'upload_missing') as upload:
            mirror.sync_tag(self.history, {tag: mirrored}, tag)
            upload.assert_not_called()
            assets.append(dict(assets[0], name='unlisted.patch'))
            with self.assertRaisesRegex(ValueError, 'unexpected asset'):
                mirror.sync_tag(self.history, {}, tag)
            assets.pop()
            sig = next(a for a in assets if a['name'] == ra.SIGNATURE)
            assets.remove(sig)
            with self.assertRaisesRegex(ValueError, 'Incomplete NSH'):
                mirror.sync_tag(self.history, {}, tag)
            assets.insert(sig['id'] - 1, sig)
            upload.assert_not_called()
        new = 'v0.1.1'
        target = self.stage(new)
        with patch.object(ra, 'api', api):
            self.assertEqual(len(nr.build(self.root, target, new, self.history, self.secret)), 12)
        for p, a in json.loads((target / ra.LATEST).read_bytes())['platforms'].items():
            delta = a['deltas'][0]
            self.assertEqual(delta['from'], '0.1.0')
            name = f'Lumi-0.1.1-{p}.from-0.1.0.patch'
            self.assertEqual(delta['url'], f'https://github.com/xiaoyumuxi/Lumi-release/releases/download/v0.1.1/{name}')
            self.assertEqual((target / name).read_bytes()[:4], bytes.fromhex('28b52ffd'))
        (target / name).write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'Invalid NSH asset'):
            nr.verify(target, new, tag, self.public)
        (dist / ra.LATEST).write_bytes((dist / ra.LATEST).read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'signature'):
            nr.verify(dist, tag, None, self.public)
        self.assertFalse(list((self.root / 'packaging').iterdir()))

    def test_unsafe_or_missing_input(self):
        tag = 'v0.1.0'
        dist = self.stage(tag)
        with self.assertRaisesRegex(ValueError, 'Missing NSH'):
            nr.build(self.root, dist, tag, self.history, '')
        with zipfile.ZipFile(dist / ra.update_zips(tag)['macOS-arm64'], 'a') as z:
            z.writestr('../bad', b'bad')
        with self.assertRaisesRegex(ValueError, 'Unsafe'):
            nr.build(self.root, dist, tag, self.history, self.secret)

    def test_missing_sidecar_and_orphan_attachment(self):
        tag = 'v0.1.0'
        dist = self.stage(tag)
        source = dist / ra.update_zips(tag)['Windows-x64']
        partial = self.root / 'partial.zip'
        with zipfile.ZipFile(source) as src, zipfile.ZipFile(partial, 'x') as dst:
            for entry in src.infolist():
                if entry.filename != 'lumi-tun-helper.exe':
                    dst.writestr(entry, src.read(entry))
        with self.assertRaisesRegex(ValueError, 'Incomplete Rust app'):
            nr.archive(partial, self.root / 'bad.zip', 'Windows-x64', tag, self.updater)
        nr.build(self.root, dist, tag, self.history, self.secret)
        (dist / 'Lumi-0.1.0-windows-x86_64.from-0.0.7.patch').write_bytes(b'orphan')
        with self.assertRaisesRegex(ValueError, 'Unexpected'):
            nr.verify(dist, tag, None, self.public)

    def test_windows_rejects_mixed_nested_and_incomplete_archives(self):
        tag = 'v0.1.0'
        dist = self.stage(tag)
        source = dist / ra.update_zips(tag)['Windows-x64']
        with zipfile.ZipFile(source) as zf:
            files = {i.filename: (i, zf.read(i)) for i in zf.infolist()}
        bad = self.root / 'invalid.zip'
        for path in [*files, 'ui/Lumi.exe', 'UI/nsh/app.json', 'Lumi/nsh/app.json',
                     'wintun.dll', 'WINtun.DLL', 'other/wintun.dll', 'wintun/x86/wintun.dll',
                     'nexa-core.exe', 'nsh/bundle.nshc', 'LUMI-UI.EXE', 'other/Lumi.exe']:
            with self.subTest(path=path):
                with zipfile.ZipFile(bad, 'w') as zf:
                    for name, (info, data) in files.items():
                        if name != path:
                            zf.writestr(info, data)
                    if path not in files:
                        zf.writestr(path, b'old')
                with self.assertRaises(ValueError):
                    nr.archive(bad, self.root / 'invalid-native.zip', 'Windows-x64', tag, self.updater)
        nr.build(self.root, dist, tag, self.history, self.secret)
        with zipfile.ZipFile(source, 'a') as zf:
            zf.writestr('ui/nsh/app.json', b'{}')
        with self.assertRaisesRegex(ValueError, 'Mixed'):
            nr.verify(dist, tag, None, self.public)

    def test_windows_wintun_pins_and_pre_bundle_baseline(self):
        tag = 'v0.1.0'
        source = self.stage(tag) / ra.update_zips(tag)['Windows-x64']
        target = self.root / 'fixture.zip'
        for changed in [None, *ra.WINTUN_SHA256]:
            with zipfile.ZipFile(source) as src, zipfile.ZipFile(target, 'w') as dst:
                for info in src.infolist():
                    if changed is None and info.filename in ra.WINTUN_SHA256:
                        continue
                    dst.writestr(info, b'tampered' if info.filename == changed else src.read(info))
            with zipfile.ZipFile(target) as zf:
                with self.assertRaisesRegex(ValueError, 'Wintun'):
                    ra.windows_layout(zf, tag, self.public)
                if changed is None:
                    self.assertTrue(ra.windows_layout(zf, tag, self.public, baseline=True))
                else:
                    with self.assertRaisesRegex(ValueError, 'Wintun'):
                        ra.windows_layout(zf, tag, self.public, baseline=True)

    def test_previous_nested_windows_is_full_only(self):
        old, new = 'v0.1.0', 'v0.1.1'
        dist = self.stage(old)
        target = self.stage(new)
        mac, win = ra.nsh_archives(old).values()
        nr.archive(dist / ra.update_zips(old)['macOS-arm64'], dist / mac, 'macOS-arm64', old, self.updater)
        with zipfile.ZipFile(dist / ra.update_zips(old)['Windows-x64']) as src, \
                zipfile.ZipFile(dist / win, 'x') as dst:
            for info in src.infolist():
                data = src.read(info)
                path = info.filename.replace('Lumi-ui.exe', 'ui/Lumi.exe').replace('nsh/', 'ui/nsh/')
                info.filename = 'Lumi/' + path
                dst.writestr(info, data)
        with zipfile.ZipFile(dist / win) as zf, self.assertRaises(ValueError):
            ra.windows_layout(zf, old, self.public, native=True)
        self.history[old] = dict(draft=False, prerelease=False, published_at='date', assets=[dict(name=ra.LATEST)])
        prior = {n: dist / n for n in (mac, win)}
        with patch.object(ra, 'source_files', return_value=prior), \
                patch.object(ra, 'download', side_effect=lambda path, _: path):
            nr.build(self.root, target, new, self.history, self.secret)
        platforms = json.loads((target / ra.LATEST).read_bytes())['platforms']
        self.assertIn('deltas', platforms['macos-aarch64'])
        self.assertNotIn('deltas', platforms['windows-x86_64'])
        self.assertFalse(list(target.glob('*windows*.patch')))

    def test_wrong_key_fails_closed(self):
        tag = 'v0.1.0'
        dist = self.stage(tag)
        subprocess.run(['nsh', 'keygen', 'other'], cwd=self.root, check=True, capture_output=True)
        with self.assertRaisesRegex(ValueError, 'update-manifest failed'):
            nr.build(self.root, dist, tag, self.history, (self.root / 'other.secret').read_text())
        self.assertFalse((dist / ra.SIGNATURE).exists())
        self.assertFalse(list((self.root / 'packaging').iterdir()))
