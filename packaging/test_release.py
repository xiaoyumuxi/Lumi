"""Offline release contract tests. Only the local pinned diff worker may run."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import bsdiff4
import bsdiff_worker
import delta
import mirror
import release_assets as ra

RUN = subprocess.run
OLD = 'v0.0.2'
NEW = 'v0.0.3'


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.repos = {ra.SOURCE: {}, ra.PUBLIC: {}}
        self.data = {}
        self.writes = []
        self.old = self.release(OLD)
        self.new = self.release(NEW)
        self.enterContext(patch.dict(os.environ, GITHUB_ACTIONS='', GH_TOKEN='test-only'))
        self.enterContext(patch.object(subprocess, 'run', side_effect=self.fake_run))

    def release(self, tag, platforms=ra.PLATFORMS):
        item = dict(tag_name=tag, id=len(self.repos[ra.SOURCE]) + 1, assets=[],
                    draft=False, prerelease=False, published_at='2026-01-01T00:00:00Z')
        self.repos[ra.SOURCE][tag] = item
        for suffix in platforms:
            self.add(ra.SOURCE, item, ra.installers(tag)[suffix], bytes(range(256)) * 32 + (tag + suffix).encode())
        sums = ''.join(a['digest'][7:] + '  ' + a['name'] + '\n' for a in item['assets'])
        self.add(ra.SOURCE, item, ra.SUMS, sums.encode())
        return item

    def add(self, repo, item, name, data):
        key = len(self.data) + 1
        self.data[key] = data
        item['assets'].append(dict(name=name, id=key, size=len(data), state='uploaded',
                                   digest='sha256:' + digest(data),
                                   url=f'https://api.github.com/repos/{repo}/releases/assets/{key}',
                                   browser_download_url=f"https://github.com/{repo}/releases/download/{item['tag_name']}/{name}"))

    def fake_run(self, args, **kwargs):
        if args[0] == sys.executable:
            self.assertEqual(args[1], '-I')
            self.assertEqual(Path(args[2]).name, 'bsdiff_worker.py')
            self.assertNotIn('GH_TOKEN', kwargs['env'])
            return RUN(args, **kwargs)
        if args[:3] == ['gh', 'release', 'upload']:
            _, _, _, tag, filename, flag, host = args
            self.assertEqual(flag, '-R')
            repo = host.removeprefix('github.com/')
            p = Path(filename)
            self.writes.append((repo, p.name))
            self.add(repo, self.repos[repo][tag], p.name, p.read_bytes())
            return
        self.assertEqual(args[:4], ['gh', 'api', '--hostname', 'github.com'])
        repo, endpoint = args[4].removeprefix('repos/').split('/releases')
        releases = self.repos[repo]
        if endpoint == '?per_page=100':
            self.assertEqual(args[5:], ['--paginate', '--slurp'])
            result = [[item] for item in releases.values()]
        elif endpoint.startswith('/assets/'):
            self.assertEqual(repo, ra.SOURCE)
            self.assertEqual(args[5:], ['-H', 'Accept: application/octet-stream'])
            kwargs['stdout'].write(self.data[int(endpoint.split('/')[-1])])
            return
        elif endpoint == '':
            self.assertEqual(repo, ra.PUBLIC)
            fields = dict(s.split('=', 1) for s in args[6::2])
            tag = fields['tag_name']
            self.assertEqual(fields['draft'], 'true')
            self.assertNotIn(tag, releases)
            fields.update(id=100 + len(releases), draft=True, prerelease=False, assets=[], published_at=None)
            result = releases[tag] = fields
            self.writes.append((repo, 'create'))
        else:
            result = next(r for r in releases.values() if r['id'] == int(endpoint[1:]))
            if '-X' in args:
                self.assertEqual(repo, ra.PUBLIC)
                if 'draft=false' in args:
                    result.update(draft=False, published_at='2026-01-01T00:00:00Z')
                else:
                    self.assertFalse(result['draft'])
                    self.assertTrue(args[-1].startswith('body='))
                for arg in args:
                    if arg.startswith('body='):
                        result['body'] = arg[5:]
                self.writes.append((repo, args[-1]))
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(result).encode())

    def test_verified_notes_on_publish_and_backfill(self):
        notes = '### 新功能（feat）\n\n- 新功能\n\n### 修复（fix）\n\n- 修复'
        data = json.dumps({'notes': notes}).encode()
        self.add(ra.SOURCE, self.new, ra.LATEST, data)

        def verified(history, tag, root):
            (root / ra.LATEST).write_bytes(data)
            (root / ra.SUMS).write_bytes(self.data[self.new['assets'][-2]['id']])
            return {a['name']: a for a in history[tag]['assets']}

        with patch.object(ra, 'source_files', verified):
            mirror.mirror(NEW)
            item = self.repos[ra.PUBLIC][NEW]
            expected = mirror.NOTES + '\n\n' + notes
            self.assertEqual(item['body'], expected)
            item['body'] = mirror.NOTES
            self.writes.clear()
            mirror.mirror(NEW)
            self.assertEqual(item['body'], expected)
            self.assertEqual(len(self.writes), 1)
            self.writes.clear()
            mirror.mirror(NEW)
            item['body'] = '手写说明'
            mirror.mirror(NEW)
            self.assertEqual(item['body'], '手写说明')
            self.assertFalse(self.writes)

    def test_end_to_end_late_patches_and_idempotence(self):
        mirror.mirror(None)
        public = self.repos[ra.PUBLIC][NEW]
        self.assertTrue(ra.stable(public))
        self.assertEqual(len(public['assets']), 4)
        delta.publish(NEW)
        mirror.mirror(NEW)
        self.assertEqual(len(public['assets']), 8)
        self.assertEqual(self.writes[-1], (ra.PUBLIC, ra.PATCH_SUMS))
        data = {a['name']: self.data[a['id']] for a in public['assets']}
        expected = []
        for i, platform in enumerate(ra.PLATFORMS):
            name = f'Lumi-0.0.3-{platform}'
            patch_name = name + '.from-0.0.2.bsdiff'
            payload = data[patch_name]
            self.assertEqual(payload[:8], b'BSDIFF40')
            self.assertLess(10 * len(payload), 9 * len(data[name]))
            replay = bsdiff4.patch(self.data[self.old['assets'][i]['id']], payload)
            self.assertEqual(replay, data[name])
            self.assertEqual(digest(replay), digest(data[name]))
            expected.append(digest(payload) + '  ' + patch_name)
        self.assertEqual(data[ra.PATCH_SUMS].decode().splitlines(), sorted(expected, key=lambda s: s[66:]))
        self.writes.clear()
        delta.publish(NEW)
        mirror.mirror(NEW)
        self.assertFalse(self.writes)
        mirror.mirror(OLD)
        self.assertEqual(self.writes[-1], (ra.PUBLIC, 'make_latest=false'))

    def test_scheduled_bootstrap_includes_the_public_baseline(self):
        delta.publish(NEW)
        mirror.mirror(None)
        self.assertEqual(list(self.repos[ra.PUBLIC]), [OLD, NEW])
        self.assertEqual(len(self.repos[ra.PUBLIC][OLD]['assets']), 4)
        self.assertEqual(len(self.repos[ra.PUBLIC][NEW]['assets']), 8)
        self.writes.clear()
        mirror.mirror(None)
        self.assertFalse(self.writes)

    def test_ci_permissions_and_immutable_releases(self):
        with patch.dict(os.environ, GITHUB_ACTIONS='true', GITHUB_REPOSITORY=ra.SOURCE,
                        GITHUB_REF='refs/pull/20/merge', GITHUB_EVENT_NAME='pull_request'):
            with self.assertRaises(ValueError):
                delta.publish(NEW)
            with self.assertRaises(ValueError):
                mirror.mirror(NEW)
        self.new['immutable'] = True
        with self.assertRaisesRegex(ValueError, 'Immutable release'):
            delta.publish(NEW)
        self.assertFalse(self.writes)

    def test_original_manifest_is_accepted(self):
        item = self.release('v0.0.1')
        hashes = ['ad07177c562cfde25ffe7dc6d84abaa25a16c7b1620a0dacb4975b07febf8245',
                  'c017a9322c1ee3ed9fab21f33f1822f1028ce180afc9c8df0c2d275427e9efa9',
                  'c77e6969b51b0bac5488503763b918d6d00c8a928a34fc073e4f4d2d18a89cba']
        sums = item['assets'].pop()
        for a, value in zip(item['assets'], hashes):
            a['digest'] = 'sha256:' + value
        lines = [a['digest'][7:] + '  ' + a['name'] + '\n' for a in reversed(item['assets'])]
        self.data[sums['id']] = ''.join(lines).encode()
        sums['digest'] = 'sha256:' + digest(self.data[sums['id']])
        item['assets'].append(sums)
        delta.publish('v0.0.1')
        self.assertFalse(self.writes)

    def test_previous_numeric_per_platform(self):
        self.release('v0.0.10', ra.PLATFORMS[:1])
        self.release('v0.0.11')['draft'] = True
        self.release('v0.0.12')['prerelease'] = True
        self.release('v0.0.14')
        self.release('v0.0.20')
        history = ra.releases(ra.SOURCE)
        self.assertEqual(ra.previous(history, 'v0.0.14'), dict(zip(ra.PLATFORMS, ['v0.0.10', NEW, NEW])))
        delta.publish('v0.0.14')
        self.assertIn((ra.SOURCE, 'Lumi-0.0.14-macOS-arm64.dmg.from-0.0.10.bsdiff'), self.writes)

    def test_full_only_and_boundary(self):
        delta.publish(OLD)
        with patch.object(delta, 'MAX_INPUT', 100):
            delta.publish(NEW)
        self.assertFalse(self.writes)
        self.assertEqual([ra.worthwhile(n, 100) for n in (0, 89, 90, 91)], [False, True, False, False])
        with tempfile.TemporaryDirectory() as folder:
            old, new, out = (Path(folder) / n for n in ('old', 'new', 'out.bsdiff'))
            old.write_bytes(b'a')
            new.write_bytes(b'b')
            self.assertFalse(delta.generate(old, new, out))

    def test_unsafe_inputs(self):
        for tag in ('v01.0.2', '0.0.2', 'v1.2.3-rc', '../bad', 'v1.2.3\n', '--help', 'v１.2.3'):
            with self.assertRaises(ValueError):
                mirror.mirror(tag)
        for field, value in [('draft', True), ('prerelease', True), ('published_at', None)]:
            with patch.dict(self.new, {field: value}), self.assertRaises(ValueError):
                delta.publish(NEW)
        asset = self.new['assets'][0]
        for field, value in [('url', 'https://example.org/'), ('browser_download_url', asset['browser_download_url'] + '?x'),
                             ('size', 0), ('state', 'starter'), ('digest', None), ('name', '../x'),
                             ('name', asset['name'] + '.from-0.0.4.bsdiff')]:
            with patch.dict(asset, {field: value}), self.assertRaises(ValueError):
                mirror.mirror(NEW)
        self.new['assets'].append(copy.copy(asset))
        with self.assertRaises(ValueError):
            mirror.mirror(NEW)
        self.assertFalse(self.writes)

    def test_legacy_pin_and_download_integrity(self):
        self.release('v0.0.1')
        with self.assertRaisesRegex(ValueError, 'legacy'):
            mirror.mirror('v0.0.1')
        self.data[self.new['assets'][0]['id']] = b'changed'
        with self.assertRaisesRegex(ValueError, 'Download mismatch'):
            mirror.mirror(NEW)
        sums = self.new['assets'][-1]
        self.data[sums['id']] = b'0' * 64 + b'  extra\n'
        sums.update(size=len(self.data[sums['id']]), digest='sha256:' + digest(self.data[sums['id']]))
        with self.assertRaisesRegex(ValueError, 'Invalid SHA256SUMS'):
            delta.publish(NEW)
        self.assertFalse(self.writes)

    def test_incomplete_source_and_conflicting_mirror(self):
        delta.publish(NEW)
        self.new['assets'].pop()  # interrupted before patch manifest
        with self.assertRaisesRegex(ValueError, 'Incomplete patch'):
            mirror.mirror(NEW)
        self.writes.clear()
        with self.assertRaisesRegex(ValueError, 'Incomplete patch'):
            mirror.mirror(None)
        self.assertFalse(self.writes)
        delta.publish(NEW)
        self.assertEqual(self.writes, [(ra.SOURCE, ra.PATCH_SUMS)])
        mirror.mirror(NEW)
        self.repos[ra.PUBLIC][NEW]['assets'][0]['digest'] = 'sha256:' + '0' * 64
        self.writes.clear()
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            mirror.mirror(NEW)
        self.assertFalse(self.writes)

    def test_resume_only_own_draft(self):
        with patch.object(ra, 'upload_missing', side_effect=RuntimeError), self.assertRaises(RuntimeError):
            mirror.mirror(NEW)
        draft = self.repos[ra.PUBLIC][NEW]
        with patch.dict(draft, body='someone else'), self.assertRaises(ValueError):
            mirror.mirror(NEW)
        mirror.mirror(NEW)
        self.assertTrue(ra.stable(draft))
        self.assertEqual(self.writes.count((ra.PUBLIC, 'create')), 1)

    def test_mismatched_replay(self):
        with tempfile.TemporaryDirectory() as folder:
            old, new, out = (Path(folder) / n for n in ('old', 'new', 'out.bsdiff'))
            old.write_bytes(b'old')
            new.write_bytes(b'new')
            with patch.object(bsdiff4, 'file_patch', side_effect=lambda a, b, c: b.write_bytes(b'bad')):
                with self.assertRaisesRegex(ValueError, 'Replay SHA256'):
                    bsdiff_worker.generate(old, new, out)

    def test_first_rust_update_skips_legacy_archives_not_installers(self):
        history = self.repos[ra.SOURCE]
        for name in ra.update_zips(NEW).values():
            self.add(ra.SOURCE, self.new, name, b'legacy')
        tag = 'v0.1.0'
        self.assertEqual(ra.previous_update(history, tag), {})
        self.assertEqual(ra.previous(history, tag), dict.fromkeys(ra.PLATFORMS, NEW))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prior = ra.source_files(history, NEW, root / 'legacy', baseline=True)
            self.assertIn(ra.installers(NEW)['Windows-x64.exe'], prior)
            full = ra.update_zips(tag)['Windows-x64']
            app = dict(id=ra.APP_ID, version=tag[1:], name='Lumi')
            with zipfile.ZipFile(root / full, 'x') as zf:
                for name in ra.WINDOWS_EXES:
                    info = zipfile.ZipInfo(name)
                    info.external_attr = (stat.S_IFREG | 0o755) << 16
                    zf.writestr(info, b'exe')
                for path in ra.WINTUN_SHA256:
                    zf.writestr(path, path.encode())
                zf.writestr('nsh/app.json', json.dumps(app))
                zf.writestr('nsh/assets/nsh-updater.json', json.dumps(dict(app, github=ra.PUBLIC, publicKey='test')))
            item = self.release(tag)
            self.add(ra.SOURCE, item, full, (root / full).read_bytes())
            files = {full: item['assets'][-1]}
            (root / full).unlink()
            pins = {k: digest(k.encode()) for k in ra.WINTUN_SHA256}
            with patch.object(ra, 'WINTUN_SHA256', pins), \
                    patch.object(ra, 'updater_public', return_value='test'), \
                    patch.object(delta, 'sign_manifest', side_effect=lambda obj, dst, _: dst.write_text(json.dumps(obj))):
                outputs = delta.build_updates(history, tag, files, root)
            self.assertEqual([p.name for p in outputs], [ra.update_manifests(tag)['Windows-x64'], ra.UPDATE_SUMS])
            manifest = json.loads(outputs[0].read_bytes())
            self.assertNotIn('delta', manifest)
            self.assertIn('Lumi-ui.exe', {f['path'] for f in manifest['files']})

    def test_desktop_update_archive_and_signed_manifest(self):
        def make_zip(entries):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                for rel, (mode, payload) in entries.items():
                    info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (stat.S_IFREG | mode) << 16
                    zf.writestr(info, payload)
            return buf.getvalue()

        common = bytes(range(256)) * 200
        old_core = common + b'v0.0.2-core'
        new_core = common + b'v0.0.3-core'
        unchanged = b'unchanged-ui-binary-' * 1000
        for plat in ra.DESKTOP_PLATFORMS:
            self.add(ra.SOURCE, self.old, f'Lumi-0.0.2-{plat}.update.zip',
                     make_zip({'nexa-core': (0o755, old_core), 'ui': (0o644, unchanged)}))
            self.add(ra.SOURCE, self.new, f'Lumi-0.0.3-{plat}.update.zip',
                     make_zip({'nexa-core': (0o755, new_core), 'ui': (0o644, unchanged)}))

        def fake_sign(manifest_obj, dst_envelope, _work_dir):
            dst_envelope.write_bytes(json.dumps({'manifest': manifest_obj, 'signature': 'sig'}).encode())

        with patch.object(delta, 'sign_manifest', side_effect=fake_sign):
            delta.publish(NEW)
        mirror.mirror(NEW)
        names = {a['name'] for a in self.repos[ra.PUBLIC][NEW]['assets']}
        for plat in ra.DESKTOP_PLATFORMS:
            self.assertIn(f'Lumi-0.0.3-{plat}.update.zip', names)
            self.assertIn(f'Lumi-0.0.3-{plat}.from-0.0.2.update.zip', names)
            self.assertIn(f'Lumi-0.0.3-{plat}.update.json', names)
        self.assertIn(ra.UPDATE_SUMS, names)
        # Android keeps a plain APK patch; desktop installers get no legacy patches.
        self.assertIn('Lumi-0.0.3-Android-arm64.apk.from-0.0.2.bsdiff', names)
        self.assertIn(ra.PATCH_SUMS, names)
        self.assertEqual({n for n in names if n.endswith('.bsdiff')},
                         {'Lumi-0.0.3-Android-arm64.apk.from-0.0.2.bsdiff', ra.PATCH_SUMS})
        self.assertEqual(self.writes[-2], (ra.PUBLIC, ra.UPDATE_SUMS))
        self.assertEqual(self.writes[-1], (ra.PUBLIC, 'make_latest=true'))
