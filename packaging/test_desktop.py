"""Offline packaging contracts; no SDK, signing credentials or system state."""
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import zipfile
import unittest

import test_installers
from unittest.mock import patch

import desktop
import release_assets as ra


PE = b'MZ'.ljust(60, b'\0') + struct.pack('<I', 64) + b'PE\0\0\x64\x86'
VENDOR = {'wintun/amd64/wintun.dll': PE + b'WireGuard', 'wintun/LICENSE.txt': b'license\r\n'}


def vendor_zip():
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as zf:
        zf.writestr('wintun/bin/amd64/wintun.dll', VENDOR[ra.WINTUN_DLL])
        zf.writestr('wintun/bin/x86/wintun.dll', b'other')
        zf.writestr('wintun/LICENSE.txt', VENDOR['wintun/LICENSE.txt'])
    return data.getvalue()


class DesktopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_only_rust_ui_is_staged(self):
        root = self.work / 'checkout'
        for name in ('theme.json', 'assets/mark.png', 'assets/lumi.png', 'assets/lumi-mac.png',
                     'assets/lumi.svg',
                     'ui/Cargo.toml', 'ui/Cargo.lock', 'ui/src/lib.rs', 'ui/src/pages/log.rs',
                     'rill/types/Cargo.toml', 'rill/types/src/lib.rs',
                     'ui/target/tmp.rs', 'ui/.env', 'ui/src/settings.json', 'App.tsx'):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        config = root / 'nsh.json'
        config.write_text(json.dumps({'rust': 'ui', 'root': 'App'}))
        src = self.work / 'source'
        with patch.object(desktop, 'ROOT', root):
            desktop.stage_ui(src)
            self.assertEqual(sorted(p.relative_to(src).as_posix() for p in src.rglob('ui/**/*')
                                    if p.is_file()), ['ui/Cargo.lock', 'ui/Cargo.toml',
                                                     'ui/src/lib.rs', 'ui/src/pages/log.rs'])
            self.assertFalse((src / 'App.tsx').exists())
            config.write_text('{}')
            with self.assertRaises(SystemExit):
                desktop.stage_ui(self.work / 'invalid')

    def test_windows_requires_both_rust_binaries_and_x64(self):
        pe = PE
        for name in ('Lumi.exe', 'Lumi-ui.exe', 'lumi-core.exe'):
            (self.work / name).write_bytes(pe)
        with self.assertRaisesRegex(SystemExit, 'Missing rill.exe'):
            desktop.windows_code(self.work)
        (self.work / 'rill.exe').write_bytes(pe)
        with self.assertRaisesRegex(SystemExit, 'Missing lumi-tailscale.exe'):
            desktop.windows_code(self.work)
        (self.work / 'lumi-tailscale.exe').write_bytes(pe)
        with self.assertRaisesRegex(SystemExit, 'Missing lumi-tun-helper.exe'):
            desktop.windows_code(self.work)
        (self.work / 'lumi-tun-helper.exe').write_bytes(pe)
        self.assertEqual(len(desktop.windows_code(self.work)), 6)
        (self.work / 'lumi-core.exe').write_bytes(pe[:-2] + b'\x4c\x01')
        with self.assertRaisesRegex(SystemExit, 'Not x64'):
            desktop.windows_code(self.work)

    def test_windows_collisions_before_move(self):
        out = self.work / 'out'
        native = out / 'native'
        (native / 'nsh').mkdir(parents=True)
        (native / 'nsh/app.json').touch()
        runner = native / 'Lumi.exe'
        runner.write_bytes(b'runner')
        for name in ('LUMI-UI.exe', 'Rill.EXE', 'lumi-core.exe', 'lumi-tun-helper.exe',
                     'lumi-tailscale.exe', 'ui', 'unins000.exe', 'UNINS021.DAT', 'unins999.msg',
                     'WINTUN', 'Wintun.DLL', 'nsh/wintun.dll'):
            with self.subTest(name=name):
                conflict = native / name
                conflict.write_bytes(b'keep')
                with self.assertRaisesRegex(SystemExit, 'collision'):
                    desktop.stage_windows(out, self.work / 'Lumi')
                self.assertEqual(runner.read_bytes(), b'runner')
                self.assertEqual(conflict.read_bytes(), b'keep')
                conflict.unlink()

    def test_wintun_pins_and_installer_source(self):
        script = (desktop.HERE / 'build-windows.ps1').read_text()
        for pin in (desktop.WINTUN_URL, desktop.WINTUN_ZIP_SHA256, desktop.WINTUN_SIGNER,
                    *ra.WINTUN_SHA256, *ra.WINTUN_SHA256.values()):
            self.assertIn(pin, script)
        self.assertLess(script.index('signtool.exe sign'), script.index('Add-Wintun $appDir'))
        self.assertIn('"/DSourceDir=$verifiedApp"', script)
        self.assertIn(r'Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs',
                      (desktop.HERE / 'setup.iss').read_text())

    def test_wintun_rejects_wrong_zip_and_member_hashes(self):
        data = vendor_zip()
        with patch.object(desktop.urllib.request, 'urlopen', return_value=io.BytesIO(data)), \
                self.assertRaisesRegex(SystemExit, 'ZIP SHA256'):
            desktop.stage_wintun(self.work)
        self.assertFalse((self.work / 'wintun').exists())
        for i, name in enumerate(VENDOR):
            app = self.work / str(i)
            app.mkdir()
            pins = {k: hashlib.sha256(v).hexdigest() for k, v in VENDOR.items()}
            pins[name] = '0' * 64
            with patch.object(desktop.urllib.request, 'urlopen', return_value=io.BytesIO(data)), \
                    patch.object(desktop, 'WINTUN_ZIP_SHA256', hashlib.sha256(data).hexdigest()), \
                    patch.object(ra, 'WINTUN_SHA256', pins), self.assertRaisesRegex(SystemExit, name):
                desktop.stage_wintun(app)

    def test_windows_portable_and_update_roundtrip(self):
        native = self.work / 'nsh-out/native'
        pe = PE
        meta = json.dumps(dict(name='Lumi', version='1.0.0', id='test')).encode()
        (self.work / 'source').mkdir()
        updater = dict(github='org/repo', publicKey='key')
        config = dict(json.loads(meta), updater=updater)
        (self.work / 'source/nsh.json').write_text(json.dumps(config))
        feed = json.dumps(dict(updater, id='test', version='1.0.0')).encode()
        sidecars = {'nsh/app.json': meta, 'nsh/assets/nsh-updater.json': feed,
                    'runtime.DLL': pe, 'tools/helper.exe': pe, 'data/.hidden': b'opaque'}
        for name, data in sidecars.items():
            path = native / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        (native / 'Lumi.exe').write_bytes(pe + b'UI')
        (native.parent / 'intermediate.zip').touch()
        signed, verified = set(), set()

        def fake_run(*args, **kwargs):
            if '--version' in args:
                return 'nsh 0.10.0'
            if args[0] == 'signtool.exe':
                path = args[-1]
                if args[1] == 'sign':
                    signed.add(path.name)
                    path.write_bytes(path.read_bytes() + b'signed')
                else:
                    if path.name == 'wintun.dll':
                        self.assertEqual(path.read_bytes(), VENDOR[ra.WINTUN_DLL])
                    else:
                        self.assertTrue(path.read_bytes().endswith(b'signed'))
                    verified.add(path.name)
            if args[0] == 'powershell.exe':
                vendor = Path(kwargs['env']['LUMI_VERIFY_FILE']).name == 'wintun.dll'
                signer = desktop.WINTUN_SIGNER if vendor else 'thumb'
                self.assertIn(f"Thumbprint -ne '{signer}'", args[-1])
                self.assertIn('TimeStamperCertificate', args[-1])

        def binaries(work, app, mac):
            for name in desktop.WINDOWS_BINARIES[:-1]:
                (app / name).write_bytes(pe + name.encode())

        data = vendor_zip()
        pins = {k: hashlib.sha256(v).hexdigest() for k, v in VENDOR.items()}
        with patch.object(desktop.urllib.request, 'urlopen', return_value=io.BytesIO(data)) as fetch, \
                patch.object(desktop, 'WINTUN_ZIP_SHA256', hashlib.sha256(data).hexdigest()), \
                patch.object(ra, 'WINTUN_SHA256', pins), \
                patch.object(desktop, 'stage_ui'), patch.object(desktop.shutil, 'which', return_value='nsh'), \
                patch.object(desktop, 'run', side_effect=fake_run), patch.object(desktop, 'smoke_core'), \
                patch.object(desktop, 'build_rust', side_effect=binaries), patch.object(desktop, 'build_tailscale'):
            portable = desktop.build(self.work, False, ('thumb', 'timestamp'))
        self.assertEqual(signed, set(desktop.WINDOWS_BINARIES) | {'runtime.DLL', 'helper.exe'})
        fetch.assert_called_once_with(desktop.WINTUN_URL, timeout=60)
        self.assertEqual(verified, signed | {'wintun.dll'})
        expected = set(desktop.WINDOWS_BINARIES) | set(sidecars) | set(VENDOR)
        with zipfile.ZipFile(portable) as zf:
            self.assertEqual(set(zf.namelist()), {'Lumi/' + name for name in expected})
            self.assertEqual(zf.read('Lumi/Lumi.exe'), pe + b'Lumi.exesigned')
            self.assertEqual(zf.read('Lumi/Lumi-ui.exe'), pe + b'UIsigned')
            self.assertEqual(zf.read('Lumi/data/.hidden'), b'opaque')
            for name, payload in VENDOR.items():
                self.assertEqual(zf.read('Lumi/' + name), payload)
        app = self.work / 'verify/Lumi'
        with patch.object(ra, 'WINTUN_SHA256', pins), \
                patch.object(desktop.platform, 'system', return_value='Windows'), \
                patch.object(desktop, 'run') as run:
            desktop.verify_windows(app, None)
            run.assert_called_once()
            self.assertIn(desktop.WINTUN_SIGNER, run.call_args.args[-1])
            self.assertEqual(run.call_args.kwargs['env']['LUMI_VERIFY_FILE'], str(app / ra.WINTUN_DLL))
        update = self.work / 'update.zip'
        with patch.object(test_installers, 'mac', False):
            test_installers.write_update_zip(app, update)
        with patch.object(ra, 'WINTUN_SHA256', pins), patch.object(desktop, 'run'):
            test_installers.verify_windows_zip(app, update)
            with zipfile.ZipFile(update) as zf:
                self.assertEqual(set(zf.namelist()), expected)
                self.assertTrue(zf.getinfo('Lumi-ui.exe').external_attr >> 16 & 0o111)
            (app / 'data/.hidden').write_bytes(b'tampered')
            with self.assertRaisesRegex(SystemExit, 'SHA256'):
                test_installers.verify_windows_zip(app, update)
            (app / ra.WINTUN_DLL).write_bytes(PE + b'resigned')
            with self.assertRaisesRegex(SystemExit, 'invalid Wintun'):
                test_installers.verify_windows_zip(app, update)

    def test_inno_upgrade_contract(self):
        setup = (desktop.HERE / 'setup.iss').read_text()
        self.assertIn('UninstallFilesDir={app}', setup)
        self.assertIn(r'SetupIconFile={#SourceDir}\nsh\icon.ico', setup)
        self.assertIn(r'UninstallDisplayIcon={app}\Lumi.exe', setup)
        self.assertIn(r'Name: "{userprograms}\Lumi"; Filename: "{app}\Lumi.exe"', setup)
        self.assertRegex(setup, r'Name: "desktopicon"; .*Flags: unchecked')
        self.assertIn(r'Name: "{userdesktop}\Lumi"; Filename: "{app}\Lumi.exe"; Tasks: desktopicon', setup)
        self.assertNotIn('filesandordirs', setup.lower())
        self.assertNotIn('deltree', setup.lower())
        self.assertIn('Digest := GetSHA256OfFile(NewPath)', setup)
        self.assertIn('GetSHA256OfFile(OldPath) = Digest', setup)
        self.assertIn('PlainDirectory(Legacy)', setup)
        self.assertEqual(setup.count('DeleteFile('), 1)

    def test_build_rust_builds_and_copies_tun_helper(self):
        cases = [(True, 'aarch64-apple-darwin', ''), (False, 'x86_64-pc-windows-msvc', '.exe')]
        for mac, triple, suffix in cases:
            work = self.work / ('mac' if mac else 'win')
            bin_dir = work / 'bins'
            bin_dir.mkdir(parents=True)
            calls = []

            def fake_run(*args, **kwargs):
                calls.append(args)
                if '--bin' in args and 'lumi-launcher' in args:
                    if not mac:
                        self.assertEqual(kwargs['env']['LUMI_WINDOWS_ICON'], str(bin_dir / 'nsh/icon.ico'))
                    names = ['lumi-launcher']
                elif '-p' in args:
                    names = ['lumi-core', 'rill', 'lumi-tun-helper']
                else:
                    names = []
                release = Path(args[args.index('--target-dir') + 1]) / args[
                    args.index('--target') + 1] / 'release'
                release.mkdir(parents=True, exist_ok=True)
                for name in names:
                    (release / (name + suffix)).write_bytes(name.encode())
                return None

            with patch.object(desktop, 'run', side_effect=fake_run):
                desktop.build_rust(work, bin_dir, mac)
            rust_call = next(c for c in calls if '-p' in c)
            packages = [rust_call[i + 1] for i, a in enumerate(rust_call) if a == '-p']
            self.assertEqual(packages, ['lumi-core', 'rill', 'lumi-tun-helper'])
            self.assertIn('--bins', rust_call)
            self.assertEqual((bin_dir / ('lumi-tun-helper' + suffix)).read_bytes(),
                             b'lumi-tun-helper')
            self.assertEqual((bin_dir / ('Lumi' + suffix)).read_bytes(), b'lumi-launcher')
            self.assertEqual((bin_dir / ('lumi-core' + suffix)).read_bytes(), b'lumi-core')
            self.assertEqual((bin_dir / ('rill' + suffix)).read_bytes(), b'rill')

    def test_sign_mac_signs_tun_helper(self):
        app = self.work / 'Lumi.app'
        signed = []

        def fake_run(*args, **kwargs):
            if args[0] == 'codesign' and '--sign' in args:
                signed.append(args[-1])
            return None

        with patch.object(desktop, 'run', side_effect=fake_run):
            desktop.sign_mac(app, None)
        self.assertIn(app / 'Contents/MacOS/lumi-tun-helper', signed)

    def test_build_tailscale_uses_target_go_env_and_copies_binary(self):
        bin_dir = self.work / 'bins'
        bin_dir.mkdir()
        cases = [(True, 'darwin', 'arm64', 'lumi-tailscale'),
                 (False, 'windows', 'amd64', 'lumi-tailscale.exe')]
        for mac, goos, goarch, name in cases:
            seen = {}

            def fake_run(*args, **kwargs):
                seen['args'] = args
                seen['env'] = kwargs.get('env') or {}
                seen['cwd'] = kwargs.get('cwd')
                out = Path(args[args.index('-o') + 1])
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(b'helper')
                return None

            with patch.object(desktop.shutil, 'which', return_value='/usr/bin/go'), \
                    patch.object(desktop, 'run', side_effect=fake_run):
                desktop.build_tailscale(self.work, bin_dir, mac)
            self.assertEqual(seen['args'][1:4], ('build', '-trimpath', '-ldflags'))
            self.assertIn('./cmd/lumi-tailscale', seen['args'])
            self.assertEqual((seen['env']['GOOS'], seen['env']['GOARCH'],
                              seen['env']['CGO_ENABLED']), (goos, goarch, '0'))
            self.assertEqual(seen['cwd'], desktop.ROOT / 'tailscale-helper')
            self.assertEqual((bin_dir / name).read_bytes(), b'helper')
        with patch.object(desktop.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(SystemExit, 'Go toolchain'):
                desktop.build_tailscale(self.work, bin_dir, True)
