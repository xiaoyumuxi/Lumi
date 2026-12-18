"""Offline packaging contracts; no SDK, signing credentials or system state."""
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import desktop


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
        pe = b'MZ'.ljust(60, b'\0') + struct.pack('<I', 64) + b'PE\0\0\x64\x86'
        (self.work / 'ui').mkdir()
        for name in ('Lumi.exe', 'ui/Lumi.exe', 'lumi-core.exe'):
            (self.work / name).write_bytes(pe)
        with self.assertRaisesRegex(SystemExit, 'Missing rill.exe'):
            desktop.windows_code(self.work)
        (self.work / 'rill.exe').write_bytes(pe)
        with self.assertRaisesRegex(SystemExit, 'Missing lumi-tailscale.exe'):
            desktop.windows_code(self.work)
        (self.work / 'lumi-tailscale.exe').write_bytes(pe)
        self.assertEqual(len(desktop.windows_code(self.work)), 5)
        (self.work / 'lumi-core.exe').write_bytes(pe[:-2] + b'\x4c\x01')
        with self.assertRaisesRegex(SystemExit, 'Not x64'):
            desktop.windows_code(self.work)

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
