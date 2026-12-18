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
        self.assertEqual(len(desktop.windows_code(self.work)), 4)
        (self.work / 'lumi-core.exe').write_bytes(pe[:-2] + b'\x4c\x01')
        with self.assertRaisesRegex(SystemExit, 'Not x64'):
            desktop.windows_code(self.work)
