"""Run from core/: python3 -B -m unittest discover -s transportpatch."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import generate


class TransportPatchTest(unittest.TestCase):
    def test_reject_drift(self):
        info = {'Path': generate.MODULE, 'Version': generate.VERSION,
                'Sum': generate.SUM, 'Dir': 'cached'}
        for change in ({'Version': 'v0.0.0'}, {'Sum': 'changed'}, {'Replace': {}}, {'Dir': ''}):
            with patch.object(generate, 'go', return_value=json.dumps(dict(info, **change))):
                with self.assertRaises(ValueError):
                    generate.dependency()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                generate.module_files(Path(tmp))
        for source in ('', 'anchor anchor'):
            with self.assertRaises(ValueError):
                generate.once(source, 'anchor', 'updated')

    def test_overlay(self):
        core = Path.cwd()
        root = generate.dependency()
        worker = core / 'internal/worker/transport_capability.go'
        originals = {p: p.read_bytes() for p in (worker, core / 'go.mod', core / 'go.sum')}
        env = dict(os.environ, GOPROXY='off', GOWORK='off', GOFLAGS='', GOTOOLCHAIN='local')
        with tempfile.TemporaryDirectory(prefix='Lumi overlay ') as tmp:
            out = Path(tmp).resolve() / 'overlay.json'
            command = [sys.executable, 'transportpatch/generate.py', '--output', str(out)]

            def build():
                subprocess.run(command, check=True, timeout=45, env=env)
                return {p: p.read_bytes() for p in out.parent.rglob('*') if p.is_file()}

            first = build()
            self.assertEqual(first, build())
            self.assertEqual(len(first), 9)  # JSON, main mod, worker, five patches and policy
            mapping = json.loads(first[out])['Replace']
            capability = first[Path(mapping[str(worker)])]
            self.assertIn(b'const transportPatched = true', capability)
            self.assertIn(b'const customDERPPatched = true', capability)
            self.assertFalse(any(root in Path(p).parents for p in mapping))
            self.assertIn(str(root / 'go.mod'), mapping.values())
            policy, = [Path(p) for p in mapping if Path(p).name == 'lumi_transport.go']
            mapping[str(policy.with_name('lumi_transport_test.go'))] = str(generate.HERE / 'policy_test.go.in')
            backend, = [Path(p) for p, v in mapping.items() if Path(v) == out.parent / '.overlay.json.lumi/local.go']
            backend_test = out.with_name('lumi_exit_test.go')
            backend_test.write_text('''package ipnlocal

import (
    "net/netip"
    "testing"
    "github.com/sagernet/tailscale/ipn"
)

func TestLumiExitPrefs(t *testing.T) {
    t.Setenv("LUMI_TS_EXIT_ID", "tokyo")
    mp := &ipn.MaskedPrefs{}
    if lumiExitPrefs(mp) != mp { t.Fatal("unrelated edit changed") }
    mp.ExitNodeIPSet = true
    for _, ip := range []netip.Addr{{}, netip.MustParseAddr("100.64.0.4")} {
        mp.ExitNodeIP = ip
        got := lumiExitPrefs(mp)
        if got.ExitNodeIP.IsValid() || !got.ExitNodeIPSet || !got.ExitNodeIDSet || got.ExitNodeID != "tokyo" || mp.ExitNodeIP != ip {
            t.Fatal("startup failed to replace IP with pinned identity")
        }
    }
    t.Setenv("LUMI_TS_EXIT_ID", "")
    if lumiExitPrefs(mp) != mp { t.Fatal("unbound preferences changed") }
}
''', encoding='utf-8')
            mapping[str(backend.with_name(backend_test.name))] = str(backend_test)
            tests = out.with_name('test.json')
            tests.write_bytes(json.dumps({'Replace': mapping}).encode())
            subprocess.run(['go', 'test', '-mod=readonly', '-overlay', str(tests),
                            '-count=1', '-timeout=30s', '-run=^TestLumi',
                            generate.MODULE + '/wgengine/magicsock', generate.MODULE + '/ipn/ipnlocal'],
                           env=env, timeout=180, check=True)
        for path, original in originals.items():
            self.assertEqual(path.read_bytes(), original)
        generate.module_files(root)  # cache still matches the pinned h1


if __name__ == '__main__':
    unittest.main()
