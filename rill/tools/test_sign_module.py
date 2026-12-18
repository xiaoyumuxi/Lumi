import contextlib
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

if __package__:
    from . import sign_module
else:
    import sign_module


TARGET = "x86_64-unknown-linux-gnu"
DATA = b"\x00Direct\r\n\xff"


class SignModuleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.library = self.root / "libdirect.so"
        self.library.write_bytes(DATA)
        self.output = self.root / "package"
        key = Ed25519PrivateKey.generate()
        self.public = key.public_key()
        self.env = {
            "RILL_MODULE_SIGNING_SEED": key.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            ).hex(),
            "RILL_MODULE_PUBLIC_KEY": self.public.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ).hex(),
            "RILL_BUILD_ID": "ab" * 32,
        }

    def invoke(self, target=TARGET, extra=()):
        args = ["--library", str(self.library), "--output", str(self.output), "--target", target, *extra]
        log = io.StringIO()
        with patch.dict(os.environ, self.env, clear=True), contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            try:
                status = sign_module.main(args)
            except SystemExit as exc:
                status = exc.code
        for value in self.env.values():
            if value and value in log.getvalue():
                self.fail("signing input leaked in diagnostics")
        return status

    def rejected(self, **kwargs):
        self.assertNotEqual(self.invoke(**kwargs), 0)
        self.assertFalse(self.output.exists())

    def test_packages(self):
        for target, name in ((TARGET, "libdirect.so"), ("aarch64-apple-darwin", "libdirect.dylib"),
                             ("x86_64-pc-windows-msvc", "direct.dll")):
            with self.subTest(target=target):
                self.library = self.root / name
                self.library.write_bytes(DATA)
                self.output = self.root / target
                self.assertEqual(self.invoke(target), 0)
                self.assertEqual({p.name for p in self.output.iterdir()}, {name, "direct.manifest", "direct.sig"})
                self.assertEqual((self.output / name).read_bytes(), DATA)
                manifest = (self.output / "direct.manifest").read_bytes()
                expected = (b"rill-module-v1\nid=outbound.direct\nabi=3\nbuild=" + b"ab" * 32
                            + b"\ntarget=" + target.encode() + b"\nsha256="
                            + hashlib.sha256(DATA).hexdigest().encode() + b"\n")
                self.assertEqual(manifest, expected)
                signature = (self.output / "direct.sig").read_bytes()
                self.assertEqual(len(signature), 64)
                self.public.verify(signature, manifest)

    def test_environment(self):
        for name in list(self.env):
            for invalid in (None, "A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n"):
                with self.subTest(name=name), patch.dict(self.env):
                    if invalid is None:
                        del self.env[name]
                    else:
                        self.env[name] = invalid
                    self.rejected()
        self.env["RILL_MODULE_PUBLIC_KEY"] = "00" * 32
        self.rejected()

    def test_no_credentials_on_command_line(self):
        self.rejected(extra=("--seed", self.env["RILL_MODULE_SIGNING_SEED"]))

    def test_target_and_name(self):
        for target in ("aarch64-apple-darwin", "fake-unknown-linux-gnu", TARGET + "\nabi=3", "../linux"):
            self.rejected(target=target)
        self.library = self.root / "other.so"
        self.library.write_bytes(DATA)
        self.rejected()

    def test_module_names(self):
        for module in ("ss", "future_module-1", "a" * 32):
            with self.subTest(module=module):
                self.library = self.root / sign_module.LIBRARIES[TARGET].replace("direct", module)
                self.library.write_bytes(DATA)
                self.output = self.root / f"out-{module}"
                self.assertEqual(self.invoke(extra=("--module", module)), 0)
                manifest = (self.output / f"{module}.manifest").read_bytes()
                self.assertIn(f"id=outbound.{module}\nabi=3\n".encode("ascii"), manifest)
                self.assertEqual((self.output / self.library.name).read_bytes(), DATA)
        for index, module in enumerate(("", "SS", "../ss", "ss/x", "-ss", "a" * 33, "a.b")):
            with self.subTest(invalid=module):
                self.library = self.root / f"bad{index}.so"
                self.library.write_bytes(DATA)
                self.output = self.root / f"bad-{index}"
                self.rejected(extra=("--module", module))

    def test_size_bounds(self):
        for size in (0, 64 * 1024 * 1024 + 1, 64 * 1024 * 1024):
            with self.library.open("wb") as stream:
                stream.truncate(size)
            if size == 64 * 1024 * 1024:
                self.assertEqual(self.invoke(), 0)
                self.assertEqual((self.output / self.library.name).stat().st_size, size)
            else:
                self.rejected()

    def test_no_overwrite(self):
        self.output.mkdir()
        self.assertNotEqual(self.invoke(), 0)
        self.assertEqual(list(self.output.iterdir()), [])
        original = self.output / "direct.sig"
        original.write_bytes(b"original")
        self.assertNotEqual(self.invoke(), 0)
        self.assertEqual(original.read_bytes(), b"original")

    def test_links(self):
        real = self.library.rename(self.root / "real")
        try:
            self.library.symlink_to(real)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege unavailable")
            raise
        self.rejected()
        self.library.unlink()
        real.rename(self.library)
        link = self.root / "link"
        link.symlink_to(self.root, target_is_directory=True)
        self.output = link / "package"
        self.rejected()
        self.output = link
        self.assertNotEqual(self.invoke(), 0)


if __name__ == "__main__":
    unittest.main()
