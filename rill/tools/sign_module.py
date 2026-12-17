"""Package the Direct library. Supply signing material only via the environment."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


MAX_SIZE = 64 * 1024 * 1024
LIBRARIES = {
    "aarch64-apple-darwin": "libdirect.dylib",
    "x86_64-apple-darwin": "libdirect.dylib",
    "aarch64-pc-windows-msvc": "direct.dll",
    "i686-pc-windows-msvc": "direct.dll",
    "x86_64-pc-windows-msvc": "direct.dll",
    "i686-pc-windows-gnu": "direct.dll",
    "x86_64-pc-windows-gnu": "direct.dll",
    "aarch64-unknown-linux-gnu": "libdirect.so",
    "x86_64-unknown-linux-gnu": "libdirect.so",
    "i686-unknown-linux-gnu": "libdirect.so",
    "aarch64-unknown-linux-musl": "libdirect.so",
    "x86_64-unknown-linux-musl": "libdirect.so",
}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostics echo unknown options and their values.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid signing arguments.\n")


def env_hex(name):
    value = os.environ.get(name, "")
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError(name)
    return value


def reject_links(path):
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("links not allowed")


def read_library(path):
    reject_links(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_SIZE:
        raise ValueError("invalid library")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("library changed")
        data = stream.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise ValueError("library changed")
    return data


def package(library, output, target, module="direct"):
    if module not in ("direct", "hy2", "vless") or target not in LIBRARIES or library.name != LIBRARIES[target].replace("direct", module):
        raise ValueError("invalid library name or target")
    reject_links(output)
    data = read_library(library)
    build = env_hex("RILL_BUILD_ID")
    manifest = (
        "rill-module-v1\n"
        f"id=outbound.{module}\n"
        "abi=2\n"
        f"build={build}\n"
        f"target={target}\n"
        f"sha256={hashlib.sha256(data).hexdigest()}\n"
    ).encode("ascii")

    public = bytes.fromhex(env_hex("RILL_MODULE_PUBLIC_KEY"))
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(env_hex("RILL_MODULE_SIGNING_SEED")))
    if key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) != public:
        raise ValueError("signing key mismatch")
    signature = key.sign(manifest)

    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    created = []
    try:
        for name, content in ((library.name, data), (f"{module}.manifest", manifest), (f"{module}.sig", signature)):
            path = output / name
            with path.open("xb") as stream:
                created.append(path)
                stream.write(content)
    except OSError:
        for path in created:
            path.unlink(missing_ok=True)
        output.rmdir()
        raise


def main(argv=None):
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--library", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--target", required=True)
    parser.add_argument("--module", choices=("direct", "hy2", "vless"), default="direct")
    args = parser.parse_args(argv)
    try:
        package(args.library, args.output, args.target, args.module)
    except (OSError, ValueError):
        print("Direct signing failed. Check inputs, signing environment and output directory.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
