#!/usr/bin/env python3
"""Build on the target OS with NSH 0.10, Cargo and native signing tools.

--test: local throwaway build, no signing identities or online submission.
--test --target windows from macOS needs the Windows Rust linker and SDK.
--release: require LUMI_MAC_IDENTITY (full Developer ID Application name)
and LUMI_NOTARY_PROFILE, or LUMI_WIN_THUMBPRINT (CurrentUser/My) and
LUMI_TIMESTAMP_URL (RFC 3161). No publishing or credential import.
"""

import argparse
import filecmp
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
import zipfile

import release_assets as ra


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def run(*args, capture=False, **kwargs):
    result = subprocess.run(args, check=True, stdout=subprocess.PIPE if capture else None,
                            text=True, **kwargs)
    return result.stdout.strip() if capture else None


def setting(name):
    value = os.getenv(name, '').strip()
    require(value and not value.startswith('-'), f'Release requires {name}')
    return value


def preflight(mac):
    if mac:
        identity = setting('LUMI_MAC_IDENTITY')
        profile = setting('LUMI_NOTARY_PROFILE')
        require(re.fullmatch(r'Developer ID Application: .+ \([A-Z0-9]{10}\)', identity),
                'Expected full Developer ID Application name with team ID')
        identities = run('security', 'find-identity', '-v', '-p', 'codesigning', capture=True)
        require(identities.count('"' + identity + '"') == 1, 'Missing or ambiguous signing identity')
        run('xcrun', '--find', 'notarytool')
        run('xcrun', '--find', 'stapler')
        return identity, profile
    thumb = setting('LUMI_WIN_THUMBPRINT').upper()
    timestamp = setting('LUMI_TIMESTAMP_URL')
    require(re.fullmatch('[0-9A-F]{40}', thumb), 'Expected a 40-digit certificate SHA-1 thumbprint')
    require(re.fullmatch(r'https?://[^\s]+', timestamp), 'Invalid timestamp service URL')
    require(shutil.which('signtool.exe'), 'Windows SDK signtool.exe required on PATH')
    run('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
        f"if (!(Test-Path 'Cert:\\CurrentUser\\My\\{thumb}')) {{exit 1}}")
    return thumb, timestamp


def stage_ui(src):
    # Stage only reviewed build inputs: never .nsh, target, user state or TSX.
    inputs = ['nsh.json', 'theme.json', 'assets/mark.png', 'assets/lumi.png',
              'assets/lumi-mac.png', 'assets/lumi.svg',
              'ui/Cargo.toml', 'ui/Cargo.lock', 'ui/src/lib.rs',
              'rill/types/Cargo.toml', 'rill/types/src/lib.rs']
    inputs.extend(p.relative_to(ROOT).as_posix() for p in (ROOT / 'ui/src').rglob('*.rs'))
    for name in sorted(set(inputs)):
        source = ROOT / name
        require(source.resolve() == source and source.is_file(), f'Invalid UI input: {name}')
        (src / name).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(source, src / name)
    config = json.loads((src / 'nsh.json').read_bytes())
    require(config.get('rust') in ('ui', './ui', 'ui/', './ui/') and
            isinstance(config.get('root'), str) and config['root'].strip() and not config.get('entry'),
            'Expected NSH Rust root in nsh.json with rust: ui')


def package_ui(work, mac):
    src = work / 'source'
    stage_ui(src)
    nsh = shutil.which('nsh')
    require(nsh and re.match(r'^nsh 0\.10\.\d+(?:\s|$)', run(nsh, '--version', capture=True)),
            'Install longbridge/nsh 0.10.x with Cargo')
    out = work / 'nsh-out'
    env = os.environ.copy()
    env.pop('NSH_RUNTIME', None)  # Rust roots must link the app's own runner.
    target = ['macos', '--arch', 'arm64'] if mac else ['windows']
    run(nsh, 'package', '.', '--target', *target, '--out', out, cwd=src, env=env)
    if mac:
        app = out / 'Lumi.app'
        bin_dir = app / 'Contents/MacOS'
        (bin_dir / 'Lumi').rename(bin_dir / 'Lumi-ui')
        return app, bin_dir
    # Preserve the entire NSH directory and its relative resource paths, not
    # the intermediate zip that NSH emits alongside it.
    return stage_windows(out, work / 'Lumi')


WINDOWS_BINARIES = ('Lumi.exe', 'lumi-core.exe', 'rill.exe', 'lumi-tailscale.exe',
                    'lumi-tun-helper.exe', 'Lumi-ui.exe')


WINTUN_URL = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
WINTUN_ZIP_SHA256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
WINTUN_SIGNER = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'  # WireGuard LLC


def stage_wintun(app):
    # Prebuilt Binaries License §3(d): distribute the exact DLL alongside its API consumer.
    with urllib.request.urlopen(WINTUN_URL, timeout=60) as response:
        data = response.read(1024 * 1024 + 1)
    require(len(data) <= 1024 * 1024 and hashlib.sha256(data).hexdigest() == WINTUN_ZIP_SHA256,
            'Wintun ZIP SHA256 mismatch')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        (app / 'wintun').mkdir()
        (app / 'wintun/amd64').mkdir()
        for name, digest in ra.WINTUN_SHA256.items():
            member = 'wintun/bin/amd64/wintun.dll' if name == ra.WINTUN_DLL else name
            payload = archive.read(member)
            require(hashlib.sha256(payload).hexdigest() == digest, 'Wintun SHA256 mismatch: ' + name)
            with (app / name).open('xb') as dst:
                dst.write(payload)


def windows_entries(root):
    # Apply Windows collision rules even when cross-building on a case-sensitive host.
    seen = set()
    for path in root.rglob('*'):
        rel = path.relative_to(root).as_posix().casefold()
        require(not path.is_symlink() and not (getattr(path.lstat(), 'st_file_attributes', 0) & 0x400),
                f'Unexpected NSH link: {path}')
        require(rel != 'ui' and rel not in seen and not path.name.endswith((' ', '.')) and
                not re.search(r'[<>:"/\\|?*]', path.name) and
                not re.fullmatch(r'unins[0-9]{3}\.(exe|dat|msg)', rel),
                f'Windows payload collision: {path}')
        seen.add(rel)
        yield path


def stage_windows(out, app):
    runners = list(out.rglob('Lumi.exe'))
    require(len(runners) == 1 and runners[0].parent != out, 'Unexpected Windows NSH layout')
    runner = runners[0]
    source = runner.parent
    require(source.resolve() == source.absolute() and not os.path.lexists(app),
            'Unsafe Windows staging directory')
    reserved = {name.casefold() for name in WINDOWS_BINARIES} | {'ui', 'wintun'}
    for path in windows_entries(source):
        require(path.name.casefold() != 'wintun.dll', f'Windows payload collision: {path}')
        if path.parent == source and path != runner:
            require(path.name.casefold() not in reserved, f'Windows payload collision: {path}')
    require((source / 'nsh/app.json').is_file(), 'Missing NSH app.json')
    runner.rename(source / 'Lumi-ui.exe')
    source.rename(app)
    return app, app


def windows_hashes(root):
    hashes = {}
    for path in windows_entries(root):
        if path.is_file():
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(chunk)
            hashes[path.relative_to(root).as_posix()] = digest.hexdigest()
    return hashes


def copy_binary(source, destination, mac):
    if mac:
        shutil.copy2(source, destination)
    else:
        with source.open('rb') as src, destination.open('xb') as dst:
            shutil.copyfileobj(src, dst)


def build_rust(work, bin_dir, mac):
    triple = 'aarch64-apple-darwin' if mac else 'x86_64-pc-windows-msvc'
    suffix = '' if mac else '.exe'
    target = work / 'cargo'
    flags = ['cargo', 'build', '--locked', '--release', '--target', triple, '--target-dir', target]
    run(*flags, '-p', 'lumi-core', '-p', 'rill', '-p', 'lumi-tun-helper', '--bins',
        cwd=ROOT / 'rill')
    launcher_env = None if mac else dict(os.environ, LUMI_WINDOWS_ICON=str(bin_dir / 'nsh/icon.ico'))
    run(*flags, '--bin', 'lumi-launcher', cwd=HERE / 'launcher', env=launcher_env)
    for name in ['lumi-launcher', 'lumi-core', 'rill', 'lumi-tun-helper']:
        dest = 'Lumi' if name == 'lumi-launcher' else name
        copy_binary(target / triple / 'release' / (name + suffix), bin_dir / (dest + suffix), mac)


def build_tailscale(work, bin_dir, mac):
    go = shutil.which('go')
    require(go, 'Go toolchain required to build lumi-tailscale')
    env = os.environ.copy()
    env.update(CGO_ENABLED='0', GOOS='darwin' if mac else 'windows',
               GOARCH='arm64' if mac else 'amd64')
    output = work / 'go' / ('lumi-tailscale' if mac else 'lumi-tailscale.exe')
    output.parent.mkdir(parents=True, exist_ok=True)
    run(go, 'build', '-trimpath', '-ldflags', '-s -w', '-o', str(output),
        './cmd/lumi-tailscale', cwd=ROOT / 'tailscale-helper', env=env)
    copy_binary(output, bin_dir / output.name, mac)


def verify_mac(app, credentials):
    contents = app / 'Contents'
    info = plistlib.loads((contents / 'Info.plist').read_bytes())
    require(info['CFBundleExecutable'] == 'Lumi', 'Wrong app entry')
    for name in ['Lumi', 'Lumi-ui', 'lumi-core', 'rill', 'lumi-tailscale', 'lumi-tun-helper']:
        binary = contents / 'MacOS' / name
        require(os.access(binary, os.X_OK) and run('lipo', '-archs', binary, capture=True) == 'arm64',
                f'Expected executable arm64 {name}')
        run('codesign', '--verify', '--strict', binary)
        if credentials:
            details = run('codesign', '-dvvv', binary, capture=True, stderr=subprocess.STDOUT)
            require('Authority=' + credentials[0] in details.splitlines() and '(runtime)' in details
                    and 'Timestamp=' in details, f'Invalid release signature: {name}')
    run('codesign', '--verify', '--deep', '--strict', '--verbose=2', app)
    if credentials:
        run('xcrun', 'stapler', 'validate', app)
        run('spctl', '--assess', '--type', 'execute', '--verbose=2', app)
    return contents / 'MacOS'


def mac_zip(app, archive):
    run('ditto', '-c', '-k', '--sequesterRsrc', '--keepParent', app, archive)


def sign_mac(app, credentials):
    identity, profile = credentials or ('-', None)
    flags = ['--force', '--sign', identity, '--options', 'runtime',
             '--timestamp' if credentials else '--timestamp=none']
    for name in ['Lumi-ui', 'lumi-core', 'rill', 'lumi-tailscale', 'lumi-tun-helper']:
        run('codesign', *flags, app / 'Contents/MacOS' / name)
    run('codesign', *flags, app)
    run('codesign', '--verify', '--deep', '--strict', app)
    if credentials:
        submission = app.parent / 'notarize.zip'
        mac_zip(app, submission)
        receipt = run('xcrun', 'notarytool', 'submit', submission, '--keychain-profile', profile,
                      '--wait', '--output-format', 'json', capture=True)
        require(json.loads(receipt).get('status') == 'Accepted', 'Notarization was not accepted')
        run('xcrun', 'stapler', 'staple', app)


def windows_code(app):
    files = [p for p in windows_entries(app) if p.is_file() and p.suffix.lower() in {'.exe', '.dll'}]
    for required in WINDOWS_BINARIES:
        require(app / required in files, f'Missing {required}')
    for path in files:
        with path.open('rb') as pe:
            require(pe.read(2) == b'MZ', f'Not a PE: {path.name}')
            pe.seek(60)
            pe.seek(struct.unpack('<I', pe.read(4))[0])
            require(pe.read(6) == b'PE\0\0\x64\x86', f'Not x64: {path.name}')
    return files


def verify_windows(app, credentials):
    files = windows_code(app)
    for name, digest in ra.WINTUN_SHA256.items():
        path = app / name
        require(path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest,
                'Missing or invalid Wintun payload: ' + name)
    for path in files:
        vendor = path.relative_to(app).as_posix() == ra.WINTUN_DLL
        require(vendor or path.name.casefold() != 'wintun.dll', f'Unexpected Wintun path: {path}')
        if credentials:
            run('signtool.exe', 'verify', '/pa', '/all', '/v', '/tw', path)
        if credentials or (vendor and platform.system() == 'Windows'):
            thumb = WINTUN_SIGNER if vendor else credentials[0]
            run('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                '$s = Get-AuthenticodeSignature -LiteralPath $env:LUMI_VERIFY_FILE; '
                "if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or "
                f"$s.SignerCertificate.Thumbprint -ne '{thumb}') {{exit 1}}",
                env=dict(os.environ, LUMI_VERIFY_FILE=str(path)))
    return app


def smoke_core(bin_dir, data, mac):
    # Exercise the extracted pair with a local-only profile, never user settings.
    data.mkdir(mode=0o700)
    host = '127.0.0.1'
    with socket.socket() as a, socket.socket() as b, socket.socket() as c, socket.socket() as d:
        for sock in (a, b, c, d):
            sock.bind((host, 0))
        listen, ipc, mixed, api = (s.getsockname()[1] for s in (a, b, c, d))
    settings = dict(mode='global', engine='rill', mixedPort=mixed, apiPort=api, activeProfileId='test')
    profile = dict(id='test', format='Clash', rawConfig=(
        'proxies: [{name: test, type: vless, server: 127.0.0.1, port: 443, '
        'uuid: 11111111-2222-4333-8444-555555555555}]'))
    (data / 'settings.json').write_text(json.dumps(settings))
    (data / 'profiles.json').write_text(json.dumps([profile]))
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith('LUMI_RILL_')}
    if not mac:
        run('pwsh', '-NoProfile', '-NonInteractive', '-File', HERE / 'smoke-windows-helpers.ps1',
            '-BinDir', bin_dir, '-WorkDir', data)
    core = bin_dir / ('lumi-core' if mac else 'lumi-core.exe')
    with subprocess.Popen([core, 'daemon', '--listen', f'{host}:{listen}', '--ipc', f'{host}:{ipc}',
                           '--data-dir', data], cwd=data, env=env) as daemon:
        try:
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline and daemon.poll() is None:
                conn = http.client.HTTPConnection(host, listen, timeout=1)
                try:
                    conn.request('GET', '/api/v1/status')
                    response = conn.getresponse()
                    status = json.loads(response.read(1 << 20))
                    require(response.status == 200 and status.get('supervisor') == 'lumi-rust' and
                            status.get('engine') == 'rill' and status.get('coreState') == 'running' and
                            status.get('workerPid', 0) > 0 and
                            (not mac or status.get('tailscaleEmbedded') is True), 'Bundled rill worker failed')
                    return
                except (OSError, http.client.HTTPException):
                    time.sleep(0.2)
                finally:
                    conn.close()
            raise SystemExit('Bundled lumi-core failed to start')
        finally:
            if daemon.poll() is None:
                if mac:
                    daemon.terminate()
                else:
                    run('taskkill.exe', '/T', '/F', '/PID', str(daemon.pid))
                try:
                    daemon.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    raise


def build(work, mac, credentials):
    app, bin_dir = package_ui(work, mac)
    build_rust(work, bin_dir, mac)
    build_tailscale(work, bin_dir, mac)
    archive = work / 'desktop.zip'
    check = work / 'verify'
    if mac:
        sign_mac(app, credentials)
        mac_zip(app, archive)  # rebuild after stapling, never distribute the submission
        run('ditto', '-x', '-k', archive, check)
        verified = verify_mac(check / app.name, credentials)
    else:
        if credentials:
            thumb, timestamp = credentials
            for path in windows_code(app):
                run('signtool.exe', 'sign', '/s', 'My', '/sha1', thumb, '/fd', 'SHA256',
                    '/tr', timestamp, '/td', 'SHA256', path)
        # Never expose the vendor DLL to our signing pass.
        stage_wintun(app)
        expected = windows_hashes(app)
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as output:
            for path in app.rglob('*'):
                if path.is_file():
                    output.write(path, path.relative_to(app.parent))
        with zipfile.ZipFile(archive) as output:
            output.extractall(check)
        verified = verify_windows(check / app.name, credentials)
        require(windows_hashes(verified) == expected, 'Windows archive SHA256 mismatch')
    resources = check / app.name / ('Contents/Resources/nsh' if mac else 'nsh')
    require(not (resources / 'bundle.nshc').exists(), 'Unexpected TSX bundle in Rust app')
    require((resources / 'app.json').is_file(), 'Missing NSH app.json')
    metadata = json.loads((resources / 'app.json').read_bytes())
    source = json.loads((work / 'source/nsh.json').read_bytes())
    require(all(metadata[k] == source[k] for k in ('id', 'name', 'version')), 'Wrong NSH app')
    if not mac and 'updater' in source:
        feed = json.loads((resources / 'assets/nsh-updater.json').read_bytes())
        expected_feed = dict(source['updater'], id=source['id'], version=source['version'])
        require(all(feed.get(k) == v for k, v in expected_feed.items()), 'Wrong NSH updater')
    # Compare *signed* payloads, including in cross-tests that cannot run PE files.
    for name in ['Lumi', 'lumi-core', 'rill', 'lumi-tailscale', 'lumi-tun-helper']:
        binary = name if mac else name + '.exe'
        require(filecmp.cmp(bin_dir / binary, verified / binary, shallow=False),
                f'Archive binary mismatch: {binary}')
    if mac or platform.system() == 'Windows':
        smoke_core(verified, work / 'smoke', mac)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--test', action='store_true', help='verify and discard a local build')
    mode.add_argument('--release', action='store_true', help='sign and verify before exporting a zip')
    parser.add_argument('--target', choices=['macos', 'windows'], help='default: native OS')
    args = parser.parse_args()
    host_mac = platform.system() == 'Darwin' and platform.machine() == 'arm64'
    require(host_mac or (platform.system() == 'Windows' and platform.machine().lower() == 'amd64'),
            'Run on macOS arm64 or Windows x64')
    mac = host_mac if args.target is None else args.target == 'macos'
    if mac != host_mac:
        require(args.test and host_mac, 'Only macOS to Windows --test supports cross-builds')
    credentials = preflight(mac) if args.release else None
    name = 'Lumi-macos-arm64.zip' if mac else 'Lumi-windows-x64-portable.zip'
    destination = HERE / name
    if args.release:
        require(not destination.exists(), f'Refusing to overwrite {name}')
    with tempfile.TemporaryDirectory(prefix='lumi-', dir=HERE if args.release else None) as temp:
        archive = build(Path(temp).resolve(), mac, credentials)
        if args.release:
            os.link(archive, destination)  # atomic, never overwrite another build
            print('Verified:', name)
    if args.test:
        print('Test build verified and discarded (not for distribution).')


if __name__ == '__main__':
    main()
