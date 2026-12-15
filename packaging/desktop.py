#!/usr/bin/env python3
"""Build on the target OS with NSH 0.9.0, Go and native signing tools.

--test: local throwaway build, no signing identities or online submission.
On macOS, --test --target windows requires NSH_RUNTIME pointing at the
Windows NSH 0.9.0 runtime directory (containing windows/nsh-windows-app.exe).
This cross-check does not run Windows code. Releases require the target OS.
--release: require LUMI_MAC_IDENTITY (full Developer ID Application name)
and LUMI_NOTARY_PROFILE, or LUMI_WIN_THUMBPRINT (CurrentUser/My) and
LUMI_TIMESTAMP_URL (RFC 3161). No publishing or credential import.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TAGS = ('with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,'
        'with_tailscale,badlinkname,tfogo_checklinkname0')
LINK = '-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=1.14.9'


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


def package_ui(work, mac):
    # NSH writes types and caches beside its input. Never stage the checkout,
    # development state, core/bin, credentials or a previous build.
    src = work / 'source'
    src.mkdir()
    inputs = ['App.tsx', 'theme.json', 'nsh.json', 'tsconfig.json', 'assets/mark.png',
              'assets/lumi.png', 'assets/lumi-mac.png', 'src/api.ts', 'src/store.ts',
              'src/ui.tsx', 'src/icons.tsx']
    inputs += ['src/pages/' + page + '.tsx' for page in (
        'Connections', 'Connectivity', 'Dashboard', 'Logs', 'Profiles', 'Proxies', 'Rules', 'Settings', 'Tailscale')]
    for name in inputs:
        source = ROOT / name
        require(source.resolve() == source and source.is_file(), f'Invalid UI input: {name}')
        (src / name).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(source, src / name)
    nsh = shutil.which('nsh')
    require(nsh and run(nsh, '--version', capture=True).split()[:2] == ['nsh', '0.9.0'],
            'Install longbridge/nsh 0.9.0 with its native runtime')
    out = work / 'nsh-out'
    env = os.environ.copy()
    # This app has no Rust extensions. Use NSH's prebuilt host, not cargo tree.
    if mac:
        env['PATH'] = '/usr/bin:/bin:/usr/sbin:/sbin'
    else:
        env['PATH'] = os.pathsep.join(p for p in env['PATH'].split(os.pathsep)
                                     if p and not (Path(p) / 'cargo.exe').exists())
    target = ['macos', '--arch', 'arm64'] if mac else ['windows']
    run(nsh, 'package', '.', '--target', *target, '--out', out, cwd=src, env=env)
    if mac:
        app = out / 'Lumi.app'
        bin_dir = app / 'Contents/MacOS'
        (bin_dir / 'Lumi').rename(bin_dir / 'Lumi-ui')
        return app, bin_dir
    # Preserve the entire NSH directory and its relative resource paths, not
    # the intermediate zip that NSH emits alongside it.
    runners = list(out.rglob('Lumi.exe'))
    require(len(runners) == 1 and runners[0].parent != out, 'Unexpected Windows NSH layout')
    app = work / 'Lumi'
    app.mkdir()
    runners[0].parent.rename(app / 'ui')
    return app, app


def build_go(bin_dir, mac):
    system, arch, suffix = ('darwin', 'arm64', '') if mac else ('windows', 'amd64', '.exe')
    env = dict(os.environ, GOOS=system, GOARCH=arch, GOWORK='off', GOFLAGS='')
    flags = ['go', 'build', '-mod=readonly', '-buildvcs=false', '-trimpath']
    run(*flags, '-tags', TAGS, '-ldflags', LINK, '-o', bin_dir / ('nexa-core' + suffix),
        './cmd/nexa-core', cwd=ROOT / 'core', env=env)
    launcher = HERE / 'launcher'
    run(*flags, '-ldflags', '-s -w' if mac else '-s -w -H=windowsgui',
        '-o', bin_dir / ('Lumi' + suffix), launcher / 'main.go', launcher / f'platform_{system}.go',
        cwd=ROOT / 'core', env=env)


def verify_mac(app, credentials):
    contents = app / 'Contents'
    info = plistlib.loads((contents / 'Info.plist').read_bytes())
    require(info['CFBundleExecutable'] == 'Lumi', 'Wrong app entry')
    for name in ['Lumi', 'Lumi-ui', 'nexa-core']:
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
    return contents / 'MacOS/nexa-core'


def mac_zip(app, archive):
    run('ditto', '-c', '-k', '--sequesterRsrc', '--keepParent', app, archive)


def sign_mac(app, credentials):
    identity, profile = credentials or ('-', None)
    flags = ['--force', '--sign', identity, '--options', 'runtime',
             '--timestamp' if credentials else '--timestamp=none']
    for name in ['Lumi-ui', 'nexa-core']:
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
    files = [p for p in app.rglob('*') if p.suffix.lower() in {'.exe', '.dll'}]
    for required in ['Lumi.exe', 'nexa-core.exe', 'ui/Lumi.exe']:
        require(app / required in files, f'Missing {required}')
    for path in files:
        with path.open('rb') as pe:
            require(pe.read(2) == b'MZ', f'Not a PE: {path.name}')
            pe.seek(60)
            pe.seek(struct.unpack('<I', pe.read(4))[0])
            require(pe.read(6) == b'PE\0\0\x64\x86', f'Not x64: {path.name}')
    return files


def verify_windows(app, credentials):
    for path in windows_code(app):
        if credentials:
            run('signtool.exe', 'verify', '/pa', '/all', '/v', '/tw', path)
            run('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                '$s = Get-AuthenticodeSignature -LiteralPath $env:LUMI_VERIFY_FILE; '
                "if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or "
                f"$s.SignerCertificate.Thumbprint -ne '{credentials[0]}') {{exit 1}}",
                env=dict(os.environ, LUMI_VERIFY_FILE=str(path)))
    return app / 'nexa-core.exe'


def build(work, mac, credentials):
    app, bin_dir = package_ui(work, mac)
    build_go(bin_dir, mac)
    archive = work / 'desktop.zip'
    check = work / 'verify'
    if mac:
        sign_mac(app, credentials)
        mac_zip(app, archive)  # rebuild after stapling, never distribute the submission
        run('ditto', '-x', '-k', archive, check)
        core = verify_mac(check / app.name, credentials)
    else:
        if credentials:
            thumb, timestamp = credentials
            for path in windows_code(app):
                run('signtool.exe', 'sign', '/s', 'My', '/sha1', thumb, '/fd', 'SHA256',
                    '/tr', timestamp, '/td', 'SHA256', path)
        with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as output:
            for path in app.rglob('*'):
                if path.is_file():
                    output.write(path, path.relative_to(app.parent))
        with zipfile.ZipFile(archive) as output:
            output.extractall(check)
        core = verify_windows(check / app.name, credentials)
    resources = check / app.name / ('Contents/Resources/nsh' if mac else 'ui/nsh')
    for name in ['bundle.nshc', 'app.json', 'assets/assets/mark.png']:
        resource = resources / name
        require(resource.is_file() and resource.stat().st_size > 0, f'Missing NSH resource: {name}')
    metadata = json.loads((resources / 'app.json').read_bytes())
    source = json.loads((work / 'source/nsh.json').read_bytes())
    require(all(metadata[k] == source[k] for k in ('id', 'name', 'version')), 'Wrong NSH app')
    if not mac and platform.system() != 'Windows':
        require(not credentials, 'Cross-validation is test-only')
        info = run('go', 'version', '-m', core, capture=True)
        require('\tpath\tnexa-core/cmd/nexa-core\n' in info and
                '\tdep\tgithub.com/sagernet/sing-box\tv1.14.9\t' in info, 'Wrong Windows core')
        print('Windows x64 archive verified statically; Windows executables were not run.')
    else:
        require('sing-box 1.14.9' in run(core, 'version', capture=True), 'Core version mismatch')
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
        runtime = Path(os.environ.get('NSH_RUNTIME', ''))
        require(runtime.is_absolute() and (runtime / 'windows/nsh-windows-app.exe').is_file(),
                'Set NSH_RUNTIME to the absolute path of the Windows NSH runtime directory')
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
