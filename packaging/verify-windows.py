"""GitHub-hosted Windows only: offline same-build handoff, NOT an automatic update."""
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import zipfile

import desktop
import nsh_release
import release_assets as ra

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def hosted_runner():
    required = {'GITHUB_ACTIONS': 'true', 'RUNNER_OS': 'Windows', 'RUNNER_ARCH': 'X64',
                'LUMI_VERIFY_RUNNER': 'github-hosted', 'GITHUB_JOB': 'build'}
    wrong = [k for k, v in required.items() if os.getenv(k) != v]
    # windows-2025 now resolves to the windows-2025-vs2026 image as well.
    image = os.getenv('ImageOS', '')
    if image != 'win25' and not image.startswith('win25-'):
        wrong.append(f'ImageOS={image!r}')
    if os.name != 'nt' or wrong:
        raise SystemExit('Refusing to run outside the GitHub-hosted windows-2025 build: '
                         + ', '.join(wrong or ['not Windows']))
    temp = Path(os.environ['RUNNER_TEMP'])
    ra.require(temp.is_absolute() and temp.is_dir() and not temp.is_junction()
               and not temp.is_symlink() and Path(os.environ['GITHUB_WORKSPACE']).resolve() == ROOT,
               'Unexpected runner directories')
    return temp


def build_probe(work):
    # Reuse the UI dependency graph and lockfile, not a floating updater or a mock.
    ui = ROOT / 'ui'
    manifest = (ui / 'Cargo.toml').read_text().replace(
        '[lib]\npath = "src/lib.rs"', '[[bin]]\nname = "handoff"\npath = "handoff.rs"').replace(
        '../rill/types', (ROOT / 'rill/types').as_posix())
    (work / 'Cargo.toml').write_text(manifest)
    shutil.copyfile(ui / 'Cargo.lock', work / 'Cargo.lock')
    # Bind the probe explicitly to the launcher, not NSH's in-process UI restart target.
    shared = (ui / 'src/updates/windows_package.rs').as_posix()
    (work / 'handoff.rs').write_text(f'#[path = "{shared}"] mod package;\n' + '''
use nsh_updater::{Config, install::Installation};
use std::{fs, path::Path};

fn main() {
    let launcher = Path::new("Lumi/Lumi.exe");
    let bytes = fs::read("Lumi/nsh/assets/nsh-updater.json").unwrap();
    let config = Config::parse(&bytes).unwrap();
    assert!(package::pinned(&config));
    let app = Installation::of(launcher, &config.id, &bytes).unwrap();
    assert!(app.can_install());
    let marker = Path::new("Lumi/nsh/old-install-only");
    let staged = app.stage(Path::new("full.zip")).unwrap();
    assert_eq!(fs::read(marker).unwrap(), b"old");
    if std::env::args().nth(1).as_deref() == Some("rollback") {
        // NSH 0.11 moves the old entries first. Deny rename of a *new*
        // entry so finish must undo already-completed moves, not just fail stage.
        use std::os::windows::fs::OpenOptionsExt;
        let scratch = fs::read_dir(".").unwrap().map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy()
                .starts_with(".nsh-updater-staged-")).unwrap();
        let locked = fs::OpenOptions::new().read(true).share_mode(0)
            .open(scratch.join(launcher)).unwrap();
        assert!(staged.finish().is_err());
        drop(locked);
        // The locked file may have prevented Staged::drop from removing its scratch.
        if scratch.exists() { fs::remove_dir_all(scratch).unwrap(); }
        assert_eq!(fs::read(marker).unwrap(), b"old");
        return;
    }
    assert_eq!(staged.finish().unwrap(), launcher);
    assert!(!marker.exists());
    let root = Path::new("Lumi");
    package::check_layout(root).unwrap();
    // Catch drift in the exact file set used to rebuild NSH delta bases.
    let managed = Path::new("managed");
    for file in package::FILES {
        let dst = managed.join(file);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::hard_link(root.join(file), dst).unwrap();
    }
    let reference = nsh_updater::delta::base(managed, std::io::sink()).unwrap();
    fs::remove_dir_all(managed).unwrap();
    assert_eq!(app.delta_base(std::io::sink()).unwrap(), reference);
}
''')
    subprocess.run(['cargo', 'build', '--locked', '--offline', '--bin', 'handoff',
                    '--target-dir', 'target'], cwd=work, check=True, timeout=240)
    return work / 'target/debug/handoff.exe'


def isolated_env(work):
    env = {k: os.environ[k] for k in ('SystemRoot', 'WINDIR', 'ComSpec', 'SystemDrive')}
    env['PATH'] = str(Path(env['SystemRoot']) / 'System32')
    for key, directory in [('HOME', 'home'), ('USERPROFILE', 'home'), ('APPDATA', 'roaming'),
                           ('LOCALAPPDATA', 'local'), ('TEMP', 'tmp'), ('TMP', 'tmp')]:
        path = work / directory
        path.mkdir(exist_ok=True)
        env[key] = str(path)
    roaming = Path(env['APPDATA'])
    ui = roaming / ra.APP_ID
    ui.mkdir()
    (ui / 'desktop-auto-check.json').write_text('false')
    data = roaming / 'Lumi-Rill'
    data.mkdir()
    with socket.socket() as mixed, socket.socket() as api:
        for sock in (mixed, api):
            sock.bind(('127.0.0.1', 0))
        ports = mixed.getsockname()[1], api.getsockname()[1]
    settings = dict(mode='global', engine='rill', activeProfileId='ci', mixedPort=ports[0],
                    apiPort=ports[1], allowLan=False, systemProxy=False, tunMode=False, fakeIp=False)
    profile = dict(id='ci', format='Clash', autoUpdate=False, rawConfig=(
        'proxies: [{name: ci, type: vless, server: 127.0.0.1, port: 443, '
        'uuid: 11111111-2222-4333-8444-555555555555}]'))
    (data / 'settings.json').write_text(json.dumps(settings))
    (data / 'profiles.json').write_text(json.dumps([profile]))
    return env, (9091, 9092, *ports)


def ports_free(ports):
    for port in ports:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                sock.bind(('127.0.0.1', port))
            except OSError:
                return False
    return True


def ready(app, launcher):
    import psutil
    import win32gui
    import win32process

    children = {Path(p.exe()): p for p in launcher.children()}
    core, ui = children.get(app / 'lumi-core.exe'), children.get(app / 'Lumi-ui.exe')
    if not core or not ui:
        return False
    windows = []

    def collect(hwnd, _):
        if (win32process.GetWindowThreadProcessId(hwnd)[1] == ui.pid
                and win32gui.IsWindowVisible(hwnd) and win32gui.GetWindowText(hwnd) == 'Lumi'):
            windows.append(hwnd)

    win32gui.EnumWindows(collect, None)
    if not windows:
        return False
    if not any(c.status == psutil.CONN_LISTEN and c.laddr == ('127.0.0.1', 9091)
               for c in core.net_connections('tcp')):
        return False
    conn = http.client.HTTPConnection('127.0.0.1', 9091, timeout=1)
    try:
        conn.request('GET', '/api/v1/status')
        reply = conn.getresponse()
        if reply.status != 200:
            return False
        status = json.loads(reply.read(1 << 20))
    finally:
        conn.close()
    return (status.get('supervisor') == 'lumi-rust' and status.get('engine') == 'rill'
            and status.get('coreState') == 'running' and status.get('activeProfileId') == 'ci'
            and status.get('systemProxyActive') is False and status.get('tunActive') is False
            and any(p.pid == status.get('workerPid') and Path(p.exe()) == app / 'rill.exe'
                    for p in core.children()) and ui.is_running() and launcher.is_running())


def check_launch(app, env, ports):
    import _winapi
    import psutil
    import win32event
    import win32job as jobs
    import win32process as proc

    ra.require(ports_free(ports), 'Required loopback port already occupied')
    # An outer kill-on-close job covers even a timeout before the launcher creates its own job.
    job = jobs.CreateJobObject(None, '')
    info = jobs.JobObjectExtendedLimitInformation
    limits = jobs.QueryInformationJobObject(job, info)
    limits['BasicLimitInformation']['LimitFlags'] = jobs.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    jobs.SetInformationJobObject(job, info, limits)
    exe = str(app / 'Lumi.exe')
    create_suspended = 0x00000004  # CREATE_SUSPENDED: assign the outer Job before any code runs.
    process, thread, pid, _ = proc.CreateProcess(
        exe, f'"{exe}"', None, None, False, create_suspended, env, str(app), proc.STARTUPINFO())
    try:
        jobs.AssignProcessToJobObject(job, process)
        launcher = psutil.Process(pid)
        proc.ResumeThread(thread)
        deadline = time.monotonic() + 45
        stable = 0
        while time.monotonic() < deadline:
            ra.require(launcher.is_running(), 'Launcher exited before readiness')
            try:
                stable = stable + 1 if ready(app, launcher) else 0
            except (psutil.NoSuchProcess, OSError, http.client.HTTPException):
                stable = 0
            if stable >= 3:
                print(f'Launcher {pid}: visible UI and running bundled core/worker verified', flush=True)
                return
            time.sleep(0.5)
        raise TimeoutError('Packaged UI/core readiness timed out')
    finally:
        try:
            # Stop only the original launcher handle. Its own Job must reap the descendants.
            if win32event.WaitForSingleObject(process, 0) == win32event.WAIT_TIMEOUT:
                _winapi.TerminateProcess(int(process), 1)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                counts = jobs.QueryInformationJobObject(job, jobs.JobObjectBasicAccountingInformation)
                if (not counts['ActiveProcesses'] and ports_free(ports)
                        and win32event.WaitForSingleObject(process, 0) == win32event.WAIT_OBJECT_0):
                    break
                time.sleep(0.2)
            else:
                raise TimeoutError('Launcher left processes or occupied ports')
            print(f'Launcher {pid}: tree exited and ports released', flush=True)
        finally:
            job.Close()
            thread.Close()
            process.Close()


def main():
    temp = hosted_runner()
    tag = 'v' + json.loads((ROOT / 'nsh.json').read_bytes())['version']
    updater = nsh_release.config(ROOT, tag)
    source = HERE / 'out' / ra.update_zips(tag)['Windows-x64']
    with tempfile.TemporaryDirectory(dir=temp, prefix='lumi-check-') as directory:
        work = Path(directory)
        app = work / 'Lumi'
        full = work / 'full.zip'
        nsh_release.archive(source, full, 'Windows-x64', tag, updater)
        with zipfile.ZipFile(full) as archive:
            ra.windows_layout(archive, tag, updater['publicKey'], native=True)
        with zipfile.ZipFile(source) as archive:
            archive.extractall(app)
        expected = desktop.windows_hashes(app)
        probe = build_probe(work)
        env, ports = isolated_env(work)
        check_launch(app, env, ports)
        # Same version: distinguish an actual swap from a successful no-op.
        with (app / 'nsh/old-install-only').open('xb') as marker:
            marker.write(b'old')
        before = desktop.windows_hashes(app)
        subprocess.run([probe, 'rollback'], cwd=work, env=env, timeout=45, check=True)
        ra.require(not list(work.glob('.nsh-updater-*')) and desktop.windows_hashes(app) == before,
                   'Failed NSH swap did not restore the complete old installation')
        print('Offline NSH rollback verified after a blocked staged rename', flush=True)
        # Delete a required sibling in the stopped copy; only the full package can restore it.
        (app / 'lumi-tun-helper.exe').unlink()
        subprocess.run([probe], cwd=work, env=env, timeout=45, check=True)
        ra.require(not list(work.glob('.nsh-updater-*')) and desktop.windows_hashes(app) == expected,
                   'NSH left staging files or changed the package')
        print('Offline NSH stage/finish verified; explicitly restarting Lumi.exe', flush=True)
        check_launch(app, env, ports)


if __name__ == '__main__':
    main()
