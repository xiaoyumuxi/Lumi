"""Exercise NSH 0.11's `open -n` restart path on the hosted macOS build only."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time


def processes(bin_dir):
    # Match only executables in this build's temporary, verified .app.
    rows = subprocess.check_output(['/bin/ps', '-axww', '-o', 'pid=,ppid=,comm='], text=True)
    found = {}
    for row in rows.splitlines():
        fields = row.split(None, 2)
        if len(fields) == 3 and 'Lumi.app/Contents/MacOS/' in fields[2]:
            executable = Path(fields[2])
            if executable.parent.resolve() == bin_dir:
                found[executable.name] = (int(fields[0]), int(fields[1]))
    return found


def launch(app, home):
    bin_dir = app / 'Contents/MacOS'
    # NSH starts the bundle via Launch Services, not the UI executable directly.
    subprocess.run(['/usr/bin/open', '-n', '--env', f'HOME={home}', '--env', 'LUMI_SYSPROXY_DRY_RUN=1',
                    '--env', 'LUMI_TUN_DRY_RUN=1', str(app)], check=True, timeout=15)
    try:
        for _ in range(90):
            procs = processes(bin_dir)
            if {'Lumi', 'Lumi-ui', 'lumi-core', 'rill'} <= procs.keys():
                pid = procs['Lumi'][0]
                if (procs['Lumi-ui'][1] == procs['lumi-core'][1] == pid
                        and procs['rill'][1] == procs['lumi-core'][0]):
                    return pid
            time.sleep(0.5)
        raise RuntimeError('Missing packaged launcher, UI or worker process tree')
    finally:
        current = processes(bin_dir)
        if 'Lumi' in current:
            os.kill(current['Lumi'][0], signal.SIGTERM)
        for _ in range(80):
            if not processes(bin_dir):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError('Packaged processes did not exit')


def main():
    if (sys.platform != 'darwin' or os.getenv('LUMI_VERIFY_RUNNER') != 'github-hosted'
            or os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('GITHUB_JOB') != 'build'):
        raise SystemExit('Only for hosted macOS desktop builds')
    app, smoke = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    home = smoke.parent / 'restart-home'
    support = home / 'Library/Application Support'
    data = support / 'Lumi-Rill'
    data.mkdir(mode=0o700, parents=True)
    shutil.copyfile(smoke / 'profiles.json', data / 'profiles.json')
    settings = json.loads((smoke / 'settings.json').read_bytes())
    settings.update(tunMode=False, systemProxy=False, allowLan=False)
    (data / 'settings.json').write_text(json.dumps(settings))
    ui = support / 'io.github.xiaoyumuxi.lumi'
    ui.mkdir()
    (ui / 'desktop-auto-check.json').write_text('false')
    first = launch(app, home)
    second = launch(app, home)
    if first == second:
        raise RuntimeError('Launcher did not restart')
    print('Verified both macOS launches through Lumi with supervised UI, core and worker')


if __name__ == '__main__':
    main()
