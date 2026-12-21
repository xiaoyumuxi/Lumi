import json, os, stat, tempfile, platform, subprocess, shutil, zipfile
from pathlib import Path
import desktop

root = Path(__file__).resolve().parent
mac = platform.system() == 'Darwin'


def write_update_zip(app_dir: Path, dst: Path):
    with zipfile.ZipFile(dst, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(app_dir.rglob('*')):
            if path.is_dir():
                continue
            if path.is_symlink():
                raise SystemExit(f'Unexpected symlink in app bundle: {path}')
            rel = path.relative_to(app_dir).as_posix()
            st = path.stat()
            is_exec = bool(st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)) if mac else rel.lower().endswith('.exe')
            mode = 0o755 if is_exec else 0o644
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(info, path.read_bytes())


def verify_windows_zip(app_dir, archive):
    desktop.verify_windows(app_dir, None)
    expected = desktop.windows_hashes(app_dir)
    with zipfile.ZipFile(archive) as zf:
        desktop.require(sorted(zf.namelist()) == sorted(expected), 'Windows update file mismatch')
        with tempfile.TemporaryDirectory() as tmp:
            zf.extractall(tmp)
            desktop.require(desktop.windows_hashes(Path(tmp)) == expected, 'Windows update SHA256 mismatch')


def main():
    assert (mac and platform.machine() == 'arm64') or (os.name == 'nt' and platform.machine().lower() == 'amd64')
    version = json.loads((root.parent / 'nsh.json').read_text())['version']
    out = root / 'out'
    out.mkdir(exist_ok=True)
    plat = 'macOS-arm64' if mac else 'Windows-x64'
    name = 'Lumi-' + version + ('-macOS-arm64-test.dmg' if mac else '-Windows-x64-test.exe')
    update_zip_name = f'Lumi-{version}-{plat}.update.zip'


    with tempfile.TemporaryDirectory(dir=root) as tmp:
        work = Path(tmp)
        desktop.build(work, mac, None)
        app_dir = work / ('verify/Lumi.app' if mac else 'verify/Lumi')
        write_update_zip(app_dir, work / update_zip_name)
        if not mac:
            verify_windows_zip(app_dir, work / update_zip_name)
        os.replace(work / update_zip_name, out / update_zip_name)
        if mac:
            image = work / 'image'
            image.mkdir()
            app_dir.rename(image / 'Lumi.app')
            (image / 'Applications').symlink_to('/Applications')
            subprocess.run(['hdiutil','create','-volname','Lumi','-srcfolder',image,'-format','ULMO',work / name],check=True)
            subprocess.run(['hdiutil','verify',work / name],check=True)
        else:
            compiler = shutil.which('iscc') or r'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
            subprocess.run([compiler,'/DSourceDir='+str(app_dir),'/DVersion='+version,'/O'+str(work),'/F'+Path(name).stem,str(root / 'setup.iss')],check=True)
        os.replace(work / name,out / name)
        size = (out / name).stat().st_size
        baseline = 69685931 if mac else 52869155
        print(f'Test only: {name}: {size} bytes, {(1-size/baseline)*100:.2f}% smaller than v0.0.1')
        print(f'Update archive: {update_zip_name}: {(out / update_zip_name).stat().st_size} bytes')


if __name__ == '__main__':
    main()
