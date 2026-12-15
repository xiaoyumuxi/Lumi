import json, os, tempfile, platform, subprocess, shutil
from pathlib import Path
import desktop

root = Path(__file__).resolve().parent
mac = platform.system() == 'Darwin'
assert (mac and platform.machine() == 'arm64') or (os.name == 'nt' and platform.machine().lower() == 'amd64')
version = json.loads((root.parent / 'nsh.json').read_text())['version']
out = root / 'out'
out.mkdir(exist_ok=True)
name = 'Lumi-' + version + ('-macOS-arm64-test.dmg' if mac else '-Windows-x64-test.exe')
with tempfile.TemporaryDirectory(dir=root) as tmp:
    work = Path(tmp)
    desktop.build(work, mac, None)
    if mac:
        image = work / 'image'
        image.mkdir()
        (work / 'verify/Lumi.app').rename(image / 'Lumi.app')
        (image / 'Applications').symlink_to('/Applications')
        subprocess.run(['hdiutil','create','-volname','Lumi','-srcfolder',image,'-format','ULMO',work / name],check=True)
        subprocess.run(['hdiutil','verify',work / name],check=True)
    else:
        compiler = shutil.which('iscc') or r'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
        subprocess.run([compiler,'/DSourceDir='+str(work / 'verify/Lumi'),'/DVersion='+version,'/O'+str(work),'/F'+Path(name).stem,str(root / 'setup.iss')],check=True)
    os.replace(work / name,out / name)
    size = (out / name).stat().st_size
    baseline = 69685931 if mac else 52869155
    print(f'Test only: {name}: {size} bytes, {(1-size/baseline)*100:.2f}% smaller than v0.0.1')
