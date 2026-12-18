"""Black-box native Direct gate. Uses only an ephemeral test signer and loopback."""
import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sign_module import LIBRARIES

BASE = Path(__file__).resolve().parents[1]
SEED = 'RILL_MODULE_SIGNING_SEED'
PUBLIC = 'RILL_MODULE_PUBLIC_KEY'
BUILD = 'RILL_BUILD_ID'


def check_udp(port):
    local = '127.0.0.1'
    with socket.create_connection((local, port), timeout=5) as control, control.makefile('rb') as reader:
        control.sendall(bytes([5, 1, 0]))
        assert reader.read(2) == bytes([5, 0])
        # UDP ASSOCIATE with an unspecified client endpoint.
        control.sendall(bytes([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
        reply = reader.read(10)
        assert len(reply) == 10 and reply[:4] == bytes([5, 0, 0, 1]), reply
        relay = (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], 'big'))
        assert relay[0] == local and relay[1] != 0, relay

        with socket.socket(type=socket.SOCK_DGRAM) as client, \
                socket.socket(type=socket.SOCK_DGRAM) as first, \
                socket.socket(type=socket.SOCK_DGRAM) as second:
            for sock in (client, first, second):
                sock.settimeout(5)
                sock.bind((local, 0))
            client.connect(relay)
            pending = []
            for peer, size in ((first, 1200), (second, 7)):
                header = bytes([0, 0, 0, 1]) + socket.inet_aton(local) + peer.getsockname()[1].to_bytes(2, 'big')
                request = os.urandom(size)
                client.send(header + request)
                received, source = peer.recvfrom(65535)
                assert received == request and source[0] == local
                pending.append((peer, source, header))

            # Reply only after both sends: the first source must not be mistaken for the last target.
            for (peer, source, header), size in zip(pending, (19, 997)):
                response = os.urandom(size)
                peer.sendto(response, source)
                assert client.recv(65535) == header + response


def run():
    os.chdir(BASE)
    if SEED in os.environ:
        raise RuntimeError('Never pass signing credentials to integration tests')
    key = Ed25519PrivateKey.generate()
    wrong = Ed25519PrivateKey.generate()
    env = dict(os.environ, CARGO_TARGET_DIR=str(BASE / 'target'))
    env[PUBLIC] = key.public_key().public_bytes_raw().hex()
    env[BUILD] = secrets.token_hex(32)
    target = next(line[6:] for line in subprocess.check_output(['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
    output = BASE / 'target' / 'debug'
    exe = output / ('rill.exe' if os.name == 'nt' else 'rill')
    library = output / LIBRARIES[target]
    def build(package, *args):
        subprocess.run(['cargo','build','--locked','-p',package,*args], check=True, env=env)

    with tempfile.TemporaryDirectory(dir=output.parent if output.parent.exists() else BASE) as tmp:
        directory = Path(tmp).resolve() / 'module'
        args = [str(exe),'--listen','127.0.0.1:0','native-direct','--module-dir',str(directory)]
        # Runtime environment is not a trust root, even when an alternate key is supplied.
        runtime = {**env, PUBLIC:wrong.public_key().public_bytes_raw().hex(), BUILD:'0'*64}
        def reject(label, cmd=args):
            p = subprocess.run(cmd, env=runtime, capture_output=True, timeout=8)
            if p.returncode != 2 or b'listening on' in p.stderr:
                raise RuntimeError(f'expected refusal: {label}')
            print('rejected:', label, flush=True)

        runtime.update(TMPDIR=tmp, TMP=tmp, TEMP=tmp)
        build('rill-direct', '--manifest-path', 'modules/direct/Cargo.toml')
        subprocess.run([sys.executable, '-B', 'tools/sign_module.py','--target',target,'--library',str(library),'--output',str(directory)],check=True,env={**env,SEED:key.private_bytes_raw().hex()})
        # Verify closed-by-default independently of the host used for the successful load.
        pinned = env.pop(PUBLIC)
        build('rill','--no-default-features')
        reject('host without trust root')
        env[PUBLIC] = pinned
        build('rill','--no-default-features')
        identity = hashlib.sha256(exe.read_bytes()).digest()
        reject('static Direct absent', [str(exe),'--listen','127.0.0.1:0','direct'])
        module = directory / library.name
        sig = directory / 'direct.sig'
        manifest = directory / 'direct.manifest'
        original = manifest.read_bytes()
        signature = sig.read_bytes()
        sig.unlink()
        reject('unsigned')
        sig.write_bytes(wrong.sign(original))
        reject('foreign signer plus runtime key override')
        sig.write_bytes(signature)
        manifest.write_bytes(original + b'\n')
        reject('modified manifest')
        for label, field, replacement in [('build',env[BUILD],'0'*64),('target',target,'other-platform'),('ABI','abi=3','abi=2'),('module ID','outbound.direct','outbound.other')]:
            data = original.replace(field.encode(),replacement.encode())
            assert data != original
            manifest.write_bytes(data)
            sig.write_bytes(key.sign(data))
            reject('valid signature, wrong ' + label)
        manifest.write_bytes(original)
        sig.write_bytes(signature)
        module.write_bytes(library.read_bytes() + b'!')
        reject('changed library')
        module.unlink()
        reject('absent library')
        if os.name != 'nt':
            module.symlink_to(library)
            reject('symbolic link')
            module.unlink()
        module.write_bytes(library.read_bytes())
        p = subprocess.Popen(args,env=runtime,stderr=subprocess.PIPE,text=True)
        try:
            line = p.stderr.readline()
            if not line.startswith('SOCKS5 listening on '):
                raise RuntimeError(f'valid module failed: {line}')
            port = int(line.rsplit(':',1)[1])
            # The loader must no longer rely on the input pathname.
            module.unlink()
            with socket.socket() as peer:
                peer.settimeout(5)
                peer.bind(('127.0.0.1',0))
                peer.listen()
                for _ in range(3):
                    with socket.create_connection(('127.0.0.1',port),timeout=5) as client, client.makefile('rb') as reader:
                        client.sendall(bytes([5,1,0,5,1,0,1,127,0,0,1])+peer.getsockname()[1].to_bytes(2,'big'))
                        assert reader.read(12)[:5] == bytes([5,0,5,0,0])
                        with peer.accept()[0] as conn:
                            conn.settimeout(5)
                            data = os.urandom(65537)
                            client.sendall(data)
                            with conn.makefile('rb') as stream:
                                assert stream.read(len(data)) == data
                            conn.sendall(data)
                            assert reader.read(len(data)) == data
            check_udp(port)
        finally:
            if os.name == 'nt':
                p.terminate()
            else:
                p.send_signal(signal.SIGINT)
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
                raise
            finally:
                p.stderr.close()
        if os.name != 'nt':
            assert p.returncode == 0 and not list(Path(tmp).glob('rill-direct-*'))
        assert hashlib.sha256(exe.read_bytes()).digest() == identity
        for module_id in ('vless', 'hy2', 'ss'):
            build('rill-' + module_id, '--manifest-path', f'modules/{module_id}/Cargo.toml')
            src = output / library.name.replace('direct', module_id)
            staged = Path(tmp) / module_id
            subprocess.run([sys.executable, '-B', 'tools/sign_module.py', '--module', module_id,
                            '--target', target, '--library', str(src), '--output', str(staged)],
                           check=True, env={**env, SEED:key.private_bytes_raw().hex()})
            for artifact in staged.iterdir():
                artifact.rename(directory / artifact.name)
        # Signed generic stream-protocol module (ABI v3) must load through native-ss.
        ss_args = [str(exe), '--listen', '127.0.0.1:0', 'native-ss', '--server', '127.0.0.1:1',
                   '--cipher', 'aes-256-gcm', '--module-dir', str(directory)]
        p = subprocess.Popen(ss_args, env={**runtime, 'RILL_SS_PASSWORD': 'synthetic'}, stderr=subprocess.PIPE, text=True)
        try:
            line = p.stderr.readline()
            if not line.startswith('SOCKS5 listening on '):
                raise RuntimeError(f'valid ss module failed: {line}')
        finally:
            if os.name == 'nt':
                p.terminate()
            else:
                p.send_signal(signal.SIGINT)
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
                raise
            finally:
                p.stderr.close()
        if os.name != 'nt' and p.returncode != 0:
            raise RuntimeError(f'valid ss host exited with {p.returncode}')
        subprocess.run(['cargo', 'test', '--locked', '--no-default-features', '-p', 'rill',
                        '--test', 'loopback', '--test', 'presets', '--test', 'hy2_udp',
                        '--', '--include-ignored'], check=True, timeout=300,
                       env={**env, 'RILL_TEST_MODULES':str(directory), 'TMPDIR':tmp, 'TMP':tmp, 'TEMP':tmp})
        if rust := os.environ.get('RILL_TEST_RUST_DAEMON'):
            # The pathname-independence test removed Direct. Restore its original
            # signed bytes only after the first host has exited, before the policy matrix.
            module.write_bytes(library.read_bytes())
            subprocess.run([sys.executable, '-B', 'tools/check_lumi.py', '--rust', '--daemon', rust,
                            '--rill', str(exe), '--module-dir', str(directory)], check=True, timeout=65)
        print('PASS: signed Direct, same host, 3 TCP exchanges, 2 UDP loopback targets and ABI v3 native-ss load')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run without optimization')
    run()
