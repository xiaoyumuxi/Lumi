"""POSIX loopback RSS comparison. Run in rill/ after cargo build --release."""
import argparse
import contextlib
import resource
import signal
import socket
import statistics
import subprocess
import time


def rss(child):
    time.sleep(0.2)
    return int(subprocess.check_output(['ps', '-o', 'rss=', '-p', str(child.pid)]))


def measure(count, module_dir=None):
    mode = ['native-direct', '--module-dir', module_dir] if module_dir else ['direct']
    with contextlib.ExitStack() as stack:
        peer = stack.enter_context(socket.socket())
        peer.bind(('127.0.0.1', 0))
        peer.listen()
        peer.settimeout(5)
        port = peer.getsockname()[1].to_bytes(2, 'big')
        child = subprocess.Popen(['target/release/rill', '--listen', '127.0.0.1:0', *mode],
                                 stderr=subprocess.PIPE, text=True)
        try:
            addr = ('127.0.0.1', int(child.stderr.readline().rsplit(':', 1)[1]))
            base = rss(child)
            for _ in range(count):
                client = stack.enter_context(socket.create_connection(addr, timeout=5))
                client.sendall(bytes([5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1]) + port)
                reader = stack.enter_context(client.makefile('rb'))
                if reader.read(12)[:5] != bytes([5, 0, 5, 0, 0]):
                    raise RuntimeError('SOCKS negotiation failed')
                remote = stack.enter_context(peer.accept()[0])
                remote.settimeout(5)
                client.sendall(b'a')
                if remote.recv(1) != b'a':
                    raise RuntimeError('upload failed')
                remote.sendall(b'b')
                if reader.read(1) != b'b':
                    raise RuntimeError('download failed')
            loaded = rss(child)
            delta = (loaded - base) / count
            print(f'RSS KiB: {base} -> {loaded}, delta/connection={delta:.2f}')
            return delta
        finally:
            child.send_signal(signal.SIGINT)
            child.wait(timeout=5)
            child.stderr.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--count', type=int, default=500)
    parser.add_argument('--module-dir', help='Use a signed Direct package instead of built-in Direct')
    args = parser.parse_args()
    if args.count < 1:
        parser.error('count must be positive')
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 2 * args.count + 128), hard))
    print('SOCKS5 Direct, established and idle:', args.count)
    print('Median KiB/connection:', statistics.median(measure(args.count, args.module_dir) for _ in range(3)))
