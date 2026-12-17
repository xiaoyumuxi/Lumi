"""POSIX loopback benchmark. From rill/: python3 -B tools/bench_relay.py --quick"""
import argparse
import contextlib
import json
import math
import os
import random
import select
import selectors
import signal
import socket
import statistics
import subprocess
import sys
import time


HOST = '127.0.0.1'
MIB = 1024 * 1024
CHUNK = 256 * 1024
clock = time.monotonic


def remaining(deadline):
    left = deadline - clock()
    if left <= 0:
        raise TimeoutError('benchmark deadline exceeded')
    return left


def startup(child, deadline):
    buf = bytearray()
    while b'\n' not in buf:
        if not select.select([child.stderr], [], [], remaining(deadline))[0]:
            raise TimeoutError('no listener announcement')
        part = os.read(child.stderr.fileno(), 4096)
        if not part or len(buf) >= 8192:
            raise RuntimeError('missing listener announcement')
        buf.extend(part)
    line = buf.splitlines()[0]
    prefix = b'SOCKS5 listening on 127.0.0.1:'
    if not line.startswith(prefix):
        raise RuntimeError(line[:300].decode(errors='replace'))
    return HOST, int(line[len(prefix):])


def stop(child):
    # No poll()/wait() before wait4: only the relay's rusage belongs here.
    child.stderr.close()
    for sig, grace in ((signal.SIGINT, 0.6), (signal.SIGKILL, 1)):
        try:
            os.kill(child.pid, sig)
        except ProcessLookupError:
            pass
        end = clock() + grace
        while clock() < end:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                return {'exit_code': child.returncode, 'user_s': usage.ru_utime,
                        'system_s': usage.ru_stime, 'cpu_s': usage.ru_utime + usage.ru_stime}
            time.sleep(0.01)
    raise TimeoutError('could not reap relay')


def rss(pid, deadline):
    return int(subprocess.check_output(['ps', '-o', 'rss=', '-p', str(pid)],
                                       timeout=min(2, remaining(deadline))))


def exact(sock, n, deadline):
    buf = bytearray()
    while len(buf) < n:
        sock.settimeout(min(3, remaining(deadline)))
        part = sock.recv(n - len(buf))
        if not part:
            raise EOFError('unexpected EOF')
        buf.extend(part)
    return bytes(buf)


@contextlib.contextmanager
def tunnel(addr, deadline, slow=False):
    with socket.socket() as listener, socket.socket() as client:
        if slow:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        listener.bind((HOST, 0))
        listener.listen(1)
        client.settimeout(min(3, remaining(deadline)))
        client.connect(addr)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.sendall(b'\x05\x01\x00')
        if exact(client, 2, deadline) != b'\x05\x00':
            raise RuntimeError('SOCKS5 authentication failed')
        port = listener.getsockname()[1].to_bytes(2, 'big')
        client.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(HOST) + port)
        reply = exact(client, 4, deadline)
        if reply[:3] != b'\x05\x00\x00' or reply[3] not in (1, 3, 4):
            raise RuntimeError(f'SOCKS5 CONNECT failed: {reply.hex()}')
        size = exact(client, 1, deadline)[0] if reply[3] == 3 else {1: 4, 4: 16}[reply[3]]
        exact(client, size + 2, deadline)
        listener.settimeout(min(3, remaining(deadline)))
        with listener.accept()[0] as peer:
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            peer.settimeout(min(3, remaining(deadline)))
            yield client, peer


def transfer(pairs, data, deadline, paused_sample=None):
    """Multiplex all streams; count through EOF, not just through last send."""
    length = len(data) // len(pairs)
    source = memoryview(data)
    sent = [0] * len(pairs)
    received = [0] * len(pairs)
    paused = paused_sample is not None
    result = {}
    with selectors.DefaultSelector() as events:
        for i, (sender, receiver) in enumerate(pairs):
            sender.setblocking(False)
            receiver.setblocking(False)
            events.register(sender, selectors.EVENT_WRITE, i)
            if not paused:
                events.register(receiver, selectors.EVENT_READ, i)
        start = progress = clock()
        while events.get_map():
            ready = events.select(min(0.05 if paused else 3, remaining(deadline)))
            if paused and not ready and clock() - progress >= 0.05:
                if not all(sent):
                    raise RuntimeError('not all slow streams started')
                paused_sample()
                progress = clock()
                result.update(blocked_sent_bytes=sent.copy(), pause_s=progress - start)
                for i, (_, receiver) in enumerate(pairs):
                    events.register(receiver, selectors.EVENT_READ, i)
                paused = False
                continue
            if clock() - progress > 3:
                raise TimeoutError('transfer stalled')
            for key, mask in ready:
                sock, i = key.fileobj, key.data
                base = i * length
                try:
                    if mask & selectors.EVENT_WRITE:
                        end = min(length, sent[i] + CHUNK)
                        sent[i] += sock.send(source[base + sent[i]:base + end])
                        if sent[i] == length:
                            if paused:
                                raise RuntimeError('slow stream finished without backpressure')
                            events.unregister(sock)
                            sock.shutdown(socket.SHUT_WR)
                    else:
                        part = sock.recv(CHUNK)
                        offset = received[i]
                        if not part:
                            if offset != length:
                                raise EOFError(f'stream {i}: {offset} of {length} bytes')
                            events.unregister(sock)
                        elif offset + len(part) > length or not data.startswith(part, base + offset):
                            raise ValueError(f'stream {i}: corrupt or excess data at {offset}')
                        received[i] += len(part)
                    progress = clock()
                except BlockingIOError:
                    continue
        elapsed = clock() - start
    if sent != received or any(n != length for n in received) or sum(received) != len(data):
        raise ValueError('byte count mismatch')
    result.update(bytes=sum(received), seconds=elapsed, mib_s=sum(received) / MIB / elapsed)
    if 'pause_s' in result:
        result['recovery_s'] = elapsed - result['pause_s']
    return result


def latency(addr, delays, deadline):
    samples = []
    with tunnel(addr, deadline) as (client, peer):
        for i, delay in enumerate([0] + delays):
            packet = i.to_bytes(32, 'big')
            time.sleep(delay)
            start = time.perf_counter_ns()
            client.sendall(packet)
            peer.sendall(exact(peer, len(packet), deadline))
            echo = exact(client, len(packet), deadline)
            elapsed = time.perf_counter_ns() - start
            if echo != packet:
                raise ValueError('RTT echo mismatch')
            if i:
                samples.append(elapsed / 1000)
    ordered = sorted(samples)
    result = {'samples_us': samples, 'insufficient': []}
    for name, q, minimum in [('p50_us', .5, 2), ('p99_us', .99, 100), ('p99_9_us', .999, 1000)]:
        result[name] = ordered[math.ceil(q * len(samples)) - 1]
        if len(samples) < minimum:
            result['insufficient'].append(name)
    return result


def measure(cmd, data, count, delays, deadline, row):
    remaining(deadline)
    child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, start_new_session=True)
    try:
        # Startup (including first-run OS image checks) is outside timed transfers.
        addr = startup(child, min(deadline, clock() + 10))
        for reverse in (False, True):
            with tunnel(addr, deadline) as pair:
                transfer([pair[::-1] if reverse else pair], data[:2 * MIB], deadline)
        memory = row['rss_kib'] = {'warm': rss(child.pid, deadline)}
        for direction in ('upload', 'download'):
            with tunnel(addr, deadline) as pair:
                stream = pair if direction == 'upload' else pair[::-1]
                row[direction] = transfer([stream], data, deadline)
            memory[direction] = rss(child.pid, deadline)
        with contextlib.ExitStack() as stack:
            streams = [stack.enter_context(tunnel(addr, deadline, True)) for _ in range(count)]
            memory['connected'] = rss(child.pid, deadline)

            def sample():
                memory['blocked'] = rss(child.pid, deadline)

            row['slow'] = transfer(streams, data[:count * 16 * MIB], deadline, sample)
        memory['recovered'] = rss(child.pid, deadline)
        row['rtt'] = latency(addr, delays, deadline)
        memory['end'] = rss(child.pid, deadline)
    finally:
        row['process'] = stop(child)
    if child.returncode not in (0, -signal.SIGINT):
        raise RuntimeError(f'relay exit {child.returncode}')


def summarize(rows):
    metrics = {'upload': ['mib_s'], 'download': ['mib_s'], 'slow': ['recovery_s'],
               'rtt': ['p50_us', 'p99_us', 'p99_9_us'], 'process': ['cpu_s'],
               'rss_kib': ['warm', 'connected', 'blocked', 'recovered']}
    return {group: {key: statistics.median(row[group][key] for row in rows) for key in keys}
            for group, keys in metrics.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', default='target/release/rill')
    parser.add_argument('--baseline', help='additional old host without buffer options')
    parser.add_argument('--module-dir', help='also compare signed native-direct using the same dual-mode host')
    parser.add_argument('--quick', action='store_true', help='smoke test with a shared time limit')
    parser.add_argument('--rounds', type=int, help='default 3 (quick: 1)')
    args = parser.parse_args()
    rounds = args.rounds if args.rounds is not None else (1 if args.quick else 3)
    if rounds < 1:
        parser.error('--rounds must be positive')
    end = clock() + 27 if args.quick else math.inf
    size, count, probes = (32, 2, 64) if args.quick else (128, 8, 2000)
    variants = [('fixed16', args.binary, 16, ['direct']),
                ('adaptive16_64', args.binary, 64, ['direct'])]
    if args.module_dir:
        native = ['native-direct', '--module-dir', args.module_dir]
        variants.extend([('native_fixed16', args.binary, 16, native),
                         ('native_adaptive16_64', args.binary, 64, native)])
    if args.baseline:
        variants.append(('baseline', args.baseline, None, ['direct']))
    rows = []
    report = {'platform': list(os.uname())[::2], 'python':sys.version.split()[0], 'rounds': rounds, 'quick': args.quick, 'bulk_mib': size, 'slow_streams': count,
              'slow_mib_each': 16, 'rtt_samples': probes, 'silence_ms': [1, 5],
              'rtt_metric': '32-byte application echo, nearest rank; not kernel wakeups',
              'results': rows, 'median_of_rounds': {}}
    def terminate(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, terminate)
    try:
        data = os.urandom(size * MIB)
        for index in range(rounds):
            rng = random.Random(index)
            delays = [rng.uniform(.001, .005) for _ in range(probes)]
            shift = index % len(variants)
            for name, binary, maximum, mode in variants[shift:] + variants[:shift]:
                flags = ['--buffer-kib', '16', '--buffer-max-kib', str(maximum)] if maximum else []
                cmd = [binary, '--listen', HOST + ':0', *flags, *mode]
                row = {'round': index + 1, 'variant': name, 'command': cmd}
                rows.append(row)
                measure(cmd, data, count, delays, min(end, clock() + 60), row)
            for name, _, _, _ in variants:
                report['median_of_rounds'][name] = summarize([r for r in rows if r['variant'] == name])
            report['insufficient_rtt_percentiles'] = rows[-1]['rtt']['insufficient']
    except (Exception, KeyboardInterrupt) as exc:
        report['error'] = f'{type(exc).__name__}: {exc}'
    print(json.dumps(report, allow_nan=False))
    return int('error' in report)


if __name__ == '__main__':
    sys.exit(main())
