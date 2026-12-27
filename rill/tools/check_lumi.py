"""Lumi desktop daemon -> Rill -> synthetic local VLESS server. No system proxy."""
import argparse
import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid

HOST = '127.0.0.1'
NODE = 'Loopback preview'


def require(condition, what):
    if not condition:
        raise RuntimeError(what)


def exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError('early disconnect')
        data.extend(chunk)
    return bytes(data)


def call(port, path, method='GET', payload=None, expected=200):
    conn = http.client.HTTPConnection(HOST, port, timeout=10)
    try:
        conn.request(method, path, body=None if payload is None else json.dumps(payload),
                     headers={'Content-Type': 'application/json'})
        response = conn.getresponse()
        body = response.read()
        require(response.status == expected, f'{path} returned {response.status}')
        return json.loads(body) if expected == 200 else None
    finally:
        conn.close()


def no_direct(port):
    # The synthetic upstream has already closed. A direct fallback would reach this listener.
    with socket.socket() as target:
        target.bind((HOST, 0))
        target.listen()
        dest = target.getsockname()[1]
        with socket.create_connection((HOST, port), timeout=4) as client:
            client.sendall(bytes([5, 1, 0]))
            require(exact(client, 2) == bytes([5, 0]), 'SOCKS greeting')
            client.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + dest.to_bytes(2, 'big'))
            reply = exact(client, 2)
            require(reply[0] == 5 and reply[1] != 0, 'SOCKS did not reject')
        with socket.create_connection((HOST, port), timeout=4) as client:
            client.sendall(f'CONNECT {HOST}:{dest} HTTP/1.1\r\nHost: {HOST}:{dest}\r\n\r\n'.encode())
            require(exact(client, 12) in (b'HTTP/1.1 502', b'HTTP/1.1 504'), 'CONNECT did not reject')
        require(not select.select([target], [], [], .5)[0], 'direct connection reached target')
        print('PASS upstream offline: SOCKS & CONNECT rejected, zero target connections')


def check_policy(control, mixed, backup, backup_user, folder, imported):
    def patch(payload, expected=200):
        return call(control, '/api/v1/settings', 'PATCH', payload, expected)

    def active(name):
        info = call(control, '/api/v1/clash/proxies')
        require(info['proxies']['GLOBAL']['now'] == NODE, 'primary unexpectedly replaced')
        require(info.get('lastTcpExit') == name, 'wrong TCP exit')

    def direct():
        with socket.socket() as target:
            target.bind((HOST, 0))
            target.listen()
            target.settimeout(4)
            dest = target.getsockname()[1]
            with socket.create_connection((HOST, mixed), timeout=4) as client:
                client.sendall(f'CONNECT {HOST}:{dest} HTTP/1.1\r\nHost: {HOST}:{dest}\r\n\r\n'.encode())
                with target.accept()[0] as peer:
                    peer.settimeout(4)
                    success = b'HTTP/1.1 200 Connection Established\r\n\r\n'
                    require(exact(client, len(success)) == success, 'direct fallback failed')
                    client.sendall(b'ping')
                    require(exact(peer, 4) == b'ping', 'direct upstream mismatch')
                    peer.sendall(b'pong')
                    require(exact(client, 4) == b'pong', 'direct downstream mismatch')
        active('DIRECT')

    initial = call(control, '/api/v1/settings')
    require(initial['autoSwitch'] is False and initial['directFallback'] is False, 'default policy not strict')
    require(not select.select([backup], [], [], .1)[0], 'strict mode tried backup')
    for bad in [{'directFallback': 'true'}, {'autoSwitch': True}, {'autoSwitch': True, 'backupNode': NODE},
                {'autoSwitch': True, 'backupNode': 'DIRECT'}, {'autoSwitch': True, 'backupNode': 'missing'}]:
        patch(bad, 400)
    patch({'directFallback': True})
    direct()
    require(not select.select([backup], [], [], .1)[0], 'direct-only mode tried backup')
    patch({'directFallback': False, 'autoSwitch': True, 'backupNode': 'Backup'})
    exchange(backup, mixed, backup_user, False)
    active('Backup')
    patch({'directFallback': True})
    exchange(backup, mixed, backup_user, True)
    active('Backup')
    backup.close()
    direct()
    patch({'directFallback': False})
    no_direct(mixed)
    patch({'autoSwitch': False})
    no_direct(mixed)
    patch({'directFallback': True})
    call(control, f"/api/v1/profiles/{imported['id']}/activate", 'POST')
    stored = json.loads((folder / 'settings.json').read_text())
    require(not stored['directFallback'] and not stored['autoSwitch'], 'policy transferred across profiles')
    no_direct(mixed)
    print('PASS strict / direct-only / backup-only / backup-before-direct / profile reset')


def wait_disconnected(sock):
    sock.settimeout(2)
    try:
        while True:
            data = sock.recv(4096)
            if not data:
                return True
    except OSError:
        return True


def open_tunnel(mixed, listener, user):
    client = socket.create_connection((HOST, mixed), timeout=5)
    client.sendall(b'CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n')
    peer = listener.accept()[0]
    peer.settimeout(5)
    header = b'\x00' + user.bytes + bytes([0, 1, 1, 187, 2, 15]) + b'example.invalid'
    require(exact(peer, len(header)) == header, 'VLESS outbound mismatch')
    expected = b'HTTP/1.1 200 Connection Established\r\n\r\n'
    require(exact(client, len(expected)) == expected, 'CONNECT failed')
    return client, peer


def check_hot_switch_and_connections(control, mixed, listener, backup, user, backup_user, folder):
    status = call(control, '/api/v1/status')
    pid = status['workerPid']
    for key in ('uploadTotal', 'downloadTotal', 'uploadSpeed', 'downloadSpeed',
                'activeConnections', 'shards', 'poolSize'):
        require(key in status, f'status missing {key}')
    require(status['shards'] >= 1, 'shards not reported')
    require(status['poolSize'] == 2, f"pool not loaded: {status['poolSize']}")
    require(status['selectedNode'] == NODE, 'wrong initial selection')

    # Keep one live connection open across a hot switch; it must not be interrupted.
    client, peer = open_tunnel(mixed, listener, user)
    try:
        switched = call(control, '/api/v1/nodes/select', 'POST', {'name': 'Backup'})
        require(switched['workerPid'] == pid, 'hot switch restarted worker')
        require(switched['selectedNode'] == 'Backup', 'hot switch did not update selection')
        require(call(control, '/api/v1/clash/proxies')['proxies']['GLOBAL']['now'] == 'Backup',
                'GLOBAL selector not updated')
        stored = json.loads((folder / 'profiles.json').read_text())
        active = next(p for p in stored if p['id'] == switched['activeProfileId'])
        require(active['selectedNode'] == 'Backup', 'hot switch not persisted')
        logs = call(control, '/api/v1/logs?level=info&limit=200')
        require(any(e['message'] == '热切换节点: Backup' for e in logs['entries']),
                'hot switch log missing')
        # The pre-existing connection continues on its original node.
        held = os.urandom(8192)
        client.sendall(held)
        require(exact(peer, len(held)) == held, 'hot switch broke existing upload')
        peer.sendall(b'\x00\x00' + held[::-1])
        require(exact(client, len(held)) == held[::-1], 'hot switch broke existing download')
        # New connections now use the hot-switched node.
        exchange(backup, mixed, backup_user, True)

        back = call(control, '/api/v1/nodes/select', 'POST', {'name': NODE})
        require(back['workerPid'] == pid, 'hot switch back restarted worker')
        require(back['selectedNode'] == NODE, 'hot switch back did not update selection')
        require(call(control, '/api/v1/clash/proxies')['proxies']['GLOBAL']['now'] == NODE,
                'GLOBAL selector not restored')

        status = call(control, '/api/v1/status')
        base_up, base_down = status['uploadTotal'], status['downloadTotal']
        payload = os.urandom(65537)
        client.sendall(payload)
        require(exact(peer, len(payload)) == payload, 'upload mismatch')
        # The VLESS response header was already consumed by the first transfer.
        peer.sendall(payload[::-1])
        require(exact(client, len(payload)) == payload[::-1], 'download mismatch')
        time.sleep(.2)
        status = call(control, '/api/v1/status')
        require(status['uploadTotal'] >= base_up + len(payload), 'uploadTotal not tracked')
        require(status['downloadTotal'] >= base_down + len(payload), 'downloadTotal not tracked')
        require(status['uploadSpeed'] > 0 and status['downloadSpeed'] > 0, 'speed not computed')
        require(status['activeConnections'] >= 1, 'activeConnections not reported')
        snapshot = call(control, '/api/v1/connections')
        require(snapshot['activeCount'] >= 1, 'connections snapshot empty')
        entry = next(c for c in snapshot['connections'] if c['target'].startswith('example.invalid'))
        for key in ('id', 'network', 'source', 'target', 'outbound', 'rule',
                    'upload', 'download', 'startedAtMs'):
            require(key in entry, f'connection entry missing {key}')
        require(entry['outbound'] == NODE, 'wrong tracked outbound')
        require(entry['upload'] >= len(payload), 'per-connection upload not counted')
        closed = call(control, f"/api/v1/connections/{entry['id']}", 'DELETE')
        require(closed['closed'] is True, 'connection not closed')
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if call(control, '/api/v1/connections')['activeCount'] == 0:
                break
            time.sleep(.05)
        require(call(control, '/api/v1/connections')['activeCount'] == 0,
                'closed connection still active')
        require(wait_disconnected(client), 'client socket not closed')
    finally:
        peer.close()
        client.close()

    # Close-all path with a fresh connection.
    client, peer = open_tunnel(mixed, listener, user)
    try:
        require(call(control, '/api/v1/connections')['activeCount'] >= 1,
                'second connection not tracked')
        closed = call(control, '/api/v1/connections', 'DELETE')
        require(closed['closed'] >= 1, 'close-all did not close')
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if call(control, '/api/v1/connections')['activeCount'] == 0:
                break
            time.sleep(.05)
        require(call(control, '/api/v1/connections')['activeCount'] == 0,
                'close-all left connections active')
        require(wait_disconnected(client), 'close-all client socket open')
    finally:
        peer.close()
        client.close()
    print('PASS pool: shards/pool status, zero-restart hot switch + persistence/log, '
          'existing connection preserved, live speeds, connection snapshot/close/close-all')


def check_rules_and_rulesets(control, mixed):
    status = call(control, '/api/v1/status')
    pid = status['workerPid']
    require(pid > 0, 'worker not running for rules check')
    source = '\n'.join([
        '# end-to-end rule set',
        'DOMAIN-SUFFIX,blocked.invalid',
        'DOMAIN,exact.blocked.invalid',
        'IP-CIDR,192.0.2.0/24,no-resolve',
    ])
    created = call(control, '/api/v1/rulesets', 'POST', {'name': 'blocked', 'source': source})
    require(created['name'] == 'blocked' and created['accepted'] == 3, 'ruleset compile failed')
    listed = call(control, '/api/v1/rulesets')
    require(any(item['name'] == 'blocked' for item in listed['ruleSets']), 'ruleset not listed')

    rules = [
        {'type': 'RULE-SET', 'payload': 'blocked', 'target': 'REJECT'},
        {'type': 'DOMAIN-SUFFIX', 'payload': 'direct.invalid', 'target': 'DIRECT'},
        {'type': 'IP-CIDR', 'payload': '127.0.0.1/32', 'target': 'DIRECT'},
    ]
    saved = call(control, '/api/v1/rules', 'PUT', {'rules': rules, 'mode': 'rule'})
    require(saved['mode'] == 'rule' and saved['ruleCount'] == 3, 'rules not saved')
    call(control, '/api/v1/rules', 'POST', {'rules': rules, 'mode': 'rule'})
    current = call(control, '/api/v1/rules')
    require(current['mode'] == 'rule' and len(current['rules']) == 3, 'rules not reported')
    require(any(item['name'] == 'blocked' for item in current['ruleSets']), 'rules request missing sets')

    switched = call(control, '/api/v1/mode', 'POST', {'mode': 'rule'})
    require(switched['workerPid'] == pid, 'mode switch restarted worker')
    require(switched['mode'] == 'rule' and switched['settings']['mode'] == 'rule', 'mode not applied')
    require(switched['ruleCount'] == 3, 'status ruleCount mismatch')
    logs = call(control, '/api/v1/logs?level=info&limit=200')
    require(any(e['message'] == '切换运行模式: rule' for e in logs['entries']),
            'mode switch log missing')
    call(control, '/api/v1/mode', 'POST', {'mode': 'invalid'}, 400)
    patched = call(control, '/api/v1/settings', 'PATCH', {'mode': 'direct'})
    require(patched['mode'] == 'direct' and patched['rules'] == rules, 'patch mode failed')
    current = call(control, '/api/v1/status')
    require(current['workerPid'] == pid and current['mode'] == 'direct', 'patch mode restarted worker')
    patched = call(control, '/api/v1/settings', 'PATCH', {'mode': 'rule'})
    require(patched['mode'] == 'rule', 'patch mode restore failed')
    current = call(control, '/api/v1/status')
    require(current['workerPid'] == pid and current['mode'] == 'rule', 'patch mode restart')

    with socket.create_connection((HOST, mixed), timeout=4) as client:
        client.sendall(b'CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n\r\n')
        response = b''
        while b'\r\n\r\n' not in response:
            chunk = client.recv(1024)
            if not chunk:
                break
            response += chunk
        require(response.startswith(b'HTTP/1.1 403 '), f'expected 403 rejection, got {response[:40]!r}')

    with socket.socket() as target:
        target.bind((HOST, 0))
        target.listen()
        target.settimeout(4)
        dest = target.getsockname()[1]
        with socket.create_connection((HOST, mixed), timeout=4) as client:
            client.sendall(f'CONNECT {HOST}:{dest} HTTP/1.1\r\nHost: {HOST}:{dest}\r\n\r\n'.encode())
            with target.accept()[0] as peer:
                peer.settimeout(4)
                success = b'HTTP/1.1 200 Connection Established\r\n\r\n'
                require(exact(client, len(success)) == success, 'direct rule failed')
                client.sendall(b'ping')
                require(exact(peer, 4) == b'ping', 'direct upstream mismatch')
                peer.sendall(b'pong')
                require(exact(client, 4) == b'pong', 'direct downstream mismatch')

    hit = call(control, '/api/v1/rules/match', 'POST', {'query': 'blocked.invalid:443'})
    require(hit['matched'] is True and hit['mode'] == 'rule', 'offline match failed')
    require(hit['ruleIndex'] == 0 and hit['rule'] == 'RULE-SET,blocked', 'wrong rule hit')
    require(hit['target'] == 'REJECT' and hit['targetKind'] == 'reject', 'wrong reject target')
    hit = call(control, '/api/v1/rules/match', 'POST', {'query': 'x.direct.invalid'})
    require(hit['matched'] is True and hit['ruleIndex'] == 1, 'direct rule not matched')
    require(hit['target'] == 'DIRECT' and hit['targetKind'] == 'direct', 'wrong direct target')
    hit = call(control, '/api/v1/rules/match', 'POST', {'query': f'{HOST}:{dest}', 'network': 'tcp'})
    require(hit['matched'] is True and hit['ruleIndex'] == 2, 'ip rule not matched')
    require(hit['targetKind'] == 'direct', 'wrong ip target kind')
    miss = call(control, '/api/v1/rules/match', 'POST', {'query': 'other.invalid:443'})
    require(miss['matched'] is False and miss['targetKind'] == 'default', 'default match wrong')

    call(control, '/api/v1/rulesets/blocked', 'DELETE', expected=409)
    cleared = call(control, '/api/v1/settings', 'PATCH', {'rules': []})
    require(cleared['rules'] == [], 'rules not cleared')
    current = call(control, '/api/v1/status')
    require(current['workerPid'] == pid and current['ruleCount'] == 0,
            'patch rules restarted worker')
    back = call(control, '/api/v1/settings', 'PATCH', {'mode': 'global'})
    require(back['mode'] == 'global', 'mode not restored')
    require(call(control, '/api/v1/settings')['mode'] == 'global', 'mode not persisted')
    current = call(control, '/api/v1/status')
    require(current['workerPid'] == pid and current['mode'] == 'global',
            'mode switch back restarted worker')
    removed = call(control, '/api/v1/rulesets/blocked', 'DELETE')
    require(removed['deleted'] == 'blocked', 'ruleset not deleted')
    listed = call(control, '/api/v1/rulesets')
    require(all(item['name'] != 'blocked' for item in listed['ruleSets']), 'ruleset still listed')
    print('PASS rules: .rrs compile, zero-restart mode switching, REJECT/DIRECT split, offline match, 409 reference guard')


def exchange(listener, port, user, http):
    with socket.create_connection((HOST, port), timeout=5) as client:
        if http:
            client.sendall(b'CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n')
        else:
            client.sendall(bytes([5, 1, 0]))
            require(exact(client, 2) == bytes([5, 0]), 'SOCKS greeting')
            client.sendall(bytes([5, 1, 0, 3, 15]) + b'example.invalid\x01\xbb')
        with listener.accept()[0] as peer:
            peer.settimeout(5)
            header = b'\x00' + user.bytes + bytes([0, 1, 1, 187, 2, 15]) + b'example.invalid'
            require(exact(peer, len(header)) == header, 'VLESS outbound mismatch')
            if http:
                expected = b'HTTP/1.1 200 Connection Established\r\n\r\n'
                require(exact(client, len(expected)) == expected, 'CONNECT failed')
            else:
                require(exact(client, 10)[:2] == bytes([5, 0]), 'SOCKS failed')
            data = os.urandom(65537)
            client.sendall(data)
            require(exact(peer, len(data)) == data, 'upload mismatch')
            peer.sendall(b'\x00\x00' + data[::-1])
            require(exact(client, len(data)) == data[::-1], 'download mismatch')


def dns_query_packet(name, qtype=1):
    packet = bytearray([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
    for label in name.split('.'):
        raw = label.encode()
        packet.append(len(raw))
        packet.extend(raw)
    packet.append(0)
    packet.extend(struct.pack('!HH', qtype, 1))
    return bytes(packet)


def dns_udp_query(port, name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.sendto(dns_query_packet(name), (HOST, port))
        data, _ = sock.recvfrom(4096)
    require(len(data) > 12 and data[:2] == b'\x12\x34', f'bad DNS response for {name}')
    require((data[3] & 0x0f) == 0, f'DNS rcode error for {name}')
    require(struct.unpack('!H', data[6:8])[0] >= 1, f'no DNS answer for {name}')
    return socket.inet_ntoa(data[-4:])


def worker_listeners(pid):
    lsof = shutil.which('lsof')
    if not lsof:
        return None
    out = subprocess.run([lsof, '-nP', '-a', '-p', str(pid), '-iTCP', '-sTCP:LISTEN', '-Fn'],
                         check=False, capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return [line[1:] for line in out.stdout.splitlines() if line.startswith('n')]


def check_network_stack(control, mixed, ipc, clash, dns_port):
    # 1. Real privileged TUN service status + platform install plan (dry-run env).
    service = call(control, '/api/v1/tun/service')
    # Linux has no TUN helper or system proxy: both must be refused, not faked.
    desktop = sys.platform in ('darwin', 'win32')
    require(service.get('supported') is desktop, 'wrong TUN support flag')
    if desktop:
        require(service.get('platform') in ('macos', 'windows'), 'wrong TUN platform')
        plan = service.get('installPlan')
        require(isinstance(plan, dict) and plan.get('title') and plan.get('commands'),
                'missing TUN install plan')
        require(plan.get('uninstallCommands'), 'missing TUN uninstall plan')
        require(service.get('socketPath') in ('/var/run/lumi-tun.sock', 'LumiTunService'),
                'unexpected TUN socket path')
        plan2 = call(control, '/api/v1/tun/service/plan', 'POST', {})
        require(plan2.get('commands') == plan.get('commands'), 'tun plan endpoint mismatch')

    # 2. allowLan keeps IPC/API loopback-only while mixed listens on all interfaces.
    # Settings the running core does not read, and routing, keep its connections.
    pid = call(control, '/api/v1/status')['workerPid']
    kept = call(control, '/api/v1/settings')
    call(control, '/api/v1/settings', 'PATCH', {
        'delayTestUrl': 'https://example.com/generate_204', 'delayTestTimeout': 4000,
        'logLevel': 'warn', 'mode': 'direct', 'dns': {'directServer': '192.0.2.53:53'}})
    now = call(control, '/api/v1/status')
    require(now['workerPid'] == pid and now['mode'] == 'direct', 'saving preferences restarted worker')
    call(control, '/api/v1/settings', 'PATCH', {key: kept[key] for key in
         ('delayTestUrl', 'delayTestTimeout', 'logLevel', 'mode', 'dns') if key in kept})
    call(control, '/api/v1/settings', 'PATCH', {'allowLan': True})
    require(call(control, '/api/v1/status')['workerPid'] != pid, 'allowLan did not restart worker')
    status = call(control, '/api/v1/status')
    require(status.get('allowLan') is True, 'allowLan not active')
    configs = call(control, '/api/v1/configs')
    require(configs.get('allowLan') is True, 'configs allowLan missing')
    require(call(control, '/api/v1/settings').get('allowLan') is True, 'allowLan not persisted')
    listeners = worker_listeners(status['workerPid'])
    if listeners is not None:
        for port in (ipc, clash):
            require(any(addr.rsplit(':', 1)[0] == HOST and addr.endswith(f':{port}')
                        for addr in listeners), f'control port {port} not loopback-only: {listeners}')
        require(any(addr.rsplit(':', 1)[0] in ('*', '0.0.0.0') and addr.endswith(f':{mixed}')
                    for addr in listeners), f'mixed not LAN-bound: {listeners}')

    # 3. System proxy apply/revert through dry-run state machine.
    if desktop:
        pid = call(control, '/api/v1/status')['workerPid']
        patched = call(control, '/api/v1/settings', 'PATCH', {'systemProxy': True})
        require(patched.get('systemProxy') is True, 'systemProxy not saved')
        status = call(control, '/api/v1/status')
        require(status.get('systemProxyActive') is True, 'system proxy not active')
        require(status['workerPid'] == pid, 'system proxy restarted worker')
        call(control, '/api/v1/settings', 'PATCH', {'systemProxy': False})
    else:
        call(control, '/api/v1/settings', 'PATCH', {'systemProxy': True}, 400)
    status = call(control, '/api/v1/status')
    require(status.get('systemProxyActive') is False, 'system proxy not restored')

    # 4. TUN requires FakeIP: explicit tunMode=true + fakeIp=false is rejected.
    call(control, '/api/v1/settings', 'PATCH', {'tunMode': True, 'fakeIp': False}, 400)
    require(call(control, '/api/v1/status').get('tunActive') is False,
            'tun became active after rejected patch')

    # 5. Enable TUN + FakeIP + DNS hosts; query the real UDP DNS listener.
    dns_cfg = {'override': True, 'fakeIpRange': '198.18.0.0/15',
               'hosts': ['local.invalid=192.0.2.10']}
    call(control, '/api/v1/settings', 'PATCH',
         {'tunMode': desktop, 'fakeIp': True, 'dns': dns_cfg})
    status = call(control, '/api/v1/status')
    require(status.get('tunActive') is desktop, 'wrong tun state')
    require(status.get('fakeIp') is True, 'fakeIp not active')
    if desktop:
        require(status.get('tunService', {}).get('running') is True, 'tun helper not running')
    require(status.get('dnsListen') == f'{HOST}:{dns_port}',
            f"unexpected dnsListen {status.get('dnsListen')}")
    local = dns_udp_query(dns_port, 'local.invalid')
    require(local == '192.0.2.10', f'hosts DNS mismatch: {local}')
    fake = dns_udp_query(dns_port, 'fake-check.invalid')
    octets = [int(part) for part in fake.split('.')]
    require(octets[0] == 198 and octets[1] in (18, 19), f'unexpected FakeIP: {fake}')

    # 6. Auto-fill fakeIp when only tunMode is patched, then fully restore.
    call(control, '/api/v1/settings', 'PATCH', {'tunMode': False, 'fakeIp': False,
                                                 'dns': {'override': False}})
    status = call(control, '/api/v1/status')
    require(status.get('tunActive') is False, 'tun still active')
    require(status.get('fakeIp') is False, 'fakeIp still active')
    require(status.get('dnsListen') is None, 'dns listener still active')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((HOST, dns_port))
    if desktop:
        call(control, '/api/v1/settings', 'PATCH', {'tunMode': True})
        auto = call(control, '/api/v1/status')
        require(auto.get('fakeIp') is True and auto.get('tunActive') is True,
                'tunMode patch did not auto-enable fakeIp')
    else:
        call(control, '/api/v1/settings', 'PATCH', {'tunMode': True}, 400)
        require(call(control, '/api/v1/status').get('tunActive') is False,
                'unsupported tun became active')
    call(control, '/api/v1/settings', 'PATCH', {'tunMode': False, 'fakeIp': False})
    call(control, '/api/v1/settings', 'PATCH', {'allowLan': False})
    final = call(control, '/api/v1/status')
    require(final.get('allowLan') is False, 'allowLan not cleared')
    require(final.get('tunActive') is False, 'tun not cleared')
    listeners = worker_listeners(final['workerPid'])
    if listeners is not None:
        require(any(addr.rsplit(':', 1)[0] == HOST and addr.endswith(f':{mixed}')
                    for addr in listeners), f'mixed not loopback-restored: {listeners}')
    print('PASS network stack: tun helper plan, allowLan LAN bind, system proxy dry-run, '
          'TUN+FakeIP invariant, real DNS hosts + FakeIP, clean restore')



def check_tailscale(control):
    disabled_msg = '内置 Tailscale 小核就绪，开启后可直接与 VPN 规则分流共存（无需官方客户端）'
    status = call(control, '/api/v1/tailscale/status')
    require(status['enabled'] is False and status['embedded'] is True and status['installed'] is True
            and status['available'] is True and status['running'] is False
            and status['backendState'] == 'Stopped' and status['message'] == disabled_msg,
            'embedded Tailscale disabled status mismatch')
    call(control, '/api/v1/tailscale/config', 'PATCH', {'hostname': '-bad'}, 400)
    call(control, '/api/v1/tailscale/config', 'PATCH', {'controlUrl': 'ftp://bad.example'}, 400)
    call(control, '/api/v1/tailscale/config', 'PATCH', {'unknown': True}, 400)
    call(control, '/api/v1/tailscale/ping', 'POST', {'target': ''}, 400)
    call(control, '/api/v1/tailscale/config', 'PATCH', {'exitNode': 'bad value'}, 400)

    running = call(control, '/api/v1/tailscale/config', 'PATCH', {'enabled': True})
    socks = running.get('socksAddr', '')
    require(running['enabled'] is True and running['embedded'] is True and running['running'] is True
            and running['backendState'] == 'Running' and running['loggedIn'] is True
            and socks.startswith(HOST + ':') and running.get('magicDnsSuffix') == 'dry-run.ts.net'
            and '100.64.0.1' in running.get('tailscaleIPs', []), 'embedded Tailscale dry-run start failed')
    host = call(control, '/api/v1/status')
    require(host.get('tailscaleEmbedded') is True and host.get('tailscaleSocksAddr') == socks
            and host.get('coreState') == 'running', 'daemon status missing embedded Tailscale fields')

    ts_rule = call(control, '/api/v1/rules/match', 'POST', {'query': '100.64.0.2'})
    require(ts_rule.get('target') == 'TAILSCALE' and ts_rule.get('matched') is True,
            'tailnet IPv4 split rule not highest priority')
    ts_name = call(control, '/api/v1/rules/match', 'POST', {'query': 'peer.tail.ts.net'})
    require(ts_name.get('target') == 'TAILSCALE', 'ts.net split rule missing')
    pinged = call(control, '/api/v1/tailscale/ping', 'POST', {'target': '100.64.0.1'})
    require(pinged.get('ok') is True and pinged.get('ip') == '100.64.0.1'
            and pinged.get('latencyMs', 0) > 0 and pinged.get('direct') is True
            and isinstance(pinged.get('path'), str), 'embedded Tailscale ping failed')
    logged_in = call(control, '/api/v1/tailscale/login', 'POST', {})
    require(logged_in.get('loggedIn') is True and logged_in.get('running') is True,
            'embedded Tailscale login failed')
    updated = call(control, '/api/v1/tailscale/config', 'PATCH',
                   {'acceptRoutes': False, 'hostname': 'lumi-check', 'exitNode': '100.64.0.9'})
    require(updated.get('hostname') == 'lumi-check' and updated.get('acceptRoutes') is False
            and updated.get('exitNode') == '100.64.0.9', 'embedded Tailscale prefs update failed')
    logged_out = call(control, '/api/v1/tailscale/logout', 'POST', {})
    require(logged_out.get('ok') is True and logged_out['status']['loggedIn'] is False,
            'embedded Tailscale logout failed')

    stopped = call(control, '/api/v1/tailscale/config', 'PATCH', {'enabled': False})
    require(stopped['enabled'] is False and stopped['running'] is False
            and stopped['backendState'] == 'Stopped' and stopped['message'] == disabled_msg,
            'embedded Tailscale stop failed')
    after = call(control, '/api/v1/status')
    require(after.get('tailscaleEmbedded') is True and after.get('tailscaleSocksAddr') is None
            and after.get('coreState') == 'running', 'daemon status not refreshed after Tailscale stop')
    plain = call(control, '/api/v1/rules/match', 'POST', {'query': '100.64.0.2'})
    require(plain.get('target') != 'TAILSCALE', 'Tailscale split rule leaked after stop')
    print('PASS embedded Tailscale: disabled status, dry-run toggle, SOCKS collision, high-priority split rules, ping, prefs, logout, port/rule cleanup')


def check_runtime_logs(control, mixed, listener, user, pid):
    def page(after=0):
        return call(control, f'/api/v1/logs?after={after}&limit=2000&tail=1')

    def until(after, predicate):
        deadline = time.monotonic() + 3
        while True:
            snapshot = page(after)
            if predicate(snapshot['entries']):
                return snapshot
            require(time.monotonic() < deadline, 'missing real worker log events')
            time.sleep(.03)

    info = until(0, lambda entries: any('example.invalid:443' in e['message'] and NODE in e['message']
                                       and e['level'] == 'info' for e in entries))
    require(info['captureLevel'] == 'info', 'wrong default capture level')
    require(not any(e['level'] in ('debug', 'trace') for e in info['entries']), 'verbose logs enabled by default')
    call(control, '/api/v1/settings', 'PATCH', {'logLevel': 'bogus'}, 400)
    client, peer = open_tunnel(mixed, listener, user)
    try:
        for level in ('debug', 'trace'):
            call(control, '/api/v1/settings', 'PATCH', {'logLevel': level})
            before = page()
            require(before['captureLevel'] == level, 'wrong capture level')
            exchange(listener, mixed, user, False)
            snapshot = until(before['lastId'], lambda entries: any(e['level'] == level for e in entries))
            require(all(e['id'] > before['lastId'] for e in snapshot['entries']), 'duplicate incremental log')
            require(str(user) not in json.dumps(snapshot), 'credential appeared in logs')
        call(control, '/api/v1/settings', 'PATCH', {'logLevel': 'info'})
        require(call(control, '/api/v1/status')['workerPid'] == pid, 'changing log level restarted Rill')
        client.sendall(b'up')
        require(exact(peer, 2) == b'up', 'log level change interrupted upload')
        peer.sendall(bytes([0, 0]) + b'ok')
        require(exact(client, 2) == b'ok', 'log level change interrupted download')
    finally:
        client.close()
        peer.close()
    print('PASS real route logs, incremental DEBUG/TRACE, live level changes without reconnect')


def check(args, folder):
    user = uuid.uuid4()
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(6)]
        for sock in sockets:
            sock.bind((HOST, 0))
        server, control, ipc, clash, mixed, dns_port = [s.getsockname()[1] for s in sockets]
        listener = sockets[0]
        listener.listen()
        listener.settimeout(5)
        profile = {'id': 'local', 'name': 'Local test', 'kind': 'local', 'format': 'Clash', 'nodes': 1,
                   'rawConfig': json.dumps({'proxies': [{'name': NODE, 'type': 'vless', 'server': HOST,
                                                         'port': server, 'uuid': str(user), 'tls': False, 'network': 'tcp'}]})}
        backup = stack.enter_context(socket.socket())
        backup.bind((HOST, 0))
        backup.listen()
        backup.settimeout(5)
        backup_user = uuid.uuid4()
        raw = json.loads(profile['rawConfig'])
        raw['proxies'].append(dict(raw['proxies'][0], name='Backup', port=backup.getsockname()[1], uuid=str(backup_user)))
        profile.update(rawConfig=json.dumps(raw), nodes=2)
        settings = {'mode': 'global', 'mixedPort': mixed, 'apiPort': clash, 'activeProfileId': 'local',
                    'systemProxy': False, 'systemProxyGuard': False, 'tunMode': False, 'allowLan': False}
        for name, obj in [('settings', settings), ('profiles', [profile])]:
            (folder / (name + '.json')).write_text(json.dumps(obj), encoding='utf-8')
        env = {k: v for k, v in os.environ.items() if not k.startswith(('LUMI_RILL_', 'RILL_'))}
        env.update(LUMI_RILL_DNS_LISTEN=f'{HOST}:{dns_port}', LUMI_RILL_BIN=str(args.rill.resolve()), LUMI_RILL_NODE=NODE, NO_PROXY=HOST, no_proxy=HOST, LUMI_SYSPROXY_DRY_RUN='1', LUMI_TUN_DRY_RUN='1', LUMI_TAILSCALE_DRY_RUN='1')
        if args.module_dir:
            env['LUMI_RILL_MODULE_DIR'] = str(args.module_dir.resolve())
        for sock in sockets[1:]:
            sock.close()
        daemon = subprocess.Popen([args.daemon.resolve(), 'daemon', '--data-dir', folder,
                                   '--listen', f'{HOST}:{control}', '--ipc', f'{HOST}:{ipc}'], env=env,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 12
            while True:
                require(daemon.poll() is None, 'Lumi exited before ready')
                try:
                    status = call(control, '/api/v1/status')
                    if status['coreState'] == 'running':
                        break
                    if status['coreState'] == 'error':
                        raise RuntimeError('synthetic boot failed: ' + status.get('lastError', '')[:150])
                except ConnectionRefusedError:
                    pass
                require(time.monotonic() < deadline, 'startup timeout')
                time.sleep(.08)
            require(status['engine'] == status['settings']['engine'] == 'rill', 'wrong engine')
            pid = status['workerPid']
            require(call(ipc, '/internal/health')['pid'] == pid, 'health mismatch')
            require(call(control, '/api/v1/settings')['engine'] == 'rill', 'settings engine mismatch')
            proxies = call(control, '/api/v1/clash/proxies')['proxies']
            require(proxies['GLOBAL']['now'] == NODE and proxies[NODE]['type'] == 'VLESS', 'selector mismatch')
            call(control, '/api/v1/settings', 'PATCH', {'mode': 'invalid'}, 400)
            require(call(control, '/api/v1/settings')['mode'] == 'global', 'unsupported settings persisted')
            exchange(listener, mixed, user, False)
            exchange(listener, mixed, user, True)
            check_runtime_logs(control, mixed, listener, user, pid)
            with socket.socket() as exit_server:
                exit_server.bind((HOST, 0))
                exit_server.listen()
                exit_server.settimeout(3)
                route = {'port': exit_server.getsockname()[1], 'rules': ['example.org', '192.0.2.0/24']}
                call(control, '/api/v1/settings', 'PATCH', {'exitRoute': dict(route, port=mixed)}, 400)
                patch = lambda routes, code=200: call(control, '/api/v1/settings', 'PATCH', {'exitRoute': routes}, code)
                patch([{'node':'missing','rules':['example.invalid']}], 400)
                patch([route,dict(route,port=control)], 400)
                patch([{'node':'DIRECT','rules':['example.invalid']}], 400)
                require(call(control,'/api/v1/status')['workerPid']==pid,'invalid rule restarted worker')
                node_route={'node':'Backup','rules':['example.invalid']}
                overlap=dict(route,rules=['example.invalid'])
                patch([node_route,overlap,dict(node_route,rules=['test.invalid'])])
                exchange(backup, mixed, backup_user, True)
                require(call(control,'/api/v1/clash/proxies')['lastTcpExit']=='Backup','wrong priority')
                require(not select.select([listener,exit_server],[],[],0)[0],'non-selected outbound opened')
                call(control,'/api/v1/core/restart','POST')
                exchange(backup, mixed, backup_user, False)
                patch([route,node_route])
                exchange(backup, mixed, backup_user, False)
                print('PASS ordered named routes: first match, exact VLESS credentials, TCP return, restart')
                patch(route)
                exchange(listener, mixed, user, False)
                require(not select.select([exit_server], [], [], 0)[0], 'ordinary target hit exit')
                with socket.create_connection((HOST, mixed), 3) as c:
                    c.sendall(b'CONNECT a.example.org:443 HTTP/1.1\r\nHost: a.example.org:443\r\n\r\n')
                    with exit_server.accept()[0] as upstream:
                        upstream.settimeout(3)
                        require(exact(upstream,3)==bytes([5,1,0]),'exit greeting')
                        upstream.sendall(bytes([5,0]))
                        req=bytes([5,1,0,3,13])+b'a.example.org'+bytes([1,187])
                        require(exact(upstream,len(req))==req,'exit target changed')
                        upstream.sendall(bytes([5,0,0,1,127,0,0,1,0,80]))
                        require(b'200' in c.recv(1024),'CONNECT not confirmed')
                        c.sendall(b'routed')
                        require(exact(upstream,6)==b'routed','exit upstream')
                        upstream.sendall(b'return')
                        require(exact(c,6)==b'return','exit downstream')
                require(call(control,'/api/v1/clash/proxies')['lastTcpExit']=='TAILSCALE','exit telemetry')
            with socket.create_connection((HOST,mixed),3) as c:
                c.sendall(b'CONNECT a.example.org:443 HTTP/1.1\r\nHost: a.example.org:443\r\n\r\n')
                require(b'200' not in c.recv(1024),'missing exit accepted')
            require(not select.select([listener,backup],[],[],0.1)[0],'exit failure escaped to another proxy')
            call(control, '/api/v1/settings', 'PATCH', {'exitRoute': None})
            print('PASS split TCP: rule hit, miss, return bytes, exit outage, no alternate proxy')
            require(status.get('supervisor') == 'lumi-rust', 'not a Rust supervisor')
            public = call(control, '/api/v1/profiles')
            require(str(user) not in str(public) and public['profiles'][0]['id'] == 'local', 'profile leak')
            call(control, '/api/v1/settings', 'PATCH', {'mixedPort': server}, 400)
            require(call(control, '/api/v1/settings')['mixedPort'] == mixed, 'port rollback')
            check_network_stack(control, mixed, ipc, clash, dns_port)
            imported = call(control, '/api/v1/profiles/import-file', 'POST', {
                'dataBase64': base64.b64encode(profile['rawConfig'].encode()).decode(), 'name': 'Second', 'activate': True})
            require(imported['id'] == call(control, '/api/v1/status')['activeProfileId'], 'activation failed')
            require(json.loads((folder / 'settings.json').read_text())['activeProfileId'] == imported['id'], 'settings not persisted')
            call(control, '/api/v1/profiles/local/activate', 'POST')
            exchange(listener, mixed, user, True)
            pid = call(control, '/api/v1/status')['workerPid']
            restarted = call(control, '/api/v1/core/restart', 'POST')
            require(restarted['workerPid'] != pid and restarted['coreState'] == 'running', 'restart failed')
            exchange(listener, mixed, user, True)
            call(control, '/api/v1/settings', 'PATCH', {'autoSwitch': True, 'backupNode': 'Backup', 'directFallback': True})
            exchange(listener, mixed, user, True)
            require(call(control, '/api/v1/clash/proxies')['lastTcpExit'] == NODE, 'healthy primary not used')
            call(control, '/api/v1/settings', 'PATCH', {'autoSwitch': False, 'directFallback': False, 'backupNode': ''})
            check_hot_switch_and_connections(control, mixed, listener, backup, user, backup_user, folder)
            check_rules_and_rulesets(control, mixed)
            check_tailscale(control)
            listener.close()
            no_direct(mixed)
            check_policy(control, mixed, backup, backup_user, folder, imported)
            require(call(control, '/api/v1/core/stop', 'POST')['coreState'] == 'stopped', 'stop failed')
            for port in (mixed, ipc, clash, dns_port):
                with socket.socket() as sock:
                    sock.settimeout(1)
                    require(sock.connect_ex((HOST, port)) != 0, 'worker port still open')
            call(control, '/api/v1/connections', 'DELETE', expected=409)
            call(control, '/api/v1/connections/1', 'DELETE', expected=409)
            call(control, '/api/v1/nodes/delay', 'POST', {}, expected=409)
            call(control, '/api/v1/nodes/delays', 'POST', {}, expected=409)
            stopped_conns = call(control, '/api/v1/connections')
            require(stopped_conns['activeCount'] == 0 and stopped_conns['connections'] == [],
                    'stopped connections not empty')
            print('PASS stopped core: connection and batch delay endpoints report 409/empty')
            print('Rust', 'PASS Lumi supervisor: config, health/PID, selector, settings rejection, Mixed SOCKS + CONNECT, VLESS payloads, settings rollback, restart, port release')
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
                    raise
            daemon.stderr.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rust', action='store_true')
    parser.add_argument('--daemon', type=Path, required=True)
    parser.add_argument('--rill', type=Path, default=Path('target/debug/rill'))
    parser.add_argument('--module-dir', type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
        check(options, Path(directory))
