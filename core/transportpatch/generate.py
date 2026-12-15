#!/usr/bin/env python3
"""Generate the Lumi desktop Go overlay from core/, using only cached inputs."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MODULE = 'github.com/sagernet/tailscale'
VERSION = 'v1.102.1-sing-box-1.14-mod.5.0.20261019070639-79c1732442a9'
SUM = 'h1:Phb4IDqGdP2Wg8VDComdDy2uMg1ZN3gs0kpJHp6C8O8='
MAGIC = Path('wgengine/magicsock')


def module_files(root):
    # go list reports the recorded checksum. Also verify the extracted tree
    # using Go's dirhash.Hash1 before using it as a local replacement.
    files = {p.relative_to(root).as_posix(): p for p in root.rglob('*') if p.is_file()}
    digest = hashlib.sha256()
    for name, path in sorted(files.items()):
        if path.is_symlink():
            raise ValueError(f'unexpected symlink: {name}')
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f'{sha}  {MODULE}@{VERSION}/{name}\n'.encode())
    if 'h1:' + base64.b64encode(digest.digest()).decode() != SUM:
        raise ValueError(f'unexpected cached sources for {MODULE}@{VERSION}')
    return files


def go(*args):
    env = dict(os.environ, GOPROXY='off', GONOPROXY='none', GOWORK='off',
               GOFLAGS='', GOTOOLCHAIN='local', GOSUMDB='off')
    return subprocess.check_output(['go', *args], env=env, encoding='utf-8').strip()


def dependency():
    info = json.loads(go('list', '-mod=readonly', '-m', '-json', MODULE))
    if (info.get('Path') != MODULE or info.get('Version') != VERSION or
            info.get('Sum') != SUM or 'Replace' in info or not info.get('Dir')):
        raise ValueError(f'expected cached, unreplaced {MODULE}@{VERSION}')
    return Path(info['Dir'])


def once(source, before, after):
    if source.count(before) != 1:
        raise ValueError(f'expected one patch anchor: {before!r}')
    return source.replace(before, after)


def patch_endpoint(source):
    source = once(source, 'type endpoint struct {', 'type endpoint struct {\n\tlumiExit bool // immutable')
    source = once(source, 'type addrQuality struct {', 'type addrQuality struct {\n\tlumiServer key.NodePublic')
    # A regular heartbeat pong has no allocation identity. Only refresh the
    # current relay path, never promote an old VNI after switching back to P2P.
    anchor = '\t\tif betterAddr(thisPong, de.bestAddr) || bestUntrusted {'
    source = once(source, anchor, '''\t\tif de.lumiExit && thisPong.vni.IsSet() {
\t\t\tif thisPong.epAddr != de.bestAddr.epAddr { return }
\t\t\tthisPong.lumiServer = de.bestAddr.lumiServer
\t\t\tthisPong.relayServerDisco = de.bestAddr.relayServerDisco
\t\t}
''' + anchor)
    # Keep discovery, timers, locking and the upstream auto path. Share the
    # actual writes (including metrics and bad-endpoint handling) with Lumi.
    source = once(source, '\tde.lastSendAny = now\n\tde.mu.Unlock()\n\n\tif !udpAddr.ap.IsValid()',
                  '''\tde.lastSendAny = now
\thome, trust := de.derpAddr, de.trustBestAddrUntil
\tif de.lumiExit && !lumiHandshakeBatch(buffs, offset) {
\t\tallowed := now.Before(trust) && de.lumiAllowedLocked(udpAddr)
\t\tde.mu.Unlock()
\t\tif !allowed { return errLumiExitBlocked }
\t\treturn de.lumiUDP(udpAddr, buffs, offset)
\t}
\tde.mu.Unlock()

\tif !de.lumiExit && de.c.lumiPolicy != "" && de.c.lumiPolicy != "auto" {
\t\treturn de.lumiSend(udpAddr, home, now.Sub(trust), buffs, offset)
\t}

\tif !udpAddr.ap.IsValid()''')
    source = once(source, '\t\t_, err = de.c.sendUDPBatch(udpAddr, buffs, offset)', '''\t\terr = de.lumiUDP(udpAddr, buffs, offset)
\t}
\tif derpAddr.IsValid() && de.lumiDERP(derpAddr, buffs, offset) {
\t\treturn nil
\t}
\treturn err
}

func (de *endpoint) lumiUDP(udpAddr epAddr, buffs [][]byte, offset int) error {
\t\t_, err := de.c.sendUDPBatch(udpAddr, buffs, offset)''')
    source = once(source, '\t}\n\tif derpAddr.IsValid() {\n\t\tallOk := true', '''\treturn err
}

func (de *endpoint) lumiDERP(derpAddr netip.AddrPort, buffs [][]byte, offset int) bool {
\t\tallOk := true''')
    return once(source, '\t\tif allOk {\n\t\t\treturn nil\n\t\t}\n\t}\n\treturn err', '\treturn allOk')


def patch_derp(source):
    source = once(source, 'type activeDerp struct {', 'type activeDerp struct {\n\tlumiReady bool')
    for state in ('true', 'false'):
        anchor = f'\t\t\tc.health.SetDERPRegionConnectedState(regionID, {state})'
        source = once(source, anchor, f'\t\t\tc.lumiSetReady(regionID, dc, {state})\n' + anchor)
    # Apply the preference after control-health and automatic fallback checks.
    # Match and commit under the same lock as setDERPMap; publish after unlock.
    source = once(source, '\tif preferredDERP != myDerp {', '''\tc.mu.Lock()
\tmyDerp = c.myDerp
\tif !force && c.lumiHome.port != 0 {
\t\tpreferredDERP = c.lumiHomeLocked(report, preferredDERP)
\t}
\tif preferredDERP != myDerp {''')
    source = once(source, '\tif !c.setNearestDERP(preferredDERP) {', '''\twantDERP := c.setNearestDERPLocked(preferredDERP)
\tc.mu.Unlock()
\tif !wantDERP {''')
    return once(source, '''func (c *Conn) setNearestDERP(derpNum int) (wantDERP bool) {
\tc.mu.Lock()
\tdefer c.mu.Unlock()''', '''func (c *Conn) setNearestDERP(derpNum int) (wantDERP bool) {
\tc.mu.Lock()
\tdefer c.mu.Unlock()
\treturn c.setNearestDERPLocked(derpNum)
}

func (c *Conn) setNearestDERPLocked(derpNum int) (wantDERP bool) {''')


def patch_relay(source):
    source = once(source, 'type relayManager struct {', '''type relayManager struct {
\tlumiRelayID tailcfg.StableNodeID
\tlumiAuthorized atomic.Pointer[key.NodePublic]''')
    anchor = '\tr.hasPeerRelayServers.Store(len(r.serversByNodeKey) > 0)'
    source = once(source, anchor, '\tr.lumiPublishRelay()\n' + anchor)
    anchor = '\t\tbyDiscoKeys, ok := r.allocWorkByDiscoKeysByServerNodeKey[v.nodeKey]'
    source = once(source, anchor, '''\t\tif wlb.ep.lumiExit && !r.lumiAllows(v.nodeKey) { continue }
''' + anchor)
    # Don't let an unidentifiable, remote-only CallMeMaybeVia preempt
    # local allocation/handshake work for the same server disco + VNI.
    anchor = '\t// Check for duplicate work by server disco + VNI.'
    source = once(source, anchor, '''\tif newServerEndpoint.wlb.ep.lumiExit && !r.lumiAllows(newServerEndpoint.server.nodeKey) { return }
''' + anchor)
    anchor = '\t\trelayServerDisco: done.work.se.ServerDisco,'
    return once(source, anchor, '\t\tlumiServer: done.work.server.nodeKey,\n' + anchor)


def patch_backend(source):
    # sing-box sets ExitNodeIPSet both at initialization and when applying
    # the configured IP. Use the saved identity even if the IP is reassigned.
    anchor = 'func (b *LocalBackend) EditPrefs(mp *ipn.MaskedPrefs) (ipn.PrefsView, error) {'
    return once(source, anchor, '''func lumiExitPrefs(mp *ipn.MaskedPrefs) *ipn.MaskedPrefs {
\tif id := os.Getenv("LUMI_TS_EXIT_ID"); id != "" && mp.ExitNodeIPSet {
\t\tbound := *mp
\t\tbound.ExitNodeIP = netip.Addr{}
\t\tbound.ExitNodeID = tailcfg.StableNodeID(id)
\t\tbound.ExitNodeIDSet = true
\t\treturn &bound
\t}
\treturn mp
}

''' + anchor + '\n\tmp = lumiExitPrefs(mp)')


def patched_sources(root):
    sources = {name: (root / MAGIC / name).read_text(encoding='utf-8')
               for name in ('endpoint.go', 'magicsock.go', 'derp.go', 'relaymanager.go')}
    sources['local.go'] = patch_backend((root / 'ipn/ipnlocal/local.go').read_text(encoding='utf-8'))
    sources['relaymanager.go'] = patch_relay(sources['relaymanager.go'])
    sources['endpoint.go'] = patch_endpoint(sources['endpoint.go'])
    sources['derp.go'] = patch_derp(sources['derp.go'])
    conn = once(sources['magicsock.go'], 'type Conn struct {', '''type Conn struct {
\tlumiPolicy string
\tlumiHome lumiHomePreference
\tlumiExitID tailcfg.StableNodeID''')
    conn = once(conn, '\t\tnodeID:            n.ID(),', '''\t\tlumiExit: c.lumiExitID != "" && n.StableID() == c.lumiExitID,
\t\tnodeID:            n.ID(),''')
    # UpsertPeer may rotate a relay key without a separate RemovePeer. Do
    # not leave the old authorized key in the run loop's candidate map.
    anchor = '\tif prev, ok := c.peersByID[n.ID()]; ok && prev.Key() != n.Key() {'
    conn = once(conn, anchor, '''\tvar oldRelay key.NodePublic
''' + anchor + '''
\t\tif c.relayManager.lumiRelayID != "" && prev.StableID() == c.relayManager.lumiRelayID {
\t\t\toldRelay = prev.Key()
\t\t}''')
    anchor = '\tif relayClientEnabled {\n\t\tif relayQualifies {'
    conn = once(conn, anchor, '''\tif relayClientEnabled {
\t\tif !oldRelay.IsZero() { c.relayManager.handleRelayServerRemove(oldRelay) }
\t\tif relayQualifies {''')
    conn = once(conn, 'type candidatePeerRelay struct {',
                'type candidatePeerRelay struct {\n\tlumiID tailcfg.StableNodeID')
    for node in ('maybeCandidate', 'p'):
        anchor = f'nodeKey:          {node}.Key(),'
        conn = once(conn, anchor, f'lumiID: {node}.StableID(),\n' + anchor)
    sources['magicsock.go'] = once(conn, '\tc := newConn(opts.logf())', '''\tpolicy, err := lumiPolicyFromEnv()
\tif err != nil {
\t\treturn nil, err
\t}
\tc := newConn(opts.logf())
\tc.lumiPolicy = policy
\tif err := c.lumiBindExit(); err != nil { return nil, err }
\tc.lumiHome = lumiHomeFromEnv(c.logf)''')
    sources['lumi_transport.go'] = (HERE / 'policy.go.in').read_text(encoding='utf-8')
    return sources


def generate(output):
    core = Path.cwd()
    mod = core / 'go.mod'
    manifest = mod.read_text(encoding='utf-8')
    if not manifest.startswith('module nexa-core\n'):
        raise ValueError('run from nexa-core (core/)')
    root = dependency()
    cache = Path(go('env', 'GOMODCACHE')).resolve()
    output = output.resolve()
    if cache == output or cache in output.parents or output.suffix != '.json':
        raise ValueError('choose an overlay .json outside GOMODCACHE')
    worker = core / 'internal/worker/transport_capability.go'
    flags = once(worker.read_text(encoding='utf-8'), 'const transportPatched = false',
                 'const transportPatched = true')
    flags = once(flags, 'const customDERPPatched = false', 'const customDERPPatched = true')
    files = module_files(root)
    sources = patched_sources(root)

    # Go prohibits -overlay keys in GOMODCACHE. Redirect this one module via
    # an overlaid main go.mod, mapping unmodified files back to their originals.
    dest = output.with_name('.' + output.name + '.lumi')
    virtual = dest / 'tailscale'
    try:
        target = './' + Path(os.path.relpath(virtual, core)).as_posix()
    except ValueError:  # different Windows drives
        target = virtual.as_posix()
    manifest += f'\nreplace {MODULE} {VERSION} => {json.dumps(target, ensure_ascii=False)}\n'
    replacements = {str(virtual / name): str(path) for name, path in files.items()}
    # vet and test chdir to package directories. Only directories, not
    # copies, links or junctions to module files, are needed on disk.
    for directory in sorted({(virtual / name).parent for name in files if name.endswith('.go')}):
        if directory.resolve() != directory:
            raise ValueError('refusing redirected output directory')
        directory.mkdir(parents=True, exist_ok=True)
    for name, source in sources.items():
        formatted = subprocess.check_output(['gofmt'], input=source.encode('utf-8'))
        (dest / name).write_bytes(formatted)
        package = Path('ipn/ipnlocal') if name == 'local.go' else MAGIC
        replacements[str(virtual / package / name)] = str(dest / name)
    for path, source in ((mod, manifest), (worker, flags)):
        (dest / path.name).write_bytes(source.encode('utf-8'))
        replacements[str(path)] = str(dest / path.name)
    data = json.dumps({'Replace': replacements}, indent=2, sort_keys=True) + '\n'
    output.write_bytes(data.encode('utf-8'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        generate(args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f'transportpatch: {exc}')


if __name__ == '__main__':
    main()
