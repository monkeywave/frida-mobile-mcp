import { describe, it, expect } from 'vitest';
import { rankCandidates, RoleClassifier, tlsCarriers, TlsProcessTracker } from '../../src/fritap/process-rank.js';
import { parseScanOutput, type ProcessRow } from '../../src/fritap/process-scan.js';
import { libraryFamilyFromModule } from '../../src/fritap/library-family.js';
import { mapsLines, netTables, PEER_V4, PEER_V4_MAPPED, type SocketFixture } from './process-scan-fixture.js';

const PKG = 'com.example.app';
const UID = 10187;
const UIDS = new Map([[PKG, [UID, 1000000 + UID]], ['com.google.android.gms', [10110]], ['com.google.android.gsf', [10110]], ['com.other', [10200]]]);
const CONSCRYPT = '/apex/com.android.conscrypt/lib64/libssl.so';
const row = (pid: number, uid: number, name: string): ProcessRow => ({ pid, uid, name });

function scan(sockets: SocketFixture[], fds: Record<number, number[]>, maps: Record<number, string[]> = {}) {
  return parseScanOutput([
    netTables(sockets),
    ...Object.entries(fds).flatMap(([pid, inodes]) => [`PID ${pid}`, 'FDS 9', ...inodes.map((i) => `socket:[${i}]`)]),
    ...Object.entries(maps).flatMap(([pid, paths]) => [`MAPS ${pid}`, ...mapsLines(paths)]),
  ].join('\n'));
}

describe('libraryFamilyFromModule', () => {
  it.each([
    ['libssl.so', 'openssl/boringssl'], ['libssl.so.1.1', 'openssl/boringssl'], ['stable_cronet_libssl.so', 'openssl/boringssl'],
    ['libconscrypt_gmscore_jni.so', 'openssl/boringssl'], ['libcronet.119.0.6045.31.so', 'openssl/boringssl'], ['libsscronet.so', 'openssl/boringssl'],
    ['libflutter.so', 'openssl/boringssl'], ['libwebviewchromium.so', 'openssl/boringssl'], ['libssl3.so', 'nss'], ['libgnutls.so', 'gnutls'], ['libwolfssl.so', 'wolfssl'],
    ['libwebviewchromium_loader.so', null], ['libcrypto.so', null], ['libsslpinning.so', null], ['libc.so', null],
  ])('%s -> %s', (name, family) => {
    expect(libraryFamilyFromModule(name)).toBe(family);
  });
});

describe('RoleClassifier', () => {
  const roles = new RoleClassifier(PKG, UIDS);

  it.each([
    [row(1, UID, PKG), 'target'],
    [row(1, 1000000 + UID, PKG), 'target'],
    [row(2, UID, `${PKG}:remote`), 'sibling'],
    [row(3, UID, 'custom.process.name'), 'sibling'],
    [row(4, 99012, `${PKG}:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0`), 'sibling'],
    [row(5, 20187, `${PKG}_sdk_sandbox`), 'sdk_sandbox'],
    [row(6, UID, `${PKG}_zygote`), null],
    [row(7, 10110, 'com.google.process.gapps'), 'shared_system'],
    [row(8, 0, 'netd'), 'shared_system'],
    [row(9, 10200, 'com.other'), null],
    // Another app that only borrows the name
    [row(10, 10200, `${PKG}:remote`), null],
  ])('%j -> %s', (process, role) => {
    expect(roles.roleOf(process)).toBe(role);
  });

  it('does not claim other packages of a shared UID', () => {
    const shared = new RoleClassifier(PKG, new Map([[PKG, [UID]], ['com.example.sister', [UID]]]));
    expect(shared.roleOf(row(1, UID, 'com.example.sister'))).toBe('shared_uid');
    expect(shared.roleOf(row(2, UID, `${PKG}:remote`))).toBe('sibling');
  });

  it('falls back to names when package UIDs are unknown', () => {
    expect(new RoleClassifier(PKG, new Map()).roleOf(row(1, UID, `${PKG}:remote`))).toBe('sibling');
  });
});

describe('ranking', () => {
  const MAIN = row(100, UID, PKG);
  const REMOTE = row(200, UID, `${PKG}:remote`);
  const GMS = row(300, 10110, 'com.google.android.gms');

  function track(rows: ProcessRow[], ...scans: ReturnType<typeof scan>[]) {
    const tracker = new TlsProcessTracker(new RoleClassifier(PKG, UIDS));
    for (const one of scans) {
      tracker.addProcessList(rows);
      tracker.addScan(one);
    }
    return tracker;
  }

  it('ranks the helper process with the connection above the main process that only maps libraries', () => {
    const tracker = track([MAIN, REMOTE, GMS], scan(
      [{ table: 'tcp6', peer: PEER_V4_MAPPED, uid: UID, inode: 501 }, { table: 'udp', peer: PEER_V4, uid: 10110, inode: 601 }],
      { 100: [], 200: [501], 300: [601] },
      { 100: [CONSCRYPT, '/data/app/x/lib/arm64/libcronet.119.so'], 200: [CONSCRYPT] },
    ));
    const ranked = rankCandidates(tracker.all());
    expect(ranked.map((c) => [c.pid, c.role, c.attributable, c.confidence, c.confirmed])).toEqual([
      [200, 'sibling', true, 'high', true],
      [100, 'target', true, 'low', false],
      [300, 'shared_system', false, 'medium', false],
    ]);
    expect(ranked[0]).toMatchObject({ remotes: ['142.250.74.196:443/tcp'], tls_libraries: [], evidence: ['net:tcp:443', 'tls_lib_preloaded:libssl.so'] });
    expect(ranked[2].evidence).toEqual(['net:udp-connected:443']);
    expect(tlsCarriers(ranked).map((c) => c.pid)).toEqual([200]);
  });

  it('treats everything zygote maps as preloaded', () => {
    const tracker = new TlsProcessTracker(new RoleClassifier(PKG, UIDS));
    tracker.setZygotePaths(['/system/lib64/libssl.so']);
    tracker.addProcessList([MAIN]);
    tracker.addScan(scan([], { 100: [] }, { 100: ['/system/lib64/libssl.so', '/data/app/x/base.apk'] }));
    const [main] = rankCandidates(tracker.all());
    expect(main).toMatchObject({ confidence: 'none', evidence: ['tls_lib_preloaded:libssl.so', 'maps:code_in_apk'] });
  });

  it('counts samples and keeps an exited process as not running', () => {
    const connected = scan([{ table: 'tcp', peer: PEER_V4, uid: UID, inode: 501 }], { 200: [501] });
    const tracker = track([MAIN, REMOTE], connected, connected);
    tracker.addProcessList([MAIN, row(201, UID, `${PKG}:remote`)]);
    const ranked = rankCandidates(tracker.all());
    expect(ranked[0]).toMatchObject({ pid: 200, tls_samples: 2, running: false, confidence: 'medium' });
    expect(ranked.map((c) => c.pid)).toContain(201);
    expect(tlsCarriers(ranked)).toEqual([]);
  });

  it('reports other ports as a weak hint and lists port-443 peers first', () => {
    const others = Array.from({ length: 12 }, (_, i) => ({ table: 'tcp' as const, peer: PEER_V4, port: 8000 + i, uid: UID, inode: 700 + i }));
    const inodes = others.map((s) => s.inode);
    expect(rankCandidates(track([MAIN], scan(others, { 100: inodes })).all())[0]).toMatchObject({ confidence: 'low', tls_samples: 0 });
    const [main] = rankCandidates(track([MAIN], scan([...others, { table: 'tcp', peer: PEER_V4, uid: UID, inode: 800 }], { 100: [...inodes, 800] })).all());
    expect(main.remotes).toHaveLength(10);
    expect(main.remotes[0]).toBe('142.250.74.196:443/tcp');
  });

  it('hides isolated renderers and idle shared processes', () => {
    const renderer = row(400, 99001, `${PKG}:sandboxed_process0`);
    expect(rankCandidates(track([MAIN, renderer, GMS], scan([], { 100: [], 400: [], 300: [] })).all()).map((c) => c.pid)).toEqual([100]);
  });
});
