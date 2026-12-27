import { describe, it, expect } from 'vitest';
import {
  buildScanCommand,
  decodeProcNetAddress,
  isConnectedRemotely,
  isTlsPort,
  parseMapsPath,
  parsePackageUids,
  parseProcessList,
  parseScanOutput,
  parseSocketRow,
} from '../../src/fritap/process-scan.js';
import { netSection, TCP6_HEADER, TCP_HEADER } from './process-scan-fixture.js';

describe('decodeProcNetAddress', () => {
  it.each([
    ['0100007F', '127.0.0.1'],
    ['0F02000A', '10.0.2.15'],
    ['00000000', '0.0.0.0'],
    // Google DNS 2001:4860:4860::8888 as four little-endian words
    ['60480120000060480000000088880000', '2001:4860:4860::8888'],
    ['00000000000000000000000001000000', '::1'],
    ['00000000000000000000000000000000', '::'],
    // ::ffff:142.250.74.196 (an IPv4 connection on an IPv6 socket, the usual case on Android)
    ['0000000000000000FFFF0000C44AFA8E', '142.250.74.196'],
  ])('%s -> %s', (hex, expected) => {
    expect(decodeProcNetAddress(hex)).toBe(expected);
  });

  it.each(['', '0100', '0100007G', '0100007F00'])('rejects %j', (hex) => {
    expect(decodeProcNetAddress(hex)).toBeNull();
  });
});

describe('socket rows', () => {
  const row = (remote: string, state: string, inode = 91234) =>
    `   3: 0F02000A:9C4E ${remote} ${state} 00000000:00000000 02:000A2B1C 00000000 10187        0 ${inode} 2 0000000000000000 21 4 30 10 -1`;

  it('reads peer, state, uid and inode', () => {
    expect(parseSocketRow(row('C44AFA8E:01BB', '01'), 'tcp')).toEqual({
      transport: 'tcp', remoteAddress: '142.250.74.196', remotePort: 443, state: '01', uid: 10187, inode: 91234,
    });
  });

  it('skips the header and damaged rows', () => {
    expect(parseSocketRow(TCP_HEADER, 'tcp')).toBeNull();
    expect(parseSocketRow(TCP6_HEADER, 'tcp6')).toBeNull();
    expect(parseSocketRow('   3: 0F02000A:9C4E C44AFA8E:01BB 01', 'tcp')).toBeNull();
    expect(parseSocketRow(row('nonsense', '01'), 'tcp')).toBeNull();
  });

  it.each([
    ['established', 'C44AFA8E:01BB', '01', 1, true],
    ['close-wait', 'C44AFA8E:01BB', '08', 1, true],
    ['syn-sent', 'C44AFA8E:01BB', '02', 1, false],
    ['time-wait without an owner', 'C44AFA8E:01BB', '06', 0, false],
    ['listening', '00000000:0000', '0A', 1, false],
    ['loopback', '0100007F:01BB', '01', 1, false],
  ])('%s: connected=%s', (_name, remote, state, inode, expected) => {
    expect(isConnectedRemotely(parseSocketRow(row(remote, state, inode), 'tcp')!)).toBe(expected);
  });

  it('counts QUIC only for connected UDP sockets', () => {
    const quic = parseSocketRow(row('C44AFA8E:01BB', '01'), 'udp')!;
    expect(isConnectedRemotely(quic) && isTlsPort(quic)).toBe(true);
    expect(isConnectedRemotely(parseSocketRow(row('00000000:0000', '07'), 'udp')!)).toBe(false);
  });
});

describe('process and package lists', () => {
  it('parses ps, including names with spaces, and skips the header', () => {
    expect(parseProcessList('  PID   UID NAME\n    1     0 init\n 4321 10187 com.example.app:remote\r\n   88     0 [kworker/0:1 x]\nbad line\n')).toEqual([
      { pid: 1, uid: 0, name: 'init' },
      { pid: 4321, uid: 10187, name: 'com.example.app:remote' },
      { pid: 88, uid: 0, name: '[kworker/0:1 x]' },
    ]);
  });

  it('parses pm list packages -U with several users', () => {
    const uids = parsePackageUids('package:com.example.app uid:10187,1010187\npackage:com.android.shell uid:2000\npackage:no.uid\n');
    expect([...uids]).toEqual([['com.example.app', [10187, 1010187]], ['com.android.shell', [2000]]]);
  });
});

describe('buildScanCommand', () => {
  it('reads only the socket tables without PIDs', () => {
    const command = buildScanCommand({ fdPids: [], mapsPids: [] });
    expect(command).toContain('/proc/net/$t');
    expect(command).not.toContain('/proc/$p');
  });

  it('interpolates integer PIDs only', () => {
    expect(buildScanCommand({ fdPids: [12, 34], mapsPids: [12] })).toMatch(/for p in 12 34; do echo "PID.*for p in 12; do echo "MAPS/s);
    for (const bad of ['1; reboot' as unknown as number, -1, 0, 1.5, NaN]) {
      expect(() => buildScanCommand({ fdPids: [bad], mapsPids: [] })).toThrow(/Invalid PID/);
      expect(() => buildScanCommand({ fdPids: [], mapsPids: [bad] })).toThrow(/Invalid PID/);
    }
  });
});

describe('parseScanOutput', () => {
  const MAPS_LINE = '7b1c200000-7b1c260000 r-xp 00020000 fd:05 1234                       /data/app/~~a==/com.example.app-b==/lib/arm64/libssl.so';

  it('separates readable, unreadable and exited processes', () => {
    const scan = parseScanOutput([
      netSection('tcp', []), netSection('udp', []),
      'PID 10', 'FDS 57', 'socket:[501]', 'socket:[502]', 'socket:[501]',
      'PID 11', 'FDS 0',
      'PID 12', 'FDS 0', 'GONE',
      'MAPS 10', MAPS_LINE, MAPS_LINE,
      'MAPS 11',
      'MAPS 12', 'GONE', '',
    ].join('\r\n'));
    expect(scan.fds.get(10)).toEqual({ status: 'ok', inodes: new Set([501, 502]) });
    expect(scan.fds.get(11)?.status).toBe('denied');
    expect(scan.fds.get(12)?.status).toBe('gone');
    expect([...scan.maps.get(10)!.paths]).toEqual(['/data/app/~~a==/com.example.app-b==/lib/arm64/libssl.so']);
    expect(scan.maps.get(11)?.status).toBe('denied');
    expect(scan.maps.get(12)?.status).toBe('gone');
    expect(scan.unreadableTables).toEqual(['tcp6', 'udp6']);
  });

  it('survives empty output (permission denied, timeout)', () => {
    const scan = parseScanOutput('');
    expect(scan.sockets).toEqual([]);
    expect(scan.unreadableTables).toEqual(['tcp', 'tcp6', 'udp', 'udp6']);
  });

  it('parseMapsPath accepts execute-only text, strips "(deleted)", ignores data and anonymous maps', () => {
    expect(parseMapsPath('7b1c200000-7b1c260000 --xp 00020000 fd:05 12 /system/lib64/libssl.so')).toBe('/system/lib64/libssl.so');
    expect(parseMapsPath('7b1c200000-7b1c260000 r-xp 00020000 fd:05 12 /data/x/libfoo.so (deleted)')).toBe('/data/x/libfoo.so');
    expect(parseMapsPath('7b1c200000-7b1c260000 r--p 00020000 fd:05 12 /system/lib64/libssl.so')).toBeNull();
    expect(parseMapsPath('7b1c200000-7b1c260000 r-xp 00000000 00:00 0 [vdso]')).toBeNull();
  });
});
