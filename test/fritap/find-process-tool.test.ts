import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('frida', () => ({
  default: { getDeviceManager: () => ({}), Cancellable: { withTimeout: vi.fn(() => ({ isCancelled: false })) } },
}));

import { parseFindTarget, registerFindTlsProcessTool } from '../../src/fritap/find-process-tool.js';
import type { AdbExecDeps } from '../../src/helpers/adb.js';
import { rateLimiter } from '../../src/helpers/rate-limiter.js';
import { clearSuStyleCache } from '../../src/helpers/root-elevation.js';
import { getState, initState } from '../../src/state.js';
import { callJson, makeDevice, makeDeviceManager, makeMcpHarness, TEST_CONFIG, type McpHarness } from '../helpers/mock-fixtures.js';
import { mapsLines, netTables, PEER_V4, PEER_V6, psOutput, type SocketFixture } from './process-scan-fixture.js';

const PKG = 'com.example.app';
const UID = 10187;
const SERIAL = 'emulator-5554';
const CONSCRYPT = '/apex/com.android.conscrypt/lib64/libssl.so';
const PACKAGES = `package:${PKG} uid:${UID}\npackage:com.google.android.gms uid:10110\npackage:com.other uid:10200\n`;
const PROCESSES: Array<[number, number, string]> = [
  [1, 0, 'init'], [700, 0, 'zygote64'], [4321, UID, PKG], [4400, UID, `${PKG}:remote`], [900, 10110, 'com.google.android.gms'], [5000, 10200, 'com.other'],
];
const SOCKETS: SocketFixture[] = [
  { table: 'tcp6', peer: PEER_V6, uid: UID, inode: 501 },
  { table: 'tcp', peer: PEER_V4, uid: 10110, inode: 601 },
  { table: 'tcp', peer: PEER_V4, uid: 10200, inode: 701 },
];

/** One simulated instant of the device. */
interface Moment {
  processes?: Array<[number, number, string]>;
  sockets?: SocketFixture[];
  fds?: Record<number, number[] | 'gone' | 'denied'>;
  maps?: Record<number, string[]>;
}

interface FakeDeviceOptions {
  root?: 'magisk' | 'adbd' | 'refused' | 'none';
  serials?: string[];
  packages?: string;
  moments?: Moment[];
}

const DEFAULT_MOMENT: Required<Moment> = {
  processes: PROCESSES,
  sockets: SOCKETS,
  fds: { 4321: [], 4400: [501], 900: [601] },
  maps: { 700: [CONSCRYPT], 4321: [CONSCRYPT], 4400: [CONSCRYPT, '/data/app/x/lib/arm64/libcronet.119.so'] },
};

/** Simulates the device side of the fixed commands; `ps` moves on to the next moment. */
function fakeAdb({ root = 'magisk', serials = [SERIAL], packages = PACKAGES, moments = [{}] }: FakeDeviceOptions = {}) {
  const shells: string[] = [];
  const serialsUsed = new Set<string>();
  let listings = 0;
  const moment = () => ({ ...DEFAULT_MOMENT, ...moments[Math.min(Math.max(listings - 1, 0), moments.length - 1)] });

  const pidsAfter = (command: string, marker: string) =>
    (new RegExp(`for p in ([\\d ]+); do echo "${marker}`).exec(command)?.[1] ?? '').split(' ').filter(Boolean).map(Number);

  function scan(command: string): string {
    const { sockets, fds, maps } = moment();
    const out = [netTables(sockets)];
    for (const pid of pidsAfter(command, 'PID')) {
      const entry = fds[pid] ?? [];
      out.push(`PID ${pid}`, `FDS ${Array.isArray(entry) ? 40 : 0}`);
      if (Array.isArray(entry)) out.push(...entry.map((inode) => `socket:[${inode}]`));
      if (entry === 'gone') out.push('GONE');
    }
    for (const pid of pidsAfter(command, 'MAPS')) {
      out.push(`MAPS ${pid}`, ...(fds[pid] === 'gone' ? ['GONE'] : mapsLines(maps[pid] ?? [])));
    }
    return out.join('\n');
  }

  function shell(command: string): { stdout?: string; code?: number } {
    if (command.startsWith('ps ')) { listings += 1; return { stdout: psOutput(moment().processes) }; }
    if (command.startsWith('pm ')) return { stdout: packages };
    if (command === 'id -u') return { stdout: root === 'adbd' ? '0\n' : '2000\n' };
    if (command === 'su -v') return root === 'magisk' || root === 'refused' ? { stdout: '27.0:MAGISKSU\n' } : { code: 127 };
    if (command.startsWith('su -c')) {
      if (root !== 'magisk') return { code: 1 };
      return command.includes('id -u') ? { stdout: '0\n' } : { stdout: scan(command) };
    }
    if (command.includes('/proc/net/')) return { stdout: scan(command) };
    return { code: 1 };
  }

  const deps: AdbExecDeps = {
    which: async () => '/usr/bin/adb',
    exec: async (_cmd, args) => {
      if (args[0] === 'devices') return { stdout: `List of devices attached\n${serials.map((s) => `${s}\tdevice`).join('\n')}\n`, stderr: '', code: 0 };
      serialsUsed.add(args[1]);
      shells.push(args[3]);
      return { stdout: '', stderr: '', code: 0, ...shell(args[3]) };
    },
  };
  return { deps, shells, serialsUsed };
}

describe('find_tls_process', () => {
  let harness: McpHarness | undefined;

  beforeEach(() => {
    initState({ ...TEST_CONFIG });
    rateLimiter.reset();
    clearSuStyleCache();
  });

  afterEach(async () => {
    await harness?.close();
    harness = undefined;
    getState().stopCleanupTimer();
  });

  async function find(adb: ReturnType<typeof fakeAdb>, args: Record<string, unknown> = {}, device = makeDevice({ id: SERIAL }), platform = 'android') {
    const deviceManager = makeDeviceManager(device);
    deviceManager.detectPlatform.mockResolvedValue(platform);
    let time = 0;
    const clock = { now: () => time, sleep: async (ms: number) => { time += ms; } };
    harness = await makeMcpHarness((server) => registerFindTlsProcessTool(server, deviceManager, adb.deps, clock));
    const body = await callJson(harness.client, 'find_tls_process', { target: PKG, duration_seconds: 0, ...args });
    expect(device.attach).not.toHaveBeenCalled();
    expect(device.spawn).not.toHaveBeenCalled();
    return body;
  }

  it('finds the helper process and suggests a capture_tls call for its PID', async () => {
    const adb = fakeAdb();
    const body = await find(adb);
    expect(body.result).toMatchObject({
      package: PKG, device: SERIAL, root: true, samples: 1,
      best_candidate: { pid: 4400, process: `${PKG}:remote`, role: 'sibling', confidence: 'high' },
    });
    expect(body.result.candidates.map((c: any) => c.pid)).toEqual([4400, 4321, 900]);
    expect(body.result.candidates[0]).toMatchObject({
      confirmed: true, remotes: ['[2001:4860:4860::8888]:443/tcp'], tls_libraries: ['libcronet.119.so'], library_families: ['openssl/boringssl'],
    });
    expect(body.result.candidates[2]).toMatchObject({ role: 'shared_system', attributable: false });
    expect(body.suggested_next).toEqual([expect.objectContaining({ tool: 'capture_tls', args: { target: '4400', spawn: false, device: SERIAL } })]);
    expect(body.limitations.join('\n')).toMatch(/attributable=false/);
    expect(body.coverage.status).toBe('partial');
  });

  it('also offers a restart when the main process itself holds the connection', async () => {
    const body = await find(fakeAdb({ root: 'adbd', moments: [{ fds: { 4321: [501] } }] }));
    expect(body.suggested_next.map((s: any) => s.args)).toEqual([{ target: '4321', spawn: false, device: SERIAL }, { target: PKG, device: SERIAL }]);
  });

  it('samples over the window, sees new processes and ignores exited ones', async () => {
    const exiting: Moment = { fds: { 4321: [], 4400: 'gone' }, sockets: [] };
    const restarted: Moment = { processes: [[4321, UID, PKG], [4500, UID, `${PKG}:remote`]], fds: { 4321: [], 4500: [501] }, maps: { 4321: [CONSCRYPT], 4500: [CONSCRYPT] } };
    const adb = fakeAdb({ moments: [{}, exiting, restarted] });
    const body = await find(adb, { duration_seconds: 2 });
    expect(body.result.samples).toBe(3);
    expect(body.result.best_candidate.pid).toBe(4500);
    expect(body.result.candidates.find((c: any) => c.pid === 4400)).toMatchObject({ running: false, tls_samples: 1 });
    expect(body.limitations.join('\n')).not.toMatch(/fd_visibility_incomplete|maps_unavailable/);
  });

  it('reports unreadable processes as a gap', async () => {
    const body = await find(fakeAdb({ moments: [{ fds: { 4321: [], 4400: 'denied' }, maps: { 4321: [CONSCRYPT] } }] }));
    expect(body.limitations.join('\n')).toMatch(/fd_visibility_incomplete: the open files of PID 4400/);
    expect(body.limitations.join('\n')).toMatch(/maps_unavailable: the memory maps of PID 4400/);
    expect(body.result.best_candidate).toBeNull();
    expect(body.suggested_next.map((s: any) => s.tool)).toEqual(['mobile_action', 'find_tls_process']);
  });

  it.each(['none', 'refused'] as const)('without root (%s) gives UID-level evidence and no recommendation', async (root) => {
    const adb = fakeAdb({ root });
    const body = await find(adb);
    expect(body.result).toMatchObject({ root: false, best_candidate: null });
    expect(body.result.candidates.map((c: any) => [c.pid, c.confidence, c.evidence])).toEqual([
      [4321, 'low', ['net:uid-attributed']], [4400, 'low', ['net:uid-attributed']],
    ]);
    expect(body.limitations[0]).toMatch(/^no_root/);
    expect(body.suggested_next.map((s: any) => s.tool)).not.toContain('capture_tls');
    expect(adb.shells.filter((s) => s.includes('/proc/$p'))).toEqual([]);
  });

  it('says so when the app is not running, and errors when it is not installed', async () => {
    const body = await find(fakeAdb({ moments: [{ processes: [[1, 0, 'init']] }] }));
    expect(body.result).toMatchObject({ candidates: [], message: `No process of ${PKG} is running.` });
    await harness!.close();
    expect((await find(fakeAdb(), { target: 'com.missing.app' })).error.code).toBe('PROCESS_NOT_FOUND');
  });

  it('resolves a PID or process name to its app', async () => {
    expect((await find(fakeAdb(), { target: '4400' })).result.package).toBe(PKG);
    await harness!.close();
    expect((await find(fakeAdb(), { target: `${PKG}:remote` })).result.package).toBe(PKG);
    await harness!.close();
    expect((await find(fakeAdb(), { target: '99999' })).error.code).toBe('PROCESS_NOT_FOUND');
    await harness!.close();
    expect((await find(fakeAdb(), { target: '1' })).error.code).toBe('INVALID_ARGUMENT');
  });

  it('rejects hostile targets before touching the device', async () => {
    for (const target of ['com.example.app;reboot', '$(id)', '', '0', "a.b' x"]) {
      const adb = fakeAdb();
      expect((await find(adb, { target })).error.code, target).toBe('INVALID_ARGUMENT');
      expect(adb.shells).toEqual([]);
      await harness!.close();
    }
    expect(parseFindTarget('com.example.app:$(id)')).toEqual({ packageName: PKG }); // only the package part is used
  });

  it('uses only the resolved device when several are attached', async () => {
    const adb = fakeAdb({ serials: ['R58M123', SERIAL, 'emulator-5556'] });
    expect((await find(adb, { device: SERIAL })).result.device).toBe(SERIAL);
    expect([...adb.serialsUsed]).toEqual([SERIAL]);
  });

  it('enforces allowedDevices and the rate limit', async () => {
    getState().config.allowedDevices = ['other'];
    expect((await find(fakeAdb())).error.code).toBe('DEVICE_NOT_ALLOWED');
    await harness!.close();
    getState().config.allowedDevices = [];
    for (let i = 0; i < TEST_CONFIG.rateLimits.scriptsPerMinute; i += 1) rateLimiter.record('script');
    expect((await find(fakeAdb())).error.category).toBe('resource');
  });

  it('returns the known main PID with a limitation on iOS and on devices without adb', async () => {
    const app = { id: 'ios1', enumerateApplications: vi.fn().mockResolvedValue([{ identifier: PKG, pid: 77 }]) };
    const adb = fakeAdb();
    const ios = await find(adb, {}, makeDevice(app), 'ios');
    expect(ios.result).toMatchObject({ platform: 'ios', samples: 0, best_candidate: null, candidates: [] });
    expect(ios.limitations.join('\n')).toMatch(/platform_unsupported[\s\S]*PID 77/);
    expect(adb.shells).toEqual([]);
    await harness!.close();
    const remote = await find(fakeAdb(), {}, makeDevice({ ...app, type: 'remote' }));
    expect(remote.limitations[0]).toMatch(/^adb_unavailable/);
  });
});
