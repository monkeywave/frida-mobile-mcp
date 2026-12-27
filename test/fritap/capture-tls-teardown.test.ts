import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildCaptureResult, getActiveFritapCaptures, stopFritapCapture, takeFinalFritapStats, trackCapture, unloadScriptForTeardown, type CaptureTlsArgs } from '../../src/fritap/tool.js';
import { FritapCapture } from '../../src/fritap/capture.js';
import { FRITAP_JAVA_BRIDGE_PATCH_WARNING, type LocatedFritapAgent } from '../../src/fritap/agent-loader.js';
import { getState, initState } from '../../src/state.js';
import { fakeScript, scriptEntry, seedSession, TEST_CONFIG } from '../helpers/mock-fixtures.js';

const ARGS: CaptureTlsArgs = { target: 'com.example.app', spawn: true, anti_root: false, full_capture: true, duration_seconds: 0, allow_download: false, keylog_path: '/tmp/k.log' };

function agent(overrides: Partial<LocatedFritapAgent> = {}): LocatedFritapAgent {
  return { path: '/x/_ssl_log.js', source: '', version: '2.0.0', origin: 'env', ...overrides };
}

describe('capture_tls result: agent-loader warnings', () => {
  beforeAll(() => initState({ ...TEST_CONFIG }));
  afterAll(() => getState().stopCleanupTimer());

  it('surfaces loader warnings in limitations and warnings, with the patch status', () => {
    const session = seedSession(getState(), []);
    const result = buildCaptureResult(session, 's1', agent({ javaBridgePatch: 'pattern-not-found', warnings: [FRITAP_JAVA_BRIDGE_PATCH_WARNING] }), 4, new FritapCapture({}), [], ARGS, true);
    expect(result.limitations).toContain(FRITAP_JAVA_BRIDGE_PATCH_WARNING);
    expect((result.result as any).warnings).toEqual([FRITAP_JAVA_BRIDGE_PATCH_WARNING]);
    expect((result.result as any).java_bridge_patch).toBe('pattern-not-found');
    expect((result.result as any).stats_note).toMatch(/fritap_captures/);
  });

  it('reports no warnings and a null patch status for a raw agent', () => {
    const session = seedSession(getState(), []);
    const result = buildCaptureResult(session, 's1', agent(), 4, new FritapCapture({}), [], ARGS, true);
    expect((result.result as any).warnings).toEqual([]);
    expect((result.result as any).java_bridge_patch).toBeNull();
    expect(result.limitations).not.toContain(FRITAP_JAVA_BRIDGE_PATCH_WARNING);
  });
});

describe('friTap final stats', () => {
  beforeAll(() => initState({ ...TEST_CONFIG }));
  afterAll(() => getState().stopCleanupTimer());
  afterEach(() => vi.useRealTimers());

  it('records the final stats when duration_seconds expires; taken once', async () => {
    vi.useFakeTimers();
    const script = fakeScript();
    seedSession(getState(), [scriptEntry('dur-1', script, 'fritap')], { id: 'sess-dur' });
    const capture = new FritapCapture({});
    trackCapture('sess-dur', 'dur-1', script as any, capture, 2);
    capture.stats.per_library.boringssl = { read: 1, write: 0, bytes: 7 } as any;

    await vi.advanceTimersByTimeAsync(2_100);

    expect(getActiveFritapCaptures().has('dur-1')).toBe(false);
    expect(script.unloadCalls).toBe(1);
    const final = takeFinalFritapStats('sess-dur');
    expect(final).toHaveLength(1);
    expect(final[0].stats.per_library.boringssl).toEqual({ read: 1, write: 0, bytes: 7 });
    expect(takeFinalFritapStats('sess-dur')).toEqual([]);
  });

  it('snapshots the stats (later mutation does not change the final record)', async () => {
    const script = fakeScript();
    const entry = scriptEntry('snap-1', script, 'fritap');
    seedSession(getState(), [entry], { id: 'sess-snap' });
    const capture = new FritapCapture({});
    trackCapture('sess-snap', 'snap-1', script as any, capture, 0);
    capture.stats.records = 1;
    await unloadScriptForTeardown(entry);
    capture.stats.records = 99;
    expect(takeFinalFritapStats('sess-snap', ['snap-1'])[0].stats.records).toBe(1);
  });

  it('unloadScriptForTeardown just unloads non-friTap scripts', async () => {
    const script = fakeScript();
    await unloadScriptForTeardown(scriptEntry('plain', script));
    expect(script.unloadCalls).toBe(1);
  });
});

describe('stopFritapCapture order', () => {
  let tmpDir: string;
  let counter = 0;

  beforeAll(() => {
    initState({ ...TEST_CONFIG });
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fritap-stop-'));
  });
  afterAll(() => {
    getState().stopCleanupTimer();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  afterEach(() => vi.useRealTimers());

  /** A tracked capture whose agent runs `detach` in gracefulDetach and `unload` on unload. */
  function track(agentCalls: { detach?: (capture: FritapCapture) => Promise<unknown>; unload?: () => Promise<void> }, durationSeconds = 0) {
    const id = `stop-${++counter}`;
    const sessionId = `sess-${id}`;
    const keylogPath = path.join(tmpDir, `${id}.log`);
    const capture = new FritapCapture({ keylogPath });
    const gracefulDetach = vi.fn(async () => agentCalls.detach?.(capture));
    const unload = vi.fn(agentCalls.unload ?? (async () => {}));
    const script = { ...fakeScript(), unload, exports: { gracefulDetach } };
    seedSession(getState(), [scriptEntry(id, script as any, 'fritap')], { id: sessionId });
    trackCapture(sessionId, id, script as any, capture, durationSeconds);
    return { id, sessionId, capture, keylogPath, gracefulDetach, unload };
  }

  /** Records the agent held back and flushes while it detaches. */
  const flushHeld = async (capture: FritapCapture) => {
    capture.handleSend({ contentType: 'datalog', function: 'quiche_stream_recv' }, Buffer.from('held'));
    capture.handleSend({ contentType: 'keylog', keylog: 'LATE key' }, null);
  };

  it('keeps records flushed during the detach in the files and the final stats', async () => {
    const t = track({ detach: flushHeld });
    await stopFritapCapture(t.id);
    expect(t.gracefulDetach.mock.invocationCallOrder[0]).toBeLessThan(t.unload.mock.invocationCallOrder[0]);
    expect(fs.readFileSync(t.keylogPath, 'utf8')).toBe('LATE key\n');
    expect(takeFinalFritapStats(t.sessionId)[0].stats).toMatchObject({ records: 1, bytes: 4, keylog_lines: 1 });
    expect(getState().getSession(t.sessionId)?.scripts.has(t.id)).toBe(false);
  });

  it('does so for the duration timer too', async () => {
    vi.useFakeTimers();
    const t = track({ detach: flushHeld }, 1);
    await vi.advanceTimersByTimeAsync(1_100);
    expect(takeFinalFritapStats(t.sessionId)[0].stats.records).toBe(1);
  });

  it('concurrent and repeated stops share one teardown and all see the final stats', async () => {
    let release = () => {};
    const t = track({ detach: () => new Promise<void>((resolve) => { release = resolve; }) });
    const first = stopFritapCapture(t.id);
    let secondDone = false;
    const second = stopFritapCapture(t.id).then(() => { secondDone = true; });
    await new Promise((resolve) => setImmediate(resolve));
    expect(secondDone).toBe(false);
    release();
    await Promise.all([first, second]);
    await stopFritapCapture(t.id);
    expect(t.gracefulDetach).toHaveBeenCalledTimes(1);
    expect(t.unload).toHaveBeenCalledTimes(1);
    expect(takeFinalFritapStats(t.sessionId)).toHaveLength(1);
    expect(takeFinalFritapStats(t.sessionId)).toEqual([]);
  });

  it.each([
    ['detach throws', { detach: async () => { throw new Error('rpc failed'); } }],
    ['unload throws', { unload: async () => { throw new Error('Script is destroyed'); } }],
    ['detach and unload hang', { detach: () => new Promise(() => {}), unload: () => new Promise<void>(() => {}) }],
  ])('still finishes when %s', async (_label, calls) => {
    vi.useFakeTimers();
    const t = track(calls);
    const stopped = stopFritapCapture(t.id);
    await vi.advanceTimersByTimeAsync(11_000);
    await stopped;
    expect(t.unload).toHaveBeenCalledTimes(1);
    expect(getActiveFritapCaptures().has(t.id)).toBe(false);
    expect(takeFinalFritapStats(t.sessionId)).toHaveLength(1);
  });
});
