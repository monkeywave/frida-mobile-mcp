import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

vi.mock('frida', () => ({
  default: {
    getDeviceManager: () => ({}),
    Cancellable: { withTimeout: vi.fn(() => ({ isCancelled: false })) },
  },
}));

import frida from 'frida';
import { FRIDA_OPERATION_TIMEOUT_MS, getOrCreateSession, findRunningPid, EARLY_RESUME_SESSION_NOTE, sessionResolutionLimitations, attachOptionsForRealm, attachInRealm, spawnAndAttach } from '../../src/helpers/session-helper.js';
import { initState, getState } from '../../src/state.js';
import { FridaMcpError } from '../../src/helpers/errors.js';
import type { SessionEntry } from '../../src/types.js';
import {
  makeDevice,
  makeDeviceManager,
  makeSession,
  SPAWNED_PID,
  TARGET,
  TEST_CONFIG,
  type FakeDevice,
} from './mock-fixtures.js';

function makeFakeEntry(over: Partial<SessionEntry> = {}): SessionEntry {
  const now = Date.now();
  return {
    id: getState().generateId(),
    session: makeSession() as any,
    pid: 1,
    deviceId: 'dev1',
    target: 'fake.target',
    platform: 'android',
    scripts: new Map(),
    createdAt: now,
    lastActivityAt: now,
    ...over,
  };
}

function callOrder(mock: { mock: { invocationCallOrder: number[] } }): number {
  return mock.mock.invocationCallOrder[0];
}

describe('getOrCreateSession', () => {
  let device: FakeDevice;
  let deviceManager: any;

  beforeEach(() => {
    initState({ ...TEST_CONFIG });
    vi.mocked(frida.Cancellable.withTimeout).mockImplementation(() => ({ isCancelled: false }) as any);
    device = makeDevice();
    deviceManager = makeDeviceManager(device);
  });

  afterEach(() => {
    getState().stopCleanupTimer();
    vi.restoreAllMocks();
  });

  describe('target resolution', () => {
    it('attaches directly to a numeric pid without enumerating or spawning', async () => {
      const result = await getOrCreateSession(deviceManager, { target: '1234' });

      expect(device.attach).toHaveBeenCalledTimes(1);
      expect(device.attach.mock.calls[0][0]).toBe(1234);
      expect(device.enumerateApplications).not.toHaveBeenCalled();
      expect(device.enumerateProcesses).not.toHaveBeenCalled();
      expect(device.spawn).not.toHaveBeenCalled();
      expect(result.isNew).toBe(true);
      expect(result.needsResume).toBe(false);
      expect(result.sessionEntry.pid).toBe(1234);
    });

    it('resolves a running app by bundle identifier and attaches to its pid', async () => {
      device.enumerateApplications.mockResolvedValue([{ identifier: TARGET, name: 'Example', pid: 777 }]);

      await getOrCreateSession(deviceManager, { target: TARGET });

      expect(device.enumerateApplications).toHaveBeenCalledTimes(1);
      const [query, cancellable] = device.enumerateApplications.mock.calls[0];
      expect(query).toEqual({ identifiers: [TARGET], scope: 'minimal' });
      expect(cancellable).toEqual({ isCancelled: false });
      expect(device.attach.mock.calls[0][0]).toBe(777);
      expect(device.spawn).not.toHaveBeenCalled();
    });

    it('falls back to process name lookup when the app is listed but not running', async () => {
      device.enumerateApplications.mockResolvedValue([{ identifier: TARGET, name: 'Example', pid: 0 }]);
      device.enumerateProcesses.mockResolvedValue([{ pid: 555, name: TARGET }]);

      await getOrCreateSession(deviceManager, { target: TARGET });

      expect(device.enumerateProcesses).toHaveBeenCalledTimes(1);
      expect(device.attach.mock.calls[0][0]).toBe(555);
      expect(device.spawn).not.toHaveBeenCalled();
    });
  });

  describe('spawn fallback', () => {
    it('spawns, resumes, then attaches when nothing is running (launch-watchdog safe)', async () => {
      const result = await getOrCreateSession(deviceManager, { target: TARGET });

      expect(device.spawn).toHaveBeenCalledTimes(1);
      expect(device.spawn.mock.calls[0][0]).toBe(TARGET);
      expect(device.attach.mock.calls[0][0]).toBe(SPAWNED_PID);
      expect(device.resume).toHaveBeenCalledTimes(1);
      expect(device.resume.mock.calls[0][0]).toBe(SPAWNED_PID);

      expect(callOrder(device.spawn)).toBeLessThan(callOrder(device.resume));
      expect(callOrder(device.resume)).toBeLessThan(callOrder(device.attach));

      expect(result.isNew).toBe(true);
      expect(result.needsResume).toBe(false);
      expect(result.resumedBeforeAttach).toBe(true);
      expect(result.sessionEntry.pid).toBe(SPAWNED_PID);
    });

    it('resumes before the attach on iOS too', async () => {
      deviceManager.detectPlatform.mockResolvedValue('ios');

      const result = await getOrCreateSession(deviceManager, { target: TARGET });

      expect(callOrder(device.resume)).toBeLessThan(callOrder(device.attach));
      expect(result.resumedBeforeAttach).toBe(true);
    });

    it('does not report an early resume when attaching to a running process', async () => {
      const result = await getOrCreateSession(deviceManager, { target: '1234' });

      expect(device.resume).not.toHaveBeenCalled();
      expect(result.resumedBeforeAttach).toBe(false);
    });

    it('still kills the early-resumed process when the attach fails', async () => {
      device.attach.mockRejectedValue(new Error('unable to find process'));

      await expect(getOrCreateSession(deviceManager, { target: TARGET })).rejects.toMatchObject({ code: 'PROCESS_NOT_FOUND' });

      expect(callOrder(device.resume)).toBeLessThan(callOrder(device.attach));
      expect(device.kill).toHaveBeenCalledWith(SPAWNED_PID);
    });

    it('exports a limitation note for the early-resume path', () => {
      expect(EARLY_RESUME_SESSION_NOTE).toMatch(/resumed before attaching/);
    });

    it('sessionResolutionLimitations surfaces the note only for an early-resumed session', () => {
      expect(sessionResolutionLimitations({ resumedBeforeAttach: true })).toEqual([EARLY_RESUME_SESSION_NOTE]);
      expect(sessionResolutionLimitations({ resumedBeforeAttach: false })).toEqual([]);
      expect(sessionResolutionLimitations({})).toEqual([]);
    });

    it('leaves the spawned process suspended when resume is false', async () => {
      const result = await getOrCreateSession(deviceManager, { target: TARGET, resume: false });

      expect(device.spawn).toHaveBeenCalledTimes(1);
      expect(device.attach).toHaveBeenCalledTimes(1);
      expect(device.resume).not.toHaveBeenCalled();
      expect(result.needsResume).toBe(true);
      expect(result.resumedBeforeAttach).toBe(false);
      expect(callOrder(device.spawn)).toBeLessThan(callOrder(device.attach));
    });

    it('forceSpawn spawns without consulting the running app list and leaves it suspended', async () => {
      device.enumerateApplications.mockResolvedValue([{ identifier: TARGET, name: 'Example', pid: 777 }]);

      const result = await getOrCreateSession(deviceManager, { target: TARGET, forceSpawn: true });

      expect(device.enumerateApplications).not.toHaveBeenCalled();
      expect(device.enumerateProcesses).not.toHaveBeenCalled();
      expect(device.spawn).toHaveBeenCalledTimes(1);
      expect(device.attach).toHaveBeenCalledTimes(1);
      expect(device.attach.mock.calls[0][0]).toBe(SPAWNED_PID);
      expect(device.resume).not.toHaveBeenCalled();
      expect(result.needsResume).toBe(true);
      expect(result.isNew).toBe(true);
    });
  });

  describe('session limits', () => {
    it('enforces maxSessions before touching the device', async () => {
      const state = getState();
      state.addSession(makeFakeEntry({ target: 'one.app', pid: 1 }));
      state.addSession(makeFakeEntry({ target: 'two.app', pid: 2 }));

      await expect(getOrCreateSession(deviceManager, { target: TARGET }))
        .rejects.toThrow(/Maximum session limit reached/);

      expect(device.spawn).not.toHaveBeenCalled();
      expect(device.attach).not.toHaveBeenCalled();
      expect(deviceManager.resolve).not.toHaveBeenCalled();
    });
  });

  describe('session reuse', () => {
    it('reuses a session by id and returns the device it lives on', async () => {
      const state = getState();
      const dev2 = makeDevice({ id: 'dev2' });
      deviceManager.getDevice.mockResolvedValue(dev2);
      state.selectedDevice = device as any;

      const entry = makeFakeEntry({ deviceId: 'dev2', target: 'other.app' });
      state.addSession(entry);

      const result = await getOrCreateSession(deviceManager, { target: 'whatever', sessionId: entry.id });

      expect(result.isNew).toBe(false);
      expect(result.needsResume).toBe(false);
      expect(result.sessionEntry).toBe(entry);
      expect(result.fridaDevice.id).toBe('dev2');
      expect(deviceManager.getDevice).toHaveBeenCalledWith('dev2');
      expect(entry.device).toBe(dev2);
      expect(device.attach).not.toHaveBeenCalled();
      expect(device.spawn).not.toHaveBeenCalled();
    });

    it('reuses a session by target using the cached device and touches lastActivityAt', async () => {
      const state = getState();
      const cachedDevice = makeDevice({ id: 'dev-cached' });
      const staleTimestamp = Date.now() - 60_000;
      const entry = makeFakeEntry({
        target: TARGET,
        deviceId: 'dev-cached',
        device: cachedDevice as any,
        lastActivityAt: staleTimestamp,
      });
      state.addSession(entry);

      const result = await getOrCreateSession(deviceManager, { target: TARGET });

      expect(result.isNew).toBe(false);
      expect(result.sessionEntry).toBe(entry);
      expect(result.fridaDevice).toBe(cachedDevice);
      expect(deviceManager.getDevice).not.toHaveBeenCalled();
      expect(entry.lastActivityAt).toBeGreaterThan(staleTimestamp);
      expect(device.spawn).not.toHaveBeenCalled();
    });

    it('does not reuse a session for the same app on another device', async () => {
      const state = getState();
      const elsewhere = makeFakeEntry({ target: TARGET, deviceId: 'dev2', device: makeDevice({ id: 'dev2' }) as any });
      state.addSession(elsewhere);

      const result = await getOrCreateSession(deviceManager, { target: TARGET, device: 'dev1' });

      expect(result.isNew).toBe(true);
      expect(result.sessionEntry).not.toBe(elsewhere);
      expect(result.sessionEntry.deviceId).toBe('dev1');
      expect(deviceManager.resolve).toHaveBeenCalledTimes(1);
      expect(deviceManager.resolve).toHaveBeenCalledWith({ deviceId: 'dev1' });
    });

    it('picks the session on the requested device when the app is instrumented on two', async () => {
      const state = getState();
      const onFirst = makeFakeEntry({ target: TARGET, deviceId: 'dev1', device: device as any });
      const onSecond = makeFakeEntry({ target: TARGET, deviceId: 'dev2', device: makeDevice({ id: 'dev2' }) as any });
      state.addSession(onFirst);
      state.addSession(onSecond);

      const result = await getOrCreateSession(deviceManager, { target: TARGET, device: 'dev2' });

      expect(result.sessionEntry).toBe(onSecond);
      expect(result.fridaDevice.id).toBe('dev2');
    });

    it('reuses a session when device is an alias that resolves to its device, even at the session limit', async () => {
      const state = getState();
      const entry = makeFakeEntry({ target: TARGET, deviceId: 'dev1', device: device as any });
      state.addSession(entry);
      state.addSession(makeFakeEntry({ target: 'other.app' }));

      const byTarget = await getOrCreateSession(deviceManager, { target: TARGET, device: 'alias-of-dev1' });
      const byId = await getOrCreateSession(deviceManager, { target: TARGET, sessionId: entry.id, device: 'alias-of-dev1' });

      expect(byTarget.sessionEntry).toBe(entry);
      expect(byId.sessionEntry).toBe(entry);
      expect(device.attach).not.toHaveBeenCalled();
    });

    it('reports SESSION_NOT_FOUND for an unknown session id instead of reusing, attaching or spawning', async () => {
      getState().addSession(makeFakeEntry({ target: TARGET, device: device as any }));

      await expect(getOrCreateSession(deviceManager, { target: TARGET, sessionId: 'gone' }))
        .rejects.toMatchObject({ code: 'SESSION_NOT_FOUND', context: { session_id: 'gone' } });

      expect(device.attach).not.toHaveBeenCalled();
      expect(device.spawn).not.toHaveBeenCalled();
    });

    it('rejects a session id combined with a different device, reachable or not', async () => {
      const entry = makeFakeEntry({ target: TARGET, deviceId: 'dev2', device: makeDevice({ id: 'dev2' }) as any });
      getState().addSession(entry);
      const options = { target: TARGET, sessionId: entry.id, device: 'dev1' };

      await expect(getOrCreateSession(deviceManager, options)).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });
      deviceManager.resolve.mockRejectedValue(new Error('unable to find device'));
      await expect(getOrCreateSession(deviceManager, options)).rejects.toMatchObject({ code: 'INVALID_ARGUMENT' });

      const matching = await getOrCreateSession(deviceManager, { ...options, device: 'dev2' });
      expect(matching.sessionEntry).toBe(entry);
    });

    it('forceSpawn skips target reuse and creates a new session', async () => {
      const state = getState();
      const entry = makeFakeEntry({ target: TARGET, device: device as any });
      state.addSession(entry);

      const result = await getOrCreateSession(deviceManager, { target: TARGET, forceSpawn: true });

      expect(device.spawn).toHaveBeenCalledTimes(1);
      expect(result.isNew).toBe(true);
      expect(result.sessionEntry).not.toBe(entry);
      expect(state.sessions.size).toBe(2);
    });
  });

  describe('error handling', () => {
    it('kills the spawned process when attach fails and reports PROCESS_NOT_FOUND', async () => {
      device.attach.mockRejectedValue(new Error('unable to find process'));

      const promise = getOrCreateSession(deviceManager, { target: TARGET });

      await expect(promise).rejects.toBeInstanceOf(FridaMcpError);
      await expect(promise).rejects.toMatchObject({ code: 'PROCESS_NOT_FOUND' });
      expect(device.spawn).toHaveBeenCalledTimes(1);
      expect(device.kill).toHaveBeenCalledTimes(1);
      expect(device.kill).toHaveBeenCalledWith(SPAWNED_PID);
      expect(getState().sessions.size).toBe(0);
    });

    it('does not kill the process when attach to a non-spawned pid fails', async () => {
      device.attach.mockRejectedValue(new Error('unable to find process'));

      await expect(getOrCreateSession(deviceManager, { target: '1234' }))
        .rejects.toMatchObject({ code: 'PROCESS_NOT_FOUND' });

      expect(device.spawn).not.toHaveBeenCalled();
      expect(device.kill).not.toHaveBeenCalled();
    });

    it('translates a spawn failure for an unknown identifier into PROCESS_NOT_FOUND', async () => {
      device.spawn.mockRejectedValue(new Error('unable to find application with identifier'));

      await expect(getOrCreateSession(deviceManager, { target: TARGET }))
        .rejects.toMatchObject({ code: 'PROCESS_NOT_FOUND' });

      expect(device.attach).not.toHaveBeenCalled();
      expect(device.kill).not.toHaveBeenCalled();
    });

    it('turns a cancelled attach into a FRIDA_TIMEOUT error naming the operation', async () => {
      vi.mocked(frida.Cancellable.withTimeout).mockImplementation(() => ({ isCancelled: true }) as any);
      device.attach.mockRejectedValue(new Error('Operation was cancelled'));

      const promise = getOrCreateSession(deviceManager, { target: '1234' });

      await expect(promise).rejects.toBeInstanceOf(FridaMcpError);
      await expect(promise).rejects.toMatchObject({ code: 'FRIDA_TIMEOUT' });
      await expect(promise).rejects.toThrow(/attach/);
    });
  });

  describe('cleanup after spawn/attach', () => {
    /** A promise the test settles by hand, like a frida call that ignores its cancellable. */
    function deferred<T>() {
      let resolve!: (value: T) => void;
      const promise = new Promise<T>((res) => { resolve = res; });
      return { promise, resolve };
    }

    beforeEach(() => { vi.useFakeTimers(); });
    afterEach(() => { vi.useRealTimers(); });

    it('kills a spawned process when the resume fails', async () => {
      device.resume.mockRejectedValue(new Error('resume boom'));

      await expect(getOrCreateSession(deviceManager, { target: TARGET })).rejects.toThrow('resume boom');

      expect(device.kill).toHaveBeenCalledWith(SPAWNED_PID);
      expect(device.attach).not.toHaveBeenCalled();
    });

    it('detaches and kills when the last session slot is taken during the attach', async () => {
      device.attach.mockImplementation(async () => {
        getState().addSession(makeFakeEntry({ target: 'one' }));
        getState().addSession(makeFakeEntry({ target: 'two' }));
        return device._session;
      });

      await expect(getOrCreateSession(deviceManager, { target: TARGET, forceSpawn: true })).rejects.toThrow(/Maximum session limit/);

      expect(device._session.detach).toHaveBeenCalledTimes(1);
      expect(device.kill).toHaveBeenCalledWith(SPAWNED_PID);
      expect(getState().sessions.size).toBe(2);
    });

    it('kills a process whose spawn completes after the timeout', async () => {
      const spawn = deferred<number>();
      device.spawn.mockReturnValue(spawn.promise);
      const failed = expect(getOrCreateSession(deviceManager, { target: TARGET, forceSpawn: true }))
        .rejects.toMatchObject({ code: 'FRIDA_TIMEOUT' });
      await vi.advanceTimersByTimeAsync(FRIDA_OPERATION_TIMEOUT_MS);
      await failed;
      expect(device.kill).not.toHaveBeenCalled();

      spawn.resolve(SPAWNED_PID);
      await vi.advanceTimersByTimeAsync(0);

      expect(device.kill).toHaveBeenCalledWith(SPAWNED_PID);
      expect(device.attach).not.toHaveBeenCalled();
    });

    it('detaches a session whose attach completes after the timeout', async () => {
      const attach = deferred<unknown>();
      device.attach.mockReturnValue(attach.promise);
      const failed = expect(getOrCreateSession(deviceManager, { target: '1234' }))
        .rejects.toMatchObject({ code: 'FRIDA_TIMEOUT' });
      await vi.advanceTimersByTimeAsync(FRIDA_OPERATION_TIMEOUT_MS);
      await failed;

      attach.resolve(device._session);
      await vi.advanceTimersByTimeAsync(0);

      expect(device._session.detach).toHaveBeenCalledTimes(1);
      expect(device.kill).not.toHaveBeenCalled();
      expect(getState().sessions.size).toBe(0);
    });

    it('reports the attach error even when the cleanup kill never returns', async () => {
      device.attach.mockRejectedValue(new Error('attach boom'));
      device.kill.mockReturnValue(new Promise(() => {}));
      const failed = expect(getOrCreateSession(deviceManager, { target: TARGET })).rejects.toThrow('attach boom');

      await vi.advanceTimersByTimeAsync(5_000);
      await failed;
    });
  });

  describe('detach handling', () => {
    type DetachHandler = (reason: string, crash: unknown) => void;

    function capturedDetachHandler(dev: FakeDevice): DetachHandler {
      expect(dev._session.detached.connect).toHaveBeenCalledTimes(1);
      return dev._session.detached.connect.mock.calls[0][0] as DetachHandler;
    }

    it('removes the session and records the crash when the process terminates', async () => {
      const state = getState();
      const { sessionEntry } = await getOrCreateSession(deviceManager, { target: TARGET });
      expect(state.sessions.has(sessionEntry.id)).toBe(true);

      const handler = capturedDetachHandler(device);
      handler('process-terminated', {
        pid: SPAWNED_PID,
        processName: TARGET,
        summary: 'SIGSEGV',
        report: '...',
      });

      expect(state.sessions.has(sessionEntry.id)).toBe(false);
      expect(state.recentDetaches).toHaveLength(1);
      expect(state.recentDetaches[0]).toMatchObject({
        sessionId: sessionEntry.id,
        target: TARGET,
        pid: SPAWNED_PID,
        deviceId: 'dev1',
        reason: 'process-terminated',
      });
      expect(state.recentDetaches[0].crash?.summary).toBe('SIGSEGV');
      expect(sessionEntry.detachReason).toBe('process-terminated');
      expect(sessionEntry.crash?.summary).toBe('SIGSEGV');
    });

    it('records a null crash when the detach carries no crash information', async () => {
      const state = getState();
      const { sessionEntry } = await getOrCreateSession(deviceManager, { target: TARGET });

      const handler = capturedDetachHandler(device);
      handler('application-requested', null);

      expect(state.sessions.has(sessionEntry.id)).toBe(false);
      expect(state.recentDetaches).toHaveLength(1);
      expect(state.recentDetaches[0].reason).toBe('application-requested');
      expect(state.recentDetaches[0].crash).toBeNull();
    });

    it('subscribes to device crash events only once per device', async () => {
      await getOrCreateSession(deviceManager, { target: 'one.app' });
      await getOrCreateSession(deviceManager, { target: 'two.app' });

      expect(getState().sessions.size).toBe(2);
      expect(device.processCrashed.connect).toHaveBeenCalledTimes(1);
    });
  });

  describe('new session entries', () => {
    it('populates lastActivityAt, device and deviceId and selects the device', async () => {
      const state = getState();
      const before = Date.now();

      const { sessionEntry, fridaDevice } = await getOrCreateSession(deviceManager, { target: TARGET });

      expect(fridaDevice).toBe(device);
      expect(sessionEntry.device).toBe(device);
      expect(sessionEntry.deviceId).toBe('dev1');
      expect(sessionEntry.target).toBe(TARGET);
      expect(sessionEntry.platform).toBe('android');
      expect(sessionEntry.lastActivityAt).toBeGreaterThanOrEqual(before);
      expect(sessionEntry.createdAt).toBeGreaterThanOrEqual(before);
      expect(state.selectedDevice).toBe(device);
      expect(state.getSession(sessionEntry.id)).toBe(sessionEntry);
      expect(deviceManager.detectPlatform).toHaveBeenCalledWith(device);
    });
  });
});

describe('findRunningPid', () => {
  let device: FakeDevice;

  beforeEach(() => {
    initState({ ...TEST_CONFIG });
    vi.mocked(frida.Cancellable.withTimeout).mockImplementation(() => ({ isCancelled: false }) as any);
    device = makeDevice();
  });

  afterEach(() => {
    getState().stopCleanupTimer();
    vi.restoreAllMocks();
  });

  it('returns the running app pid when the identifier matches', async () => {
    device.enumerateApplications.mockResolvedValue([{ identifier: TARGET, name: 'Example', pid: 777 }]);

    await expect(findRunningPid(device as any, TARGET)).resolves.toBe(777);
    expect(device.enumerateProcesses).not.toHaveBeenCalled();
  });

  it('falls back to a process name match when the app is not running', async () => {
    device.enumerateApplications.mockResolvedValue([{ identifier: TARGET, name: 'Example', pid: 0 }]);
    device.enumerateProcesses.mockResolvedValue([
      { pid: 100, name: 'other' },
      { pid: 555, name: TARGET },
    ]);

    await expect(findRunningPid(device as any, TARGET)).resolves.toBe(555);
  });

  it('returns null when neither an app nor a process matches', async () => {
    device.enumerateProcesses.mockResolvedValue([{ pid: 100, name: 'other' }]);

    await expect(findRunningPid(device as any, TARGET)).resolves.toBeNull();
  });

  it('swallows enumerateApplications errors and still uses the process fallback', async () => {
    device.enumerateApplications.mockRejectedValue(new Error('not supported on this device'));
    device.enumerateProcesses.mockResolvedValue([{ pid: 555, name: TARGET }]);

    await expect(findRunningPid(device as any, TARGET)).resolves.toBe(555);
    expect(device.enumerateProcesses).toHaveBeenCalledTimes(1);
  });
});

describe('attach realm (Frida 17.26)', () => {
  let device: FakeDevice;
  let deviceManager: any;

  beforeEach(() => {
    initState({ ...TEST_CONFIG });
    vi.mocked(frida.Cancellable.withTimeout).mockImplementation(() => ({ isCancelled: false }) as any);
    device = makeDevice();
    deviceManager = makeDeviceManager(device);
  });

  afterEach(() => {
    getState().stopCleanupTimer();
    vi.restoreAllMocks();
  });

  it('attachOptionsForRealm keeps native options empty and sets realm only for emulated', () => {
    expect(attachOptionsForRealm()).toEqual({});
    expect(attachOptionsForRealm('native')).toEqual({});
    expect(attachOptionsForRealm('emulated')).toEqual({ realm: 'emulated' });
  });

  it('attachInRealm issues a native attach without options and an emulated attach with realm', async () => {
    await attachInRealm(device as any, 10);
    await attachInRealm(device as any, 11, 'emulated');

    expect(device.attach.mock.calls[0]).toEqual([10]);
    expect(device.attach.mock.calls[1]).toEqual([11, { realm: 'emulated' }]);
  });

  it('spawnAndAttach spawns, attaches in the realm, and kills the spawned pid when the attach fails', async () => {
    device.spawn = vi.fn().mockResolvedValue(77);
    const ok = await spawnAndAttach(device as any, 'com.example', { realm: 'emulated' });
    expect(ok.pid).toBe(77);
    expect(device.attach.mock.calls.at(-1)).toEqual([77, { realm: 'emulated' }, expect.anything()]);

    device.attach.mockRejectedValueOnce(new Error('attach boom'));
    device.kill = vi.fn().mockResolvedValue(undefined);
    await expect(spawnAndAttach(device as any, 'com.example')).rejects.toThrow('attach boom');
    expect(device.kill).toHaveBeenCalledWith(77);
  });

  it('defaults to the native realm and records it on the session entry', async () => {
    const { sessionEntry } = await getOrCreateSession(deviceManager, { target: '1234' });

    expect(device.attach.mock.calls[0][1]).toEqual({});
    expect(sessionEntry.realm).toBe('native');
  });

  it('passes realm=emulated to device.attach and records it', async () => {
    const { sessionEntry } = await getOrCreateSession(deviceManager, { target: '1234', realm: 'emulated' });

    expect(device.attach.mock.calls[0][1]).toEqual({ realm: 'emulated' });
    expect(sessionEntry.realm).toBe('emulated');
  });

  it('does not reuse a native session by target for an emulated request (and vice versa)', async () => {
    const state = getState();
    const native = makeFakeEntry({ target: '1234', pid: 1234, device: device as any });
    state.addSession(native);

    const emulated = await getOrCreateSession(deviceManager, { target: '1234', realm: 'emulated' });
    expect(emulated.isNew).toBe(true);
    expect(emulated.sessionEntry.id).not.toBe(native.id);

    const nativeAgain = await getOrCreateSession(deviceManager, { target: '1234' });
    expect(nativeAgain.isNew).toBe(false);
    expect(nativeAgain.sessionEntry.id).toBe(native.id);

    const emulatedAgain = await getOrCreateSession(deviceManager, { target: '1234', realm: 'emulated' });
    expect(emulatedAgain.isNew).toBe(false);
    expect(emulatedAgain.sessionEntry.id).toBe(emulated.sessionEntry.id);
  });

  it('an explicit session_id is reused regardless of realm', async () => {
    const state = getState();
    const emulated = makeFakeEntry({ target: 'app', pid: 9, realm: 'emulated', device: device as any });
    state.addSession(emulated);

    const result = await getOrCreateSession(deviceManager, { target: 'app', sessionId: emulated.id });

    expect(result.isNew).toBe(false);
    expect(result.sessionEntry.id).toBe(emulated.id);
  });

  it('findSessionByTarget without a realm still matches any realm (legacy callers)', () => {
    const state = getState();
    const emulated = makeFakeEntry({ target: 'app', pid: 9, realm: 'emulated' });
    state.addSession(emulated);

    expect(state.findSessionByTarget('app')?.id).toBe(emulated.id);
    expect(state.findSessionByTarget('app', 'native')).toBeUndefined();
    expect(state.findSessionByTarget('app', 'emulated')?.id).toBe(emulated.id);
  });
});
