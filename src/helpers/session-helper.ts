import frida from 'frida';
import type { DeviceManager } from '../device/manager.js';
import type { SessionEntry, SessionRealm } from '../types.js';
import { getState, toCrashSummary } from '../state.js';
import { DeviceNotFoundError, FridaMcpError, ProcessNotFoundError, wrapFridaError } from './errors.js';
import { log } from './logger.js';
import { withTimeout as settleWithin } from './with-timeout.js';

export const FRIDA_OPERATION_TIMEOUT_MS = 20_000;

/** How much longer than the reported timeout a spawn/attach may take and still be cleaned up. */
const LATE_RESULT_GRACE_MS = 60_000;
const CLEANUP_TIMEOUT_MS = 5_000;

export const DEFAULT_SESSION_REALM: SessionRealm = 'native';

/**
 * Frida attach options for a realm. Native keeps the historical empty options object, so older
 * frida-servers never see an unknown option; only 'emulated' sets `realm` (Frida >= 17.26).
 */
export function attachOptionsForRealm(realm: SessionRealm = DEFAULT_SESSION_REALM): frida.SessionOptions {
  return realm === 'emulated' ? { realm: 'emulated' as frida.Realm } : {};
}

/** `device.attach` in a realm; a native attach is issued exactly as before (no options). */
export function attachInRealm(device: frida.Device, pid: number, realm: SessionRealm = DEFAULT_SESSION_REALM): Promise<frida.Session> {
  return realm === 'native' ? device.attach(pid) : device.attach(pid, attachOptionsForRealm(realm));
}

/**
 * Spawn `program` (left suspended) and attach in `realm`. A spawned process that cannot be
 * attached is killed (best effort) so it never stays suspended forever; the attach error is rethrown.
 */
export async function spawnAndAttach(
  device: frida.Device,
  program: string,
  options: { realm?: SessionRealm } = {},
): Promise<{ pid: number; session: frida.Session }> {
  const pid = await spawnTarget(device, program);
  try {
    return { pid, session: await attachToPid(device, pid, program, options.realm) };
  } catch (attachErr) {
    await killSpawnedQuietly(device, pid);
    throw attachErr;
  }
}

/** Best effort: a spawned process without a session would otherwise stay suspended forever. */
async function killSpawnedQuietly(device: frida.Device, pid: number): Promise<void> {
  try {
    await settleWithin(device.kill(pid), CLEANUP_TIMEOUT_MS, `kill(${pid})`);
  } catch (err) {
    log('debug', `Could not kill spawned pid ${pid} after a failure: ${String(err)}`);
  }
}

/** Best effort: detach a session nobody will use, so its agent does not stay in the target. */
async function detachQuietly(session: frida.Session): Promise<void> {
  try {
    await settleWithin(session.detach(), CLEANUP_TIMEOUT_MS, 'detach');
  } catch (err) {
    log('debug', `Could not detach an unused session: ${String(err)}`);
  }
}

export interface SessionOptions {
  target: string;
  /** Device to use; a session on any other device is never reused. */
  device?: string;
  /** Reuse exactly this session; an unknown id is an error, never a fallback to attach/spawn. */
  sessionId?: string;
  /** Always spawn a fresh process and leave it suspended; the caller must resume it. */
  forceSpawn?: boolean;
  /** Always attach a new session to a running process (pid or exact process name); never reuse or spawn. */
  attachOnly?: boolean;
  /**
   * When the target is not running and gets spawned as a fallback, resume it
   * right away (default). Set to false for early instrumentation and resume
   * via `fridaDevice.resume(sessionEntry.pid)` after loading your script.
   */
  resume?: boolean;
  /**
   * Attach realm (Frida >= 17.26). 'emulated' instruments the ARM side of an app running under
   * native-bridge translation on an x86 Android emulator. Default 'native'. Part of the session
   * identity: a cached session is only reused by target when its realm matches.
   */
  realm?: SessionRealm;
}

export interface SessionResolution {
  sessionEntry: SessionEntry;
  fridaDevice: frida.Device;
  isNew: boolean;
  /** True when the process was spawned and is still suspended; the caller must resume it. */
  needsResume: boolean;
  /**
   * True when the target was spawned as a fallback and resumed before the attach (see
   * EARLY_RESUME_SESSION_NOTE). Result-producing callers add sessionResolutionLimitations() to limitations.
   */
  resumedBeforeAttach?: boolean;
}

/** Limitation text for a session whose fallback-spawned target was resumed before the attach. */
export const EARLY_RESUME_SESSION_NOTE =
  'The target was not running, so it was spawned and resumed before attaching (avoids the OS launch ' +
  'watchdog killing a suspended app); code that ran in the first moments after launch was not observed.';

/** `limitations` entries a tool result should carry for how its session was obtained. */
export function sessionResolutionLimitations(resolution: Pick<SessionResolution, 'resumedBeforeAttach'>): string[] {
  return resolution.resumedBeforeAttach ? [EARLY_RESUME_SESSION_NOTE] : [];
}

/**
 * Find an existing session or create a new one for the target.
 * Handles device resolution, process lookup/spawn, session creation, and detach handlers.
 */
export async function getOrCreateSession(
  deviceManager: DeviceManager,
  options: SessionOptions
): Promise<SessionResolution> {
  const state = getState();

  const existing = options.sessionId
    ? await requireSessionOnDevice(deviceManager, options.sessionId, options.device)
    : findReusableSession(options, options.device);
  if (existing) return reuseSession(deviceManager, existing);

  // The requested id may be an alias of the id sessions are stored under, so look again once resolved.
  const requestedDevice = options.device
    ? await deviceManager.resolve({ deviceId: options.device })
    : undefined;
  const existingOnResolved = requestedDevice && findReusableSession(options, requestedDevice.id);
  if (existingOnResolved) return reuseSession(deviceManager, existingOnResolved);

  // Enforce the limit before touching the device so a rejected request never leaks a process.
  state.ensureSessionCapacity();

  const fridaDevice = requestedDevice || state.selectedDevice || await deviceManager.resolve();
  state.selectedDevice = fridaDevice;
  state.watchDeviceCrashes(fridaDevice);

  const platform = await deviceManager.detectPlatform(fridaDevice);

  const { pid, spawned } = await resolveTargetPid(fridaDevice, options);
  try {
    return await openSession(fridaDevice, pid, spawned, platform, options);
  } catch (err) {
    // Never leave a suspended process behind when we cannot instrument it.
    if (spawned) await killSpawnedQuietly(fridaDevice, pid);
    throw err;
  }
}

/** Resume (if asked to) and attach to `pid`, then register the session with its detach recorder. */
async function openSession(
  fridaDevice: frida.Device,
  pid: number,
  spawned: boolean,
  platform: SessionEntry['platform'],
  options: SessionOptions
): Promise<SessionResolution> {
  // Resume a fallback spawn before the (possibly slow) attach: Android's ActivityManager kills an app
  // that is not resumed within ~10 s of the spawn ("start timeout"), and iOS FrontBoard has a similar
  // launch watchdog. Nothing is instrumented before that resume on this path, so no coverage is lost.
  const needsResume = await resumeIfRequested(fridaDevice, pid, spawned, options);
  const resumedBeforeAttach = spawned && !needsResume;
  const realm = options.realm ?? DEFAULT_SESSION_REALM;
  const session = await attachToPid(fridaDevice, pid, options.target, realm);

  const sessionEntry = createSessionEntry(session, pid, fridaDevice, options.target, platform);
  sessionEntry.realm = realm;
  try {
    getState().addSession(sessionEntry); // may throw: a concurrent call can have taken the last slot
    connectDetachHandler(sessionEntry);
  } catch (err) {
    getState().sessions.delete(sessionEntry.id);
    await detachQuietly(session);
    throw err;
  }

  return { sessionEntry, fridaDevice, isNew: true, needsResume, resumedBeforeAttach };
}

async function reuseSession(deviceManager: DeviceManager, entry: SessionEntry): Promise<SessionResolution> {
  getState().touchSession(entry.id);
  const fridaDevice = await deviceForSession(deviceManager, entry);
  return { sessionEntry: entry, fridaDevice, isNew: false, needsResume: false };
}

/** A session for the target (and realm) that may be reused; with `deviceId` only one on that device. */
function findReusableSession(options: SessionOptions, deviceId: string | undefined): SessionEntry | undefined {
  if (options.forceSpawn || options.attachOnly) return undefined;
  return getState().findSessionByTarget(options.target, options.realm ?? DEFAULT_SESSION_REALM, deviceId);
}

/** The session with this id, or SESSION_NOT_FOUND. */
export function requireSession(sessionId: string): SessionEntry {
  const entry = getState().getSession(sessionId);
  if (entry) return entry;
  throw new FridaMcpError(
    'SESSION_NOT_FOUND',
    `Session "${sessionId}" not found. It may have ended; omit session_id to select the target or device directly.`,
    [{ tool: 'get_status', reason: 'List active sessions' }],
    { session_id: sessionId }
  );
}

/** The session with this id; INVALID_ARGUMENT when `device` names a different device. */
async function requireSessionOnDevice(
  deviceManager: DeviceManager,
  sessionId: string,
  device: string | undefined
): Promise<SessionEntry> {
  const entry = requireSession(sessionId);
  if (!device || await isSameDevice(deviceManager, device, entry.deviceId)) return entry;
  throw new FridaMcpError(
    'INVALID_ARGUMENT',
    `Session "${sessionId}" is on device "${entry.deviceId}", not on "${device}". Omit device, or omit session_id to use the other device.`,
    [{ tool: 'get_status', reason: 'List active sessions and their devices' }],
    { session_id: sessionId, session_device: entry.deviceId, requested_device: device }
  );
}

/** Whether `requested` (a device id, or an alias the device manager resolves) is the device `deviceId`. */
async function isSameDevice(deviceManager: DeviceManager, requested: string, deviceId: string): Promise<boolean> {
  if (requested === deviceId) return true;
  try {
    return (await deviceManager.resolve({ deviceId: requested })).id === deviceId;
  } catch (err) {
    log('debug', `Device ${requested} could not be resolved: ${String(err)}`);
    return false;
  }
}

/** Return the device the session actually lives on, never a possibly different "selected" device. */
async function deviceForSession(deviceManager: DeviceManager, entry: SessionEntry): Promise<frida.Device> {
  if (entry.device) return entry.device;

  try {
    const device = await deviceManager.getDevice(entry.deviceId);
    entry.device = device;
    return device;
  } catch (err) {
    const state = getState();
    if (state.selectedDevice && state.selectedDevice.id === entry.deviceId) {
      entry.device = state.selectedDevice;
      return state.selectedDevice;
    }
    log('warn', `Device ${entry.deviceId} for session ${entry.id} is not reachable: ${String(err)}`);
    throw new DeviceNotFoundError(entry.deviceId);
  }
}

/**
 * Resolve the target to a PID: numeric target → pid; otherwise running app by
 * identifier, then running process by name, then spawn (left suspended).
 */
async function resolveTargetPid(
  device: frida.Device,
  options: SessionOptions
): Promise<{ pid: number; spawned: boolean }> {
  if (options.forceSpawn) {
    return { pid: await spawnTarget(device, options.target), spawned: true };
  }

  const numericPid = parsePid(options.target);
  if (numericPid !== null) {
    return { pid: numericPid, spawned: false };
  }
  if (options.attachOnly) {
    return { pid: await requireProcessPid(device, options.target), spawned: false };
  }

  const runningPid = await findRunningPid(device, options.target);
  if (runningPid !== null) {
    return { pid: runningPid, spawned: false };
  }

  return { pid: await spawnTarget(device, options.target), spawned: true };
}

/** Pid of the running process with exactly this name, or PROCESS_NOT_FOUND; device errors surface. */
async function requireProcessPid(device: frida.Device, name: string): Promise<number> {
  const processes = await withTimeout((cancellable) => device.enumerateProcesses(undefined, cancellable), 'enumerateProcesses');
  const proc = processes.find((p) => p.name === name);
  if (proc) return proc.pid;
  throw new FridaMcpError('PROCESS_NOT_FOUND', `Process "${name}" not found.`, [
    { tool: 'list_processes', reason: 'List running processes' },
  ]);
}

function parsePid(target: string): number | null {
  return /^\d+$/.test(target) ? Number.parseInt(target, 10) : null;
}

/** Look up a running process for `target` by application identifier first, then by process name. */
export async function findRunningPid(device: frida.Device, target: string): Promise<number | null> {
  const appPid = await findRunningAppPid(device, target);
  if (appPid !== null) return appPid;
  return findRunningProcessPid(device, target);
}

async function findRunningAppPid(device: frida.Device, identifier: string): Promise<number | null> {
  try {
    const apps = await withTimeout(
      (cancellable) => device.enumerateApplications({ identifiers: [identifier], scope: 'minimal' as frida.Scope }, cancellable),
      `enumerateApplications(${identifier})`
    );
    const running = apps.find((app) => app.identifier === identifier && app.pid > 0);
    return running ? running.pid : null;
  } catch (err) {
    // Not every device type can enumerate applications; fall through to process matching.
    log('debug', `enumerateApplications failed for ${identifier}: ${String(err)}`);
    return null;
  }
}

async function findRunningProcessPid(device: frida.Device, name: string): Promise<number | null> {
  try {
    const processes = await withTimeout(
      (cancellable) => device.enumerateProcesses({ scope: 'minimal' as frida.Scope }, cancellable),
      'enumerateProcesses'
    );
    const proc = processes.find((p) => p.name === name);
    return proc ? proc.pid : null;
  } catch (err) {
    log('debug', `enumerateProcesses failed: ${String(err)}`);
    return null;
  }
}

/** Spawn the target and leave it suspended. */
async function spawnTarget(device: frida.Device, target: string): Promise<number> {
  try {
    return await withLateCleanup(
      (cancellable) => device.spawn(target, undefined, cancellable),
      `spawn(${target})`,
      (pid) => killSpawnedQuietly(device, pid)
    );
  } catch (err) {
    throw translateSpawnError(err, target);
  }
}

function translateSpawnError(err: unknown, target: string): FridaMcpError {
  if (err instanceof FridaMcpError) return err;
  const message = err instanceof Error ? err.message : String(err);
  if (/unable to find/i.test(message)) {
    return new ProcessNotFoundError(target);
  }
  return wrapFridaError(err);
}

async function attachToPid(
  device: frida.Device,
  pid: number,
  target: string,
  realm: SessionRealm = DEFAULT_SESSION_REALM
): Promise<frida.Session> {
  try {
    return await withLateCleanup(
      (cancellable) => device.attach(pid, attachOptionsForRealm(realm), cancellable),
      `attach(${pid}${realm === 'native' ? '' : `, realm=${realm}`})`,
      detachQuietly
    );
  } catch (err) {
    throw translateAttachError(err, target, pid);
  }
}

function translateAttachError(err: unknown, target: string, pid: number): FridaMcpError {
  if (err instanceof FridaMcpError) return err;
  const message = err instanceof Error ? err.message : String(err);
  if (/unable to find process|no such process|process not found/i.test(message)) {
    return new ProcessNotFoundError(`${target} (pid ${pid})`);
  }
  return wrapFridaError(err);
}

function createSessionEntry(
  session: frida.Session,
  pid: number,
  device: frida.Device,
  target: string,
  platform: SessionEntry['platform']
): SessionEntry {
  const state = getState();
  const now = Date.now();
  return {
    id: state.generateId(),
    session,
    pid,
    deviceId: device.id,
    device,
    target,
    platform,
    scripts: new Map(),
    createdAt: now,
    lastActivityAt: now,
  };
}

function connectDetachHandler(entry: SessionEntry): void {
  const state = getState();
  entry.session.detached.connect((reason: frida.SessionDetachReason, crash: frida.Crash | null) => {
    const crashSummary = toCrashSummary(crash);
    entry.detachReason = reason;
    if (crashSummary) entry.crash = crashSummary;

    state.recordDetach({
      sessionId: entry.id,
      target: entry.target,
      pid: entry.pid,
      deviceId: entry.deviceId,
      reason,
      crash: crashSummary ?? entry.crash ?? null,
      timestamp: Date.now(),
    });

    const level = reason === 'application-requested' ? 'info' : 'warn';
    log(level, `Session ${entry.id} detached (${entry.target}, pid ${entry.pid}): ${reason}` +
      (crashSummary ? ` - crash: ${crashSummary.summary}` : ''));

    state.removeSession(entry.id).catch(() => { /* best-effort */ });
  });
}

/**
 * Resume a process that we spawned as a fallback, unless the caller asked to
 * do it themselves. `forceSpawn` always leaves the process suspended.
 * Called right after the spawn, before the attach (launch-watchdog safe).
 * Returns whether the caller still has to resume the process.
 */
async function resumeIfRequested(
  device: frida.Device,
  pid: number,
  spawned: boolean,
  options: SessionOptions
): Promise<boolean> {
  if (!spawned) return false;
  if (options.forceSpawn) return true;
  if (options.resume === false) return true;

  await withTimeout((cancellable) => device.resume(pid, cancellable), `resume(${pid})`);
  return false;
}

/**
 * Like `withTimeout`, for operations that leave something behind on the device. Cancelling only
 * abandons the reply (frida-server still finishes the spawn/attach), so after the timeout the
 * operation stays pending for a grace period and a result that still arrives goes to `discard`.
 */
async function withLateCleanup<T>(
  operation: (cancellable: frida.Cancellable) => Promise<T>,
  label: string,
  discard: (lateResult: T) => Promise<void>
): Promise<T> {
  const cancellable = frida.Cancellable.withTimeout(FRIDA_OPERATION_TIMEOUT_MS + LATE_RESULT_GRACE_MS);
  let timedOut = false;
  let timer: NodeJS.Timeout | undefined;
  const pending = operation(cancellable);
  pending.then((result) => {
    if (!timedOut) return;
    log('info', `${label} completed after its timeout; cleaning up`);
    void discard(result);
  }, () => { /* reported through the race, or too late to matter */ });
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      reject(timeoutError(label, FRIDA_OPERATION_TIMEOUT_MS));
    }, FRIDA_OPERATION_TIMEOUT_MS);
  });
  try {
    return await Promise.race([pending, timeout]);
  } catch (err) {
    if (!timedOut && isCancellation(err, cancellable)) throw timeoutError(label, FRIDA_OPERATION_TIMEOUT_MS);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/** Run a frida operation with a cancellation timeout and turn cancellation into a clear error. */
export async function withTimeout<T>(
  operation: (cancellable: frida.Cancellable) => Promise<T>,
  label: string,
  timeoutMs: number = FRIDA_OPERATION_TIMEOUT_MS
): Promise<T> {
  const cancellable = frida.Cancellable.withTimeout(timeoutMs);
  try {
    return await operation(cancellable);
  } catch (err) {
    if (isCancellation(err, cancellable)) {
      throw timeoutError(label, timeoutMs);
    }
    throw err;
  }
}

function timeoutError(label: string, timeoutMs: number): FridaMcpError {
  return new FridaMcpError(
    'FRIDA_TIMEOUT',
    `${label} timed out after ${Math.round(timeoutMs / 1000)}s. The device or frida-server may be unresponsive.`,
    [
      { tool: 'get_status', reason: 'Check device connectivity' },
      { action: 'user_intervention', message: 'Verify frida-server is running and the device is reachable' },
    ],
    { operation: label, timeout_ms: timeoutMs }
  );
}

function isCancellation(err: unknown, cancellable: frida.Cancellable): boolean {
  if (cancellable.isCancelled) return true;
  const message = err instanceof Error ? err.message : String(err);
  return /cancelled|canceled|timed out/i.test(message);
}
