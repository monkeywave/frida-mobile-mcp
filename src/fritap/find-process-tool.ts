/**
 * find_tls_process: which process carries an app's TLS traffic?
 *
 * Read-only: nothing is attached to, spawned or instrumented. On Android it samples `ps` and, as
 * root, /proc/net + /proc/<pid>/fd + /proc/<pid>/maps through adb for a short window and ranks the
 * app's processes (process-rank.ts). The target never reaches a device shell: the commands are
 * fixed and only integer PIDs parsed from `ps` are interpolated (process-scan.ts).
 */
import { z } from 'zod';
import type frida from 'frida';
import type { McpServer } from '@modelcontextprotocol/server';
import type { DeviceManager } from '../device/manager.js';
import { responseFormatSchema } from '../constants.js';
import { createAdbContext, defaultAdbDeps, runAdb, type AdbContext, type AdbExecDeps } from '../helpers/adb.js';
import { FridaMcpError, wrapFridaError } from '../helpers/errors.js';
import { toolOutputSchema } from '../helpers/output-schema.js';
import { rateLimiter } from '../helpers/rate-limiter.js';
import { buildResult, formatToolResponse } from '../helpers/result-builder.js';
import { detectSuStyle, wrapWithSu, type SuStyle } from '../helpers/root-elevation.js';
import { validateProcessTarget } from '../helpers/sanitize.js';
import { findRunningPid } from '../helpers/session-helper.js';
import { getState } from '../state.js';
import { assertPackageName } from '../tools/app-info.js';
import type { EvidenceCoverage, SuggestedAction } from '../types.js';
import {
  isIsolatedUid,
  isZygote,
  packageOfProcess,
  rankCandidates,
  RoleClassifier,
  TlsProcessTracker,
  tlsCarriers,
  type ProcessObservation,
  type TlsProcessCandidate,
} from './process-rank.js';
import {
  buildScanCommand,
  PACKAGE_UIDS_COMMAND,
  parsePackageUids,
  parseProcessList,
  parseScanOutput,
  PS_COMMAND,
  type DeviceScan,
  type ProcessRow,
} from './process-scan.js';

const DEFAULT_DURATION_SECONDS = 5;
const MAX_DURATION_SECONDS = 30;
const SAMPLE_INTERVAL_MS = 1_000;
const SCAN_TIMEOUT_MS = 15_000;
/** At most this many processes get their own capture_tls suggestion. */
const MAX_CAPTURE_SUGGESTIONS = 3;

export interface FindTlsProcessArgs {
  target: string;
  device?: string;
  duration_seconds: number;
}

/** Clock seam for tests. */
export interface SamplingClock {
  now: () => number;
  sleep: (ms: number) => Promise<void>;
}

const REAL_CLOCK: SamplingClock = {
  now: Date.now,
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** What was observed on the device, before it is turned into a tool result. */
interface Findings {
  packageName: string | null;
  root: boolean;
  samples: number;
  candidates: TlsProcessCandidate[];
  limitations: string[];
}

// ---------------------------------------------------------------------------
// Target
// ---------------------------------------------------------------------------

/** The PID or package named by `target` ("1234", "com.example.app" or "com.example.app:remote"). */
export function parseFindTarget(target: string): { pid: number } | { packageName: string } {
  try {
    if (/^\d+$/.test(target)) {
      const pid = Number(target);
      validateProcessTarget(pid);
      return { pid };
    }
    validateProcessTarget(target);
  } catch (err) {
    throw new FridaMcpError('INVALID_ARGUMENT', err instanceof Error ? err.message : String(err));
  }
  return { packageName: assertPackageName(packageOfProcess(target)) };
}

function packageOfPid(pid: number, processes: readonly ProcessRow[], packageUids: ReadonlyMap<string, number[]>): string {
  const row = processes.find((candidate) => candidate.pid === pid);
  if (!row) {
    throw new FridaMcpError('PROCESS_NOT_FOUND', `No process with PID ${pid} is running on the device.`, [
      { tool: 'list_processes', reason: 'List running processes' },
    ], { target: String(pid) });
  }
  const named = packageOfProcess(row.name);
  if (packageUids.has(named)) return named;
  const owners = [...packageUids].filter(([, uids]) => uids.includes(row.uid)).map(([name]) => name);
  if (owners.length === 1) return owners[0];
  throw new FridaMcpError(
    'INVALID_ARGUMENT',
    `PID ${pid} (${JSON.stringify(row.name)}) does not belong to exactly one installed app; pass the app's package name.`,
    [{ tool: 'list_applications', reason: 'List installed applications and their identifiers' }],
    { target: String(pid) },
  );
}

// ---------------------------------------------------------------------------
// Device access
// ---------------------------------------------------------------------------

/** Read-only shell access to one device, as root when available. */
class DeviceShell {
  private constructor(private readonly ctx: AdbContext, private readonly suStyle: SuStyle | null) {}

  static async open(ctx: AdbContext): Promise<DeviceShell> {
    const style = await detectSuStyle(ctx);
    // `su -v` answers even when the shell was never granted root, so check that root really works.
    const uid = style ? await runAdb(ctx.deps, ctx.adbPath, ['shell', wrapWithSu('id -u', style)], { serial: ctx.serial }) : null;
    return new DeviceShell(ctx, uid?.code === 0 && uid.stdout.trim() === '0' ? style : null);
  }

  get isRoot(): boolean {
    return this.suStyle !== null;
  }

  async run(command: string): Promise<string> {
    const { stdout } = await runAdb(this.ctx.deps, this.ctx.adbPath, ['shell', command], { serial: this.ctx.serial, timeoutMs: SCAN_TIMEOUT_MS });
    return stdout;
  }

  /** Socket tables always; fds and maps only as root (both request lists are ignored otherwise). */
  async scan(fdPids: number[], mapsPids: number[]): Promise<DeviceScan> {
    const command = buildScanCommand(this.isRoot ? { fdPids, mapsPids } : { fdPids: [], mapsPids: [] });
    return parseScanOutput(await this.run(this.suStyle ? wrapWithSu(command, this.suStyle) : command));
  }
}

/** The adb serial equals the Frida id of a USB device; other devices have no known serial. */
async function openDeviceShell(deps: AdbExecDeps, device: frida.Device): Promise<DeviceShell> {
  if (device.type !== 'usb') {
    throw new FridaMcpError('PLATFORM_UNSUPPORTED', `Frida device "${device.id}" is not a USB device, so it has no matching adb serial`);
  }
  return DeviceShell.open(await createAdbContext(deps, device.id, getState().config.allowedDevices));
}

// ---------------------------------------------------------------------------
// Sampling (Android)
// ---------------------------------------------------------------------------

/** Unreadable parts of the scans, reported once each. */
class ScanGaps {
  private readonly tables = new Set<string>();
  private readonly fdPids = new Set<number>();
  private readonly mapsPids = new Set<number>();
  private emptyProcessLists = 0;

  addProcessList(rows: readonly ProcessRow[]): void {
    if (rows.length === 0) this.emptyProcessLists += 1;
  }

  addScan(scan: DeviceScan, fdPids: readonly number[], mapsPids: readonly number[]): void {
    for (const table of scan.unreadableTables) this.tables.add(`/proc/net/${table}`);
    // A PID without any section means the scan was cut short; an exited one ('gone') is no gap.
    for (const pid of fdPids) if ((scan.fds.get(pid)?.status ?? 'denied') === 'denied') this.fdPids.add(pid);
    for (const pid of mapsPids) if ((scan.maps.get(pid)?.status ?? 'denied') === 'denied') this.mapsPids.add(pid);
  }

  describe(): string[] {
    const gaps: string[] = [];
    if (this.emptyProcessLists > 0) gaps.push(`process_list_unavailable: ps returned nothing in ${this.emptyProcessLists} sample(s).`);
    if (this.tables.size > 0) gaps.push(`socket_table_unavailable: ${[...this.tables].join(', ')} could not be read in at least one sample.`);
    if (this.fdPids.size > 0) gaps.push(`fd_visibility_incomplete: the open files of PID ${[...this.fdPids].join(', ')} could not be read, so their connections may be missing.`);
    if (this.mapsPids.size > 0) gaps.push(`maps_unavailable: the memory maps of PID ${[...this.mapsPids].join(', ')} could not be read, so their TLS libraries are unknown.`);
    return gaps;
  }
}

const pidsOf = (observations: readonly ProcessObservation[]): number[] => observations.map((o) => o.row.pid);

/** Processes whose maps matter: the app's own ones that are allowed to use the network. */
function needsMaps({ role, row }: ProcessObservation): boolean {
  return role !== 'shared_system' && role !== 'shared_uid' && !isIsolatedUid(row.uid);
}

/** Samples one app until the window closes. */
class TlsProcessSampler {
  private readonly tracker: TlsProcessTracker;
  private readonly mapped = new Set<number>();
  private samples = 0;

  constructor(
    private readonly shell: DeviceShell,
    classifier: RoleClassifier,
    private readonly gaps: ScanGaps,
    private readonly clock: SamplingClock,
  ) {
    this.tracker = new TlsProcessTracker(classifier);
  }

  async run(firstList: ProcessRow[], durationMs: number): Promise<{ samples: number; candidates: TlsProcessCandidate[] }> {
    const deadline = this.clock.now() + durationMs;
    if (this.shell.isRoot) await this.readZygote(firstList);
    let rows = firstList;
    for (;;) {
      const startedAt = this.clock.now();
      const isLast = startedAt + SAMPLE_INTERVAL_MS > deadline;
      await this.sample(rows, isLast);
      if (isLast) break;
      await this.clock.sleep(Math.max(0, startedAt + SAMPLE_INTERVAL_MS - this.clock.now()));
      rows = parseProcessList(await this.shell.run(PS_COMMAND));
    }
    return { samples: this.samples, candidates: rankCandidates(this.tracker.all()) };
  }

  private async readZygote(rows: readonly ProcessRow[]): Promise<void> {
    const zygotes = rows.filter(isZygote).map((row) => row.pid);
    if (zygotes.length === 0) return;
    const scan = await this.shell.scan([], zygotes);
    this.tracker.setZygotePaths([...scan.maps.values()].flatMap((listing) => [...listing.paths]));
  }

  /** Maps are large: read once per new process, and again at the end for libraries loaded later. */
  private async sample(rows: readonly ProcessRow[], isLast: boolean): Promise<void> {
    this.samples += 1;
    this.gaps.addProcessList(rows);
    const listed = this.tracker.addProcessList(rows);
    const fdPids = pidsOf(listed);
    const mapsPids = pidsOf(listed.filter((o) => needsMaps(o) && (isLast || !this.mapped.has(o.row.pid))));
    const scan = await this.shell.scan(fdPids, mapsPids);
    for (const pid of mapsPids) this.mapped.add(pid);
    if (this.shell.isRoot) {
      this.tracker.addScan(scan);
      this.gaps.addScan(scan, fdPids, mapsPids);
    } else {
      this.tracker.addUidSockets(scan.sockets);
      this.gaps.addScan(scan, [], []);
    }
  }
}

const NO_ROOT_LIMITATION =
  'no_root: adb has no working root on this device, so connections and TLS libraries cannot be tied to a process. ' +
  '"net:uid-attributed" only means that some process of the app\'s UID holds a port-443 connection.';

async function findOnAndroid(shell: DeviceShell, args: FindTlsProcessArgs, clock: SamplingClock): Promise<Findings> {
  const target = parseFindTarget(args.target);
  const [psOut, pmOut] = await Promise.all([shell.run(PS_COMMAND), shell.run(PACKAGE_UIDS_COMMAND)]);
  const processes = parseProcessList(psOut);
  const packageUids = parsePackageUids(pmOut);
  const packageName = 'pid' in target ? packageOfPid(target.pid, processes, packageUids) : target.packageName;
  if (packageUids.size > 0 && !packageUids.has(packageName)) {
    throw new FridaMcpError('PROCESS_NOT_FOUND', `App "${packageName}" is not installed on the device.`, [
      { tool: 'list_applications', reason: 'List installed applications and their identifiers' },
    ], { target: args.target });
  }

  const limitations: string[] = [];
  if (packageUids.size === 0) limitations.push('package_uids_unavailable: pm list packages returned nothing; processes are matched by name only.');
  if (!shell.isRoot) limitations.push(NO_ROOT_LIMITATION);
  const gaps = new ScanGaps();
  const sampler = new TlsProcessSampler(shell, new RoleClassifier(packageName, packageUids), gaps, clock);
  const { samples, candidates } = await sampler.run(processes, args.duration_seconds * 1_000);
  limitations.push(...gaps.describe(), ...describeCandidateLimits(candidates));
  return { packageName, root: shell.isRoot, samples, candidates, limitations };
}

function describeCandidateLimits(candidates: readonly TlsProcessCandidate[]): string[] {
  const limits = [
    'Evidence is indirect (open connections and mapped libraries, no traffic was inspected): connections between two samples, other ports than 443, and hand-offs to another ordinary app are not recognised.',
  ];
  if (candidates.some((c) => !c.attributable)) {
    limits.push('Candidates with attributable=false (Play services, Chrome, netd, shared UIDs, ...) serve many apps: their connections may have nothing to do with this app.');
  }
  if (candidates.some((c) => c.evidence.includes('maps:code_in_apk'))) {
    limits.push('maps:code_in_apk: native code runs straight from an APK, where /proc/<pid>/maps shows no library name; a bundled TLS library may be missing from tls_libraries.');
  }
  return limits;
}

// ---------------------------------------------------------------------------
// Other platforms, or no adb
// ---------------------------------------------------------------------------

/** Partial answer without a device shell: only the app's main PID as Frida lists it. */
async function findWithoutShell(device: frida.Device, target: string, reason: string): Promise<Findings> {
  const isPid = /^\d+$/.test(target);
  const pid = isPid ? null : await findRunningPid(device, target);
  const limitations = [`${reason} Connections and TLS libraries were not inspected, so no process is recommended.`];
  if (pid !== null) limitations.push(`Frida lists ${target} as PID ${pid}; whether that process carries the TLS traffic is unknown.`);
  return { packageName: null, root: false, samples: 0, candidates: [], limitations };
}

// ---------------------------------------------------------------------------
// Result
// ---------------------------------------------------------------------------

function captureSuggestion(candidate: TlsProcessCandidate, device: string): SuggestedAction {
  return {
    tool: 'capture_tls',
    args: { target: String(candidate.pid), spawn: false, device },
    reason: `Attach to ${candidate.process}. Connections that are already open give no keys until the app reconnects`,
  };
}

function suggestNext(findings: Findings, args: FindTlsProcessArgs, device: string): SuggestedAction[] {
  const { packageName, candidates, samples } = findings;
  if (samples === 0) return [{ tool: 'list_processes', args: { device }, reason: 'Look for helper processes of the app by name' }];
  const carriers = tlsCarriers(candidates);
  if (carriers.length > 0) {
    const suggestions = carriers.slice(0, MAX_CAPTURE_SUGGESTIONS).map((c) => captureSuggestion(c, device));
    if (carriers.some((c) => c.role === 'target')) {
      suggestions.push({ tool: 'capture_tls', args: { target: packageName, device }, reason: 'Or restart the app under friTap to catch the first handshakes of its main process', priority: 'optional' });
    }
    return suggestions;
  }
  const again: SuggestedAction = {
    tool: 'find_tls_process',
    args: { target: args.target, device, duration_seconds: MAX_DURATION_SECONDS },
    reason: 'Sample again while the app is being used',
  };
  const drive: SuggestedAction = candidates.some((c) => c.attributable && c.running)
    ? { tool: 'mobile_action', args: { action: 'mobile_take_screenshot' }, reason: 'Use the app so that it opens connections' }
    : { tool: 'mobile_action', args: { action: 'mobile_launch_app', params: { appId: packageName } }, reason: 'Start the app first; it is not running' };
  return findings.root ? [drive, again] : [drive];
}

function describeOutcome({ packageName, candidates, samples, root }: Findings): string {
  if (samples === 0) return 'The TLS process could not be determined on this device; see limitations.';
  const own = candidates.filter((c) => c.attributable);
  const [best, ...others] = tlsCarriers(candidates);
  if (best) {
    const more = others.length > 0 ? ` ${others.length} more process(es) of the app also hold such connections; capture each one separately.` : '';
    return `${best.process} (pid ${best.pid}) is the most likely TLS process of ${packageName}: it held a port-443 connection in ${best.tls_samples} of ${samples} sample(s).${more}`;
  }
  if (!own.some((c) => c.running)) return `No process of ${packageName} is running.`;
  if (!root) return `${own.length} process(es) of ${packageName} found; without root none can be singled out.`;
  return `No process of ${packageName} held a port-443 connection during the scan. Use the app while scanning.`;
}

function coverageOf({ samples }: Findings): EvidenceCoverage {
  return samples === 0 ? { status: 'unknown' } : { status: 'partial', scope: `${samples} sample(s) of the app's processes` };
}

/** Exported for tests. */
export async function runFindTlsProcess(deviceManager: DeviceManager, deps: AdbExecDeps, args: FindTlsProcessArgs, clock: SamplingClock = REAL_CLOCK) {
  parseFindTarget(args.target);
  const state = getState();
  rateLimiter.check('script', state.config.rateLimits.scriptsPerMinute);
  rateLimiter.record('script');

  const device = args.device ? await deviceManager.resolve({ deviceId: args.device }) : state.selectedDevice ?? await deviceManager.resolve();
  const platform = await deviceManager.detectPlatform(device);
  const findings = await collectFindings(device, platform, deps, args, clock);
  const [best] = tlsCarriers(findings.candidates);
  return buildResult(
    {
      target: args.target,
      package: findings.packageName,
      device: device.id,
      platform,
      root: findings.root,
      duration_seconds: args.duration_seconds,
      samples: findings.samples,
      best_candidate: best ? { pid: best.pid, process: best.process, role: best.role, confidence: best.confidence } : null,
      candidates: findings.candidates,
      message: describeOutcome(findings),
    },
    suggestNext(findings, args, device.id),
    { limitations: findings.limitations, coverage: coverageOf(findings) },
  );
}

async function collectFindings(device: frida.Device, platform: string, deps: AdbExecDeps, args: FindTlsProcessArgs, clock: SamplingClock): Promise<Findings> {
  // 'unknown' is what an Android device without a running frida-server reports; adb still works there.
  if (platform !== 'android' && platform !== 'unknown') {
    return findWithoutShell(device, args.target, `platform_unsupported: find_tls_process inspects processes on Android only (this device: ${platform}).`);
  }
  let shell: DeviceShell;
  try {
    shell = await openDeviceShell(deps, device);
  } catch (err) {
    if (err instanceof FridaMcpError && err.code === 'DEVICE_NOT_ALLOWED') throw err;
    return findWithoutShell(device, args.target, `adb_unavailable: ${err instanceof Error ? err.message : String(err)}.`);
  }
  return findOnAndroid(shell, args, clock);
}

export function registerFindTlsProcessTool(
  server: McpServer,
  deviceManager: DeviceManager,
  deps: AdbExecDeps = defaultAdbDeps(),
  clock: SamplingClock = REAL_CLOCK,
): void {
  server.registerTool(
    'find_tls_process',
    {
      title: 'Find TLS Process',
      description:
        'Find which process carries an Android app\'s TLS traffic, before capture_tls or when it captured nothing (apps often use a helper process such as "com.example.app:remote"). ' +
        'Read-only: attaches to nothing. Samples the app\'s processes over adb for a few seconds (root needed) and ranks them by open port-443 TCP/QUIC connections and loaded TLS libraries, with the evidence for each. ' +
        'Shared system processes (Play services, Chrome, ...) are listed as attributable=false. Use the app while it runs; pass the found PID to capture_tls with spawn=false.',
      inputSchema: z.object({
        target: z.string().describe('Package name (e.g. "com.example.app"), one of its process names ("com.example.app:remote"), or a PID of the app'),
        device: z.string().optional().describe('Device ID'),
        duration_seconds: z.number().int().min(0).max(MAX_DURATION_SECONDS).default(DEFAULT_DURATION_SECONDS)
          .describe(`Sampling window (about one sample per second, max ${MAX_DURATION_SECONDS}); longer windows catch short-lived connections. 0 = one snapshot.`),
        response_format: responseFormatSchema,
      }),
      outputSchema: toolOutputSchema(),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ response_format, ...args }) => {
      try {
        return formatToolResponse(await runFindTlsProcess(deviceManager, deps, args, clock), response_format);
      } catch (err) {
        return formatToolResponse(wrapFridaError(err).toErrorResponse(), response_format);
      }
    },
  );
}
