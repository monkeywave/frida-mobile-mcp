/**
 * Which process carries an app's TLS traffic: pure classification, evidence merging and ranking
 * for `find_tls_process`. Roles, evidence tags and `attributable` follow tlsLibHunter / friTap's
 * process discovery. `confirmed` is stricter here: it always needs an observed connection, because
 * a mapped TLS library alone does not show that the process used it.
 */
import path from 'node:path';
import { libraryFamilyFromModule } from './library-family.js';
import { isConnectedRemotely, isTlsPort, type DeviceScan, type ProcessRow, type SocketRow } from './process-scan.js';

export type ProcessRole = 'target' | 'sibling' | 'sdk_sandbox' | 'shared_uid' | 'shared_system';
export type Confidence = 'high' | 'medium' | 'low' | 'none';

/** Roles whose processes belong to the app alone. */
const ATTRIBUTABLE_ROLES: ReadonlySet<ProcessRole> = new Set(['target', 'sibling', 'sdk_sandbox']);
const ROLE_ORDER: readonly ProcessRole[] = ['target', 'sibling', 'sdk_sandbox', 'shared_uid', 'shared_system'];
const CONFIDENCE_ORDER: readonly Confidence[] = ['high', 'medium', 'low', 'none'];

/** Packages (and netd) that do network work for many apps (tlsLibHunter's shared_delegates.json). */
const SHARED_DELEGATES: ReadonlySet<string> = new Set([
  'com.android.chrome',
  'com.android.providers.downloads',
  'com.android.providers.media.module',
  'com.android.vending',
  'com.google.android.as.oss',
  'com.google.android.gms',
  'com.google.android.gsf',
  'netd',
]);

/** Zygote maps these into every app process, so their presence says nothing about one app. */
const PRELOADED_PREFIXES = ['/apex/com.android.conscrypt/', '/apex/com.android.tethering/'];
const ZYGOTE_NAMES: ReadonlySet<string> = new Set(['zygote', 'zygote64']);

const PER_USER_RANGE = 100_000;
const FIRST_ISOLATED_APP_ID = 90_000;
const MAX_REMOTES = 10;

const appId = (uid: number): number => uid % PER_USER_RANGE;
export const isIsolatedUid = (uid: number): boolean => appId(uid) >= FIRST_ISOLATED_APP_ID;
export const isZygote = (row: ProcessRow): boolean => ZYGOTE_NAMES.has(row.name);
/** `com.example.app:remote` -> `com.example.app`. */
export const packageOfProcess = (name: string): string => name.split(':', 1)[0];

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

/** Tells how a process relates to the target app; built once per call from `pm list packages -U`. */
export class RoleClassifier {
  private readonly packagesByAppId = new Map<number, string[]>();
  private readonly targetAppIds: ReadonlySet<number>;

  constructor(private readonly targetPackage: string, packageUids: ReadonlyMap<string, number[]>) {
    for (const [name, uids] of packageUids) {
      for (const id of new Set(uids.map(appId))) {
        this.packagesByAppId.set(id, [...(this.packagesByAppId.get(id) ?? []), name]);
      }
    }
    this.targetAppIds = new Set((packageUids.get(targetPackage) ?? []).map(appId));
  }

  /** Role of the process, or null when it has nothing to do with the target. */
  roleOf(row: ProcessRow): ProcessRole | null {
    if (row.name.endsWith('_zygote')) return null; // app zygotes only fork, they never network
    return this.ownRole(row) ?? this.sharedRole(row);
  }

  private ownRole({ name, uid }: ProcessRow): ProcessRole | null {
    if (name === `${this.targetPackage}_sdk_sandbox`) return 'sdk_sandbox';
    const isNamedAfterTarget = packageOfProcess(name) === this.targetPackage;
    if (isNamedAfterTarget && isIsolatedUid(uid)) return 'sibling';
    if (!this.hasTargetUid(uid)) {
      // Without package UIDs the name is all there is; otherwise a foreign UID only borrows the name.
      return isNamedAfterTarget && this.targetAppIds.size === 0 ? this.namedRole(name) : null;
    }
    if (isNamedAfterTarget || name.startsWith(`${this.targetPackage}.`)) return this.namedRole(name);
    // android:sharedUserId: the process may belong to another package with the same UID.
    return this.packagesOf(uid).length > 1 ? 'shared_uid' : 'sibling';
  }

  private namedRole(name: string): ProcessRole {
    return name === this.targetPackage ? 'target' : 'sibling';
  }

  private sharedRole({ name, uid }: ProcessRow): ProcessRole | null {
    const owners = [packageOfProcess(name), ...this.packagesOf(uid)];
    return owners.some((owner) => SHARED_DELEGATES.has(owner)) ? 'shared_system' : null;
  }

  hasTargetUid(uid: number): boolean {
    return this.targetAppIds.has(appId(uid));
  }

  private packagesOf(uid: number): string[] {
    return this.packagesByAppId.get(appId(uid)) ?? [];
  }
}

// ---------------------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------------------

/** Everything observed about one process instance over all samples. */
export interface ProcessObservation {
  row: ProcessRow;
  role: ProcessRole;
  /** Seen in the most recent process list. */
  running: boolean;
  /** Samples in which the process held at least one connection to port 443. */
  tlsSamples: number;
  tlsSockets: Set<string>;
  otherSockets: Set<string>;
  remotes: Set<string>;
  /** Without root: the process's UID owns a port-443 connection. */
  uidHasTlsSocket: boolean;
  libraries: Set<string>;
  preloadedLibraries: Set<string>;
  /** Code is executed straight from an APK, where maps shows no library name. */
  runsCodeFromApk: boolean;
}

/** Merges samples into observations, one per process instance (pid + uid + name). */
export class TlsProcessTracker {
  private readonly observations = new Map<string, ProcessObservation>();
  private zygotePaths: ReadonlySet<string> = new Set();

  constructor(private readonly classifier: RoleClassifier) {}

  /** Register a process list; returns the rows that are candidates. */
  addProcessList(rows: readonly ProcessRow[]): ProcessObservation[] {
    for (const known of this.observations.values()) known.running = false;
    return rows.flatMap((row) => {
      const role = this.classifier.roleOf(row);
      if (!role) return [];
      const key = `${row.pid}/${row.uid}/${row.name}`;
      const observation = this.observations.get(key) ?? newObservation(row, role);
      observation.running = true;
      this.observations.set(key, observation);
      return [observation];
    });
  }

  /** Remember what zygote maps: every app process inherits it, so it is no evidence. */
  setZygotePaths(paths: Iterable<string>): void {
    this.zygotePaths = new Set(paths);
  }

  /** Merge one root scan into the processes that were just listed. */
  addScan(scan: DeviceScan): void {
    const connected = scan.sockets.filter(isConnectedRemotely);
    for (const observation of this.running()) {
      const inodes = scan.fds.get(observation.row.pid)?.inodes;
      if (inodes) addSockets(observation, connected.filter((socket) => inodes.has(socket.inode)));
      for (const file of scan.maps.get(observation.row.pid)?.paths ?? []) this.addMappedFile(observation, file);
    }
  }

  /** Without root only the UID of a socket is known, never the process. */
  addUidSockets(sockets: readonly SocketRow[]): void {
    const uids = new Set(sockets.filter((s) => isConnectedRemotely(s) && isTlsPort(s)).map((s) => s.uid));
    for (const observation of this.running()) {
      if (uids.has(observation.row.uid)) observation.uidHasTlsSocket = true;
    }
  }

  all(): ProcessObservation[] {
    return [...this.observations.values()];
  }

  private running(): ProcessObservation[] {
    return this.all().filter((observation) => observation.running);
  }

  private addMappedFile(observation: ProcessObservation, file: string): void {
    const name = path.posix.basename(file);
    if (name.endsWith('.apk')) observation.runsCodeFromApk = true;
    if (!libraryFamilyFromModule(name)) return;
    const isPreloaded = this.zygotePaths.has(file) || PRELOADED_PREFIXES.some((prefix) => file.startsWith(prefix));
    (isPreloaded ? observation.preloadedLibraries : observation.libraries).add(name);
  }
}

function newObservation(row: ProcessRow, role: ProcessRole): ProcessObservation {
  return {
    row, role, running: true, tlsSamples: 0, tlsSockets: new Set(), otherSockets: new Set(), remotes: new Set(),
    uidHasTlsSocket: false, libraries: new Set(), preloadedLibraries: new Set(), runsCodeFromApk: false,
  };
}

function addSockets(observation: ProcessObservation, sockets: readonly SocketRow[]): void {
  const tls = sockets.filter(isTlsPort);
  if (tls.length > 0) observation.tlsSamples += 1;
  for (const socket of tls) observation.tlsSockets.add(socketEvidence(socket));
  for (const socket of sockets) {
    if (!isTlsPort(socket)) observation.otherSockets.add(socketEvidence(socket));
  }
  // Port-443 peers first, so the cap never hides them behind other traffic.
  for (const socket of [...tls, ...sockets]) {
    if (observation.remotes.size < MAX_REMOTES) observation.remotes.add(formatRemote(socket));
  }
}

function socketEvidence(socket: SocketRow): string {
  return `net:${socket.transport === 'udp' ? 'udp-connected' : 'tcp'}:${socket.remotePort}`;
}

function formatRemote({ remoteAddress, remotePort, transport }: SocketRow): string {
  const host = remoteAddress.includes(':') ? `[${remoteAddress}]` : remoteAddress;
  return `${host}:${remotePort}/${transport}`;
}

// ---------------------------------------------------------------------------
// Ranking
// ---------------------------------------------------------------------------

export interface TlsProcessCandidate {
  pid: number;
  process: string;
  uid: number;
  role: ProcessRole;
  /** False for processes that also serve other apps: their traffic cannot be tied to this app. */
  attributable: boolean;
  /** Held a port-443 connection itself AND maps a TLS library. */
  confirmed: boolean;
  confidence: Confidence;
  running: boolean;
  tls_samples: number;
  remotes: string[];
  /** TLS libraries this process loaded itself. */
  tls_libraries: string[];
  library_families: string[];
  evidence: string[];
}

/**
 * high: own port-443 connection plus a TLS library; medium: own port-443 connection, no library
 * seen; low: only indirect hints (library loaded, other remote port, UID-level socket); none: nothing.
 */
export function confidenceOf(o: ProcessObservation): Confidence {
  if (o.tlsSockets.size > 0) return o.libraries.size + o.preloadedLibraries.size > 0 ? 'high' : 'medium';
  return o.libraries.size > 0 || o.otherSockets.size > 0 || o.uidHasTlsSocket ? 'low' : 'none';
}

function toCandidate(o: ProcessObservation): TlsProcessCandidate {
  const confidence = confidenceOf(o);
  const families = [...o.libraries, ...o.preloadedLibraries].flatMap((name) => libraryFamilyFromModule(name) ?? []);
  return {
    pid: o.row.pid,
    process: o.row.name,
    uid: o.row.uid,
    role: o.role,
    attributable: ATTRIBUTABLE_ROLES.has(o.role),
    confirmed: confidence === 'high',
    confidence,
    running: o.running,
    tls_samples: o.tlsSamples,
    remotes: [...o.remotes],
    tls_libraries: [...o.libraries].sort(),
    library_families: [...new Set(families)].sort(),
    evidence: evidenceOf(o),
  };
}

function evidenceOf(o: ProcessObservation): string[] {
  return [
    ...o.tlsSockets,
    ...o.otherSockets,
    ...(o.uidHasTlsSocket ? ['net:uid-attributed'] : []),
    ...[...o.libraries].sort().map((name) => `tls_lib:${name}`),
    ...[...o.preloadedLibraries].sort().map((name) => `tls_lib_preloaded:${name}`),
    ...(o.runsCodeFromApk ? ['maps:code_in_apk'] : []),
  ];
}

/** Processes that cannot carry the app's traffic unless they hold a connection themselves. */
function isListed(o: ProcessObservation): boolean {
  if (ATTRIBUTABLE_ROLES.has(o.role) && !isIsolatedUid(o.row.uid)) return true;
  return o.tlsSockets.size > 0;
}

/** The app's own processes first, then by confidence, still running, persistence, role and name. */
export function rankCandidates(observations: readonly ProcessObservation[]): TlsProcessCandidate[] {
  return observations.filter(isListed).map(toCandidate).sort(compareCandidates);
}

function compareCandidates(a: TlsProcessCandidate, b: TlsProcessCandidate): number {
  return (
    Number(b.attributable) - Number(a.attributable) ||
    CONFIDENCE_ORDER.indexOf(a.confidence) - CONFIDENCE_ORDER.indexOf(b.confidence) ||
    Number(b.running) - Number(a.running) ||
    b.tls_samples - a.tls_samples ||
    ROLE_ORDER.indexOf(a.role) - ROLE_ORDER.indexOf(b.role) ||
    a.process.localeCompare(b.process) ||
    a.pid - b.pid
  );
}

/** Running processes of the app that were seen holding a port-443 connection, best first. */
export function tlsCarriers(candidates: readonly TlsProcessCandidate[]): TlsProcessCandidate[] {
  return candidates.filter((c) => c.attributable && c.running && c.tls_samples > 0);
}
