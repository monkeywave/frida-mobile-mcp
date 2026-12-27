/**
 * Device-side scan behind `find_tls_process`: the one fixed read-only shell command and the pure
 * parsers of its output (`ps`, `pm list packages -U`, /proc/net/{tcp,tcp6,udp,udp6},
 * /proc/<pid>/fd, /proc/<pid>/maps). Nothing here talks to a device.
 *
 * The approach follows tlsLibHunter's process discovery (used by friTap's `--discover`): the
 * socket tables name the owning UID and inode but no PID; the PID comes from the
 * `socket:[<inode>]` links in /proc/<pid>/fd (needs root).
 */
export const PROC_NET_TABLES = ['tcp', 'tcp6', 'udp', 'udp6'] as const;
export type ProcNetTable = (typeof PROC_NET_TABLES)[number];

export const PS_COMMAND = 'ps -A -o PID,UID,NAME';
export const PACKAGE_UIDS_COMMAND = 'pm list packages -U';

/** Process names come from the device (an app can choose them), so their length is bounded. */
const MAX_PROCESS_NAME_CHARS = 255;

export interface ProcessRow {
  pid: number;
  uid: number;
  name: string;
}

/** `ps -A -o PID,UID,NAME` -> rows; the header and malformed lines are skipped. */
export function parseProcessList(out: string): ProcessRow[] {
  return out.split(/\r?\n/).flatMap((line) => {
    const match = /^\s*(\d+)\s+(\d+)\s+(\S.*?)\s*$/.exec(line);
    return match ? [{ pid: Number(match[1]), uid: Number(match[2]), name: match[3].slice(0, MAX_PROCESS_NAME_CHARS) }] : [];
  });
}

/** `pm list packages -U` -> package -> UIDs (one per Android user: `uid:10156,1010156`). */
export function parsePackageUids(out: string): Map<string, number[]> {
  const uids = new Map<string, number[]>();
  for (const line of out.split(/\r?\n/)) {
    const match = /^package:(\S+)\s+uid:(\d+(?:,\d+)*)\s*$/.exec(line.trim());
    if (match) uids.set(match[1], match[2].split(',').map(Number));
  }
  return uids;
}

// ---------------------------------------------------------------------------
// Scan command
// ---------------------------------------------------------------------------

function pidWords(pids: readonly number[]): string {
  for (const pid of pids) {
    if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error(`Invalid PID in device scan: ${pid}`);
  }
  return pids.join(' ');
}

/** What one scan reads besides the socket tables; both parts need root. */
export interface ScanRequest {
  /** Processes whose socket fds are listed. */
  fdPids: readonly number[];
  /** Processes whose executable file mappings are listed. */
  mapsPids: readonly number[];
}

/**
 * Build the scan command. Only integer PIDs are interpolated. Sections start with `NET <table>`,
 * `PID <pid>` and `MAPS <pid>`; `FDS <n>` counts the visible fds (0 = unreadable) and `GONE` marks
 * a process that exited during the scan. Reads only.
 */
export function buildScanCommand({ fdPids, mapsPids }: ScanRequest): string {
  const parts = [`for t in ${PROC_NET_TABLES.join(' ')}; do echo "NET $t"; cat /proc/net/$t 2>/dev/null; done`];
  if (fdPids.length > 0) {
    parts.push(
      `for p in ${pidWords(fdPids)}; do echo "PID $p"; echo "FDS $(ls /proc/$p/fd 2>/dev/null | wc -l)"; ` +
        'ls -l /proc/$p/fd 2>/dev/null | grep -o "socket:\\[[0-9]*\\]"; [ -d /proc/$p ] || echo GONE; done',
    );
  }
  if (mapsPids.length > 0) {
    // Executable mappings only (r-xp, or --xp for execute-only text on Android 10+).
    parts.push(
      `for p in ${pidWords(mapsPids)}; do echo "MAPS $p"; ` +
        'grep " ..x[ps] " /proc/$p/maps 2>/dev/null | grep -E "[.](so|apk)"; [ -d /proc/$p ] || echo GONE; done',
    );
  }
  return `${parts.join('; ')}; true`;
}

// ---------------------------------------------------------------------------
// Scan output
// ---------------------------------------------------------------------------

export type SectionStatus = 'ok' | 'denied' | 'gone';

export interface FdListing {
  status: SectionStatus;
  inodes: Set<number>;
}

export interface MapsListing {
  status: SectionStatus;
  /** Files with executable mappings (.so libraries and APKs). */
  paths: Set<string>;
}

export interface DeviceScan {
  sockets: SocketRow[];
  /** Socket tables without even a header line. */
  unreadableTables: ProcNetTable[];
  fds: Map<number, FdListing>;
  maps: Map<number, MapsListing>;
}

interface ScanSection {
  kind: 'NET' | 'PID' | 'MAPS';
  key: string;
  lines: string[];
}

function splitSections(out: string): ScanSection[] {
  const sections: ScanSection[] = [];
  for (const line of out.split(/\r?\n/)) {
    const header = /^(NET|PID|MAPS) (\w+)$/.exec(line);
    if (header) sections.push({ kind: header[1] as ScanSection['kind'], key: header[2], lines: [] });
    else sections.at(-1)?.lines.push(line);
  }
  return sections;
}

/** Parse the output of `buildScanCommand` (also when it was cut short). */
export function parseScanOutput(out: string): DeviceScan {
  const scan: DeviceScan = { sockets: [], unreadableTables: [...PROC_NET_TABLES], fds: new Map(), maps: new Map() };
  for (const { kind, key, lines } of splitSections(out)) {
    if (kind === 'PID') scan.fds.set(Number(key), parseFdSection(lines));
    else if (kind === 'MAPS') scan.maps.set(Number(key), parseMapsSection(lines));
    else addSocketTable(scan, key as ProcNetTable, lines);
  }
  return scan;
}

function addSocketTable(scan: DeviceScan, table: ProcNetTable, lines: string[]): void {
  if (!lines.some((line) => line.includes('local_address'))) return;
  scan.unreadableTables = scan.unreadableTables.filter((name) => name !== table);
  scan.sockets.push(...lines.flatMap((line) => parseSocketRow(line, table) ?? []));
}

function parseFdSection(lines: string[]): FdListing {
  const inodes = new Set<number>();
  let visibleFds = 0;
  for (const line of lines) {
    const inode = /^socket:\[(\d+)\]$/.exec(line.trim());
    if (inode) inodes.add(Number(inode[1]));
    const count = /^FDS\s+(\d+)$/.exec(line.trim());
    if (count) visibleFds = Number(count[1]);
  }
  return { status: sectionStatus(lines, visibleFds > 0), inodes };
}

function parseMapsSection(lines: string[]): MapsListing {
  const paths = new Set(lines.flatMap((line) => parseMapsPath(line) ?? []));
  // Every live app process maps system libraries, so an empty listing means it was not readable.
  return { status: sectionStatus(lines, paths.size > 0), paths };
}

function sectionStatus(lines: string[], readable: boolean): SectionStatus {
  if (readable) return 'ok';
  return lines.some((line) => line.trim() === 'GONE') ? 'gone' : 'denied';
}

/** Path of an executable file mapping (`<range> r-xp <offset> <dev> <inode> <path>`), else null. */
export function parseMapsPath(line: string): string | null {
  const match = /^[0-9a-f]+-[0-9a-f]+\s+..x[ps]\s+\S+\s+\S+\s+\d+\s+(\/.*)$/.exec(line.trim());
  return match ? match[1].replace(/ \(deleted\)$/, '') : null;
}

// ---------------------------------------------------------------------------
// /proc/net rows
// ---------------------------------------------------------------------------

export interface SocketRow {
  transport: 'tcp' | 'udp';
  remoteAddress: string;
  remotePort: number;
  /** Kernel socket state (hex), e.g. `01` = ESTABLISHED. */
  state: string;
  uid: number;
  inode: number;
}

/** Columns of a /proc/net row after splitting on whitespace. */
const COLUMN = { slot: 0, remote: 2, state: 3, uid: 7, inode: 9 } as const;

export function parseSocketRow(line: string, table: ProcNetTable): SocketRow | null {
  const columns = line.trim().split(/\s+/);
  if (columns.length <= COLUMN.inode || !/^\d+:$/.test(columns[COLUMN.slot])) return null;
  const [addressHex, portHex] = columns[COLUMN.remote].split(':');
  const remoteAddress = decodeProcNetAddress(addressHex);
  const uid = Number(columns[COLUMN.uid]);
  const inode = Number(columns[COLUMN.inode]);
  if (remoteAddress === null || !/^[0-9A-Fa-f]{4}$/.test(portHex ?? '') || !Number.isInteger(uid) || !Number.isInteger(inode)) return null;
  return { transport: table.startsWith('tcp') ? 'tcp' : 'udp', remoteAddress, remotePort: Number.parseInt(portHex, 16), state: columns[COLUMN.state], uid, inode };
}

/**
 * Decode a /proc/net address: 32-bit words in host (little-endian) order, 1 for IPv4 and 4 for
 * IPv6. IPv4-mapped IPv6 is shown as dotted IPv4. Null when malformed.
 */
export function decodeProcNetAddress(hex: string): string | null {
  if (!/^(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{32})$/.test(hex)) return null;
  const words = hex.match(/.{8}/g) as string[];
  const bytes = words.flatMap((word) => [...Buffer.from(word, 'hex')].reverse());
  if (bytes.length === 4) return bytes.join('.');
  const isMapped = bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  return isMapped ? bytes.slice(12).join('.') : formatIpv6(bytes);
}

function formatIpv6(bytes: number[]): string {
  const groups = Array.from({ length: 8 }, (_, i) => ((bytes[2 * i] << 8) | bytes[2 * i + 1]).toString(16));
  // The URL parser applies the canonical zero compression.
  return new URL(`http://[${groups.join(':')}]/`).hostname.slice(1, -1);
}

const TCP_ESTABLISHED = '01';
/** The peer closed first; the connection was established and the process still holds it. */
const TCP_CLOSE_WAIT = '08';

/** Socket owned by a process and connected to a peer off the device (a connect()ed one for UDP). */
export function isConnectedRemotely(row: SocketRow): boolean {
  if (row.inode === 0 || row.remotePort === 0 || isLocalAddress(row.remoteAddress)) return false;
  return row.state === TCP_ESTABLISHED || (row.transport === 'tcp' && row.state === TCP_CLOSE_WAIT);
}

function isLocalAddress(address: string): boolean {
  return address === '::1' || address === '::' || address === '0.0.0.0' || address.startsWith('127.');
}

/** HTTPS over TCP, or QUIC over UDP. */
export function isTlsPort(row: SocketRow): boolean {
  return row.remotePort === 443;
}
