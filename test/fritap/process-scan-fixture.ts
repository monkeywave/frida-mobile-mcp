/** Realistic /proc, ps and pm output for the find_tls_process tests. */
export const TCP_HEADER = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode';
export const TCP6_HEADER = '  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode';

/** 142.250.74.196 as the kernel prints it in /proc/net/tcp and (IPv4-mapped) /proc/net/tcp6. */
export const PEER_V4 = 'C44AFA8E';
export const PEER_V4_MAPPED = '0000000000000000FFFF0000C44AFA8E';
/** 2001:4860:4860::8888 */
export const PEER_V6 = '60480120000060480000000088880000';

export type Table = 'tcp' | 'tcp6' | 'udp' | 'udp6';

export interface SocketFixture {
  table: Table;
  peer: string;
  port?: number;
  state?: string;
  uid: number;
  inode: number;
}

export function netSection(table: Table, sockets: SocketFixture[]): string {
  const local = table.endsWith('6') ? '0000000000000000FFFF00000F02000A' : '0F02000A';
  const rows = sockets.filter((s) => s.table === table).map((s, i) => {
    const port = (s.port ?? 443).toString(16).toUpperCase().padStart(4, '0');
    return `${String(i).padStart(4)}: ${local}:9C4E ${s.peer}:${port} ${s.state ?? '01'} 00000000:00000000 02:000A2B1C 00000000 ${String(s.uid).padStart(5)}        0 ${s.inode} 2 0000000000000000 21 4 30 10 -1`;
  });
  return [`NET ${table}`, table.endsWith('6') ? TCP6_HEADER : TCP_HEADER, ...rows].join('\n');
}

export function netTables(sockets: SocketFixture[]): string {
  return (['tcp', 'tcp6', 'udp', 'udp6'] as const).map((table) => netSection(table, sockets)).join('\n');
}

export function mapsLines(paths: string[]): string[] {
  return paths.map((p, i) => `7b1c${i}00000-7b1c${i}60000 r-xp 00020000 fd:05 ${1000 + i}                       ${p}`);
}

export function psOutput(rows: Array<[number, number, string]>): string {
  return ['  PID   UID NAME', ...rows.map(([pid, uid, name]) => `${String(pid).padStart(5)} ${String(uid).padStart(5)} ${name}`), ''].join('\n');
}
