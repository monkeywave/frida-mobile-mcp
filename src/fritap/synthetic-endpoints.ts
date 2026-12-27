/**
 * Synthetic endpoints for plaintext records that carry no socket addresses.
 *
 * friTap >= 2.7 keeps records of connections without a socket fd (Chromium/Cronet memory BIOs) and
 * leaves the address fields out; its host derives a tuple from the TLS client_random. The derivation
 * here is the same (friTap/synthetic_endpoints.py): blake2s(client_random) picks a client in
 * 198.18.0.0/16 and a server in 198.19.0.0/16 (RFC 2544 benchmark range, never a real peer), port
 * 443, so both tools show one connection under one tuple. Unlike friTap's host, a real address
 * reported by a later record of the connection is shown as is and not replaced by the first tuple.
 */
import { createHash, getHashes } from 'node:crypto';
import type { RecordDirection } from './direction.js';
import type { DatalogEndpoints } from './pcap-writer.js';

const CLIENT_RANDOM = /^[0-9a-f]{64}$/;
const UNSPECIFIED_ADDRESS = /^[0.:]*$/;
const EPHEMERAL_PORT_BASE = 49_152;
const EPHEMERAL_PORT_SPAN = 16_384;
const SERVER_PORT = 443;
/** blake2s matches friTap; sha256 keeps tuples stable on Node builds whose crypto lacks it. */
const TUPLE_HASH = getHashes().includes('blake2s256') ? 'blake2s256' : 'sha256';

/** `client_random` as lower-case 64-char hex; null for anything else (some hooks send placeholders like "???"). */
export function normaliseClientRandom(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const candidate = value.trim().toLowerCase();
  return CLIENT_RANDOM.test(candidate) ? candidate : null;
}

/**
 * Stable endpoints for a record without addresses, oriented by its direction (a read travels server ->
 * client). Null when the record has an address, or neither a client_random nor an ssl_session_id.
 */
export function syntheticEndpoints(
  payload: Record<string, unknown>,
  endpoints: DatalogEndpoints,
  direction: RecordDirection
): DatalogEndpoints | null {
  if (!UNSPECIFIED_ADDRESS.test(endpoints.srcAddr) || !UNSPECIFIED_ADDRESS.test(endpoints.dstAddr)) return null;
  const seed = connectionSeed(payload);
  if (!seed) return null;
  const digest = createHash(TUPLE_HASH).update(seed).digest();
  const client = { addr: `198.18.${digest[0]}.${digest[1]}`, port: EPHEMERAL_PORT_BASE + (digest.readUInt16BE(4) % EPHEMERAL_PORT_SPAN) };
  const server = { addr: `198.19.${digest[2]}.${digest[3]}`, port: SERVER_PORT };
  const [src, dst] = direction === 'read' ? [server, client] : [client, server];
  return { ssFamily: 'AF_INET', srcAddr: src.addr, srcPort: src.port, dstAddr: dst.addr, dstPort: dst.port, transport: endpoints.transport };
}

/** What identifies the connection: the client_random bytes, else the ssl_session_id. */
function connectionSeed(payload: Record<string, unknown>): Buffer | null {
  const clientRandom = normaliseClientRandom(payload.client_random);
  if (clientRandom) return Buffer.from(clientRandom, 'hex');
  const sessionId = payload.ssl_session_id;
  if (typeof sessionId !== 'string' && typeof sessionId !== 'number') return null;
  const text = String(sessionId);
  // Empty or all zeros: the session has no id yet, which would merge unrelated connections.
  return /^0*$/.test(text) ? null : Buffer.from(`ssl_session_id:${text}`, 'utf8');
}
