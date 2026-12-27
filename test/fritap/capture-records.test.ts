import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

vi.mock('../../src/helpers/logger.js', () => ({
  log: vi.fn(),
  initLogger: vi.fn(),
  audit: vi.fn(),
}));

import { FritapCapture, MAX_RECORD_HEX_BYTES, MAX_TRACKED_LIBRARIES, OTHER_LIBRARIES, UNKNOWN_LIBRARY } from '../../src/fritap/capture.js';

const DATALOG = {
  contentType: 'datalog',
  ss_family: 'AF_INET',
  src_addr: 2130706433,
  src_port: 443,
  dst_addr: 167772161,
  dst_port: 1234,
  ssl_session_id: 'abc',
  protocol: 'tls',
};
const BYTES = Buffer.from('hello');

describe('FritapCapture ABI-3 records', () => {
  let capture: FritapCapture;

  beforeEach(() => {
    capture = new FritapCapture({});
  });

  afterEach(() => {
    capture.close();
  });

  it('labels SSLRead / SSL_read_ex as read (previously mislabelled write)', () => {
    expect(capture.handleSend({ ...DATALOG, function: 'SSLRead' }, BYTES)?.payload.direction).toBe('read');
    expect(capture.handleSend({ ...DATALOG, function: 'SSL_read_ex' }, BYTES)?.payload.direction).toBe('read');
    expect(capture.handleSend({ ...DATALOG, function: 'SSL_write_ex' }, BYTES)?.payload.direction).toBe('write');
  });

  it('prefers the agent-supplied direction and carries library', () => {
    const record = capture.handleSend({ ...DATALOG, function: 'mtproto_hook', direction: 'read', library: 'libssl.so' }, BYTES);
    expect(record?.payload.direction).toBe('read');
    expect(record?.payload.library).toBe('libssl.so');
  });

  it('omits library on ABI-2 payloads', () => {
    const record = capture.handleSend({ ...DATALOG, function: 'SSL_read' }, BYTES);
    expect(record?.payload).not.toHaveProperty('library');
  });

  it('attributes SSL_read/SSL_write records without an agent library to openssl/boringssl (friTap v2.6.5 TLS hooks)', () => {
    const read = capture.handleSend({ ...DATALOG, function: 'SSL_read' }, BYTES);
    capture.handleSend({ ...DATALOG, function: 'SSL_write' }, Buffer.from('ab'));
    expect(read?.payload.library_family).toBe('openssl/boringssl');
    expect(capture.stats.per_library).toEqual({ 'openssl/boringssl': { read: 1, write: 1, bytes: 7 } });
  });

  it('does not add library_family when the agent names the library', () => {
    const record = capture.handleSend({ ...DATALOG, function: 'quiche_stream_recv', library: 'libquiche.so' }, BYTES);
    expect(record?.payload.library).toBe('libquiche.so');
    expect(record?.payload).not.toHaveProperty('library_family');
  });

  it('turns caller_stack into its own record kind', () => {
    const record = capture.handleSend({
      contentType: 'caller_stack', ssl_session_id: 's1', java_frames: ['com.sdk.Net.call'], native_frames: [{ module: 'libssl.so' }],
    }, null);
    expect(record).toEqual({
      type: 'fritap_caller_stack',
      payload: { ssl_session_id: 's1', java_frames: ['com.sdk.Net.call'], native_frames: [{ module: 'libssl.so' }] },
    });
  });

  it('turns platform_report into its own record kind', () => {
    const record = capture.handleSend({ contentType: 'platform_report', platform: 'Android', target: 'android', probe: true, abi: 3 }, null);
    expect(record).toEqual({ type: 'fritap_platform_report', payload: { platform: 'Android', target: 'android', probe: true, abi: 3 } });
  });

  it('keeps other unknown message types as fritap_event', () => {
    const payload = { contentType: 'ipsec_esp_keys', spi: '1' };
    expect(capture.handleSend(payload, null)).toEqual({ type: 'fritap_event', payload });
  });

  it('summarises records per library and direction', () => {
    capture.handleSend({ ...DATALOG, function: 'SSL_read', library: 'libssl.so' }, BYTES);
    capture.handleSend({ ...DATALOG, function: 'SSL_write', library: 'libssl.so' }, Buffer.from('ab'));
    capture.handleSend({ ...DATALOG, function: 'SSL_write', library: 'libssl.so' }, Buffer.from('c'));
    capture.handleSend({ ...DATALOG, function: 'PR_Recv' }, BYTES);
    capture.handleSend({ ...DATALOG, function: 'custom_hook_recv' }, BYTES);
    expect(capture.stats.per_library).toEqual({
      'libssl.so': { read: 1, write: 2, bytes: 8 },
      nss: { read: 1, write: 0, bytes: 5 },
      [UNKNOWN_LIBRARY]: { read: 1, write: 0, bytes: 5 },
    });
    expect(capture.stats.records).toBe(5);
  });

  it('keeps hostile library names as plain keys', () => {
    capture.handleSend({ ...DATALOG, function: 'SSL_read', library: '__proto__' }, BYTES);
    expect(Object.keys(capture.stats.per_library)).toEqual(['__proto__']);
    expect(({} as Record<string, unknown>).read).toBeUndefined();
  });

  it('folds libraries beyond the tracking cap into "other"', () => {
    for (let i = 0; i < MAX_TRACKED_LIBRARIES + 3; i++) {
      capture.handleSend({ ...DATALOG, function: 'SSL_read', library: `lib${i}.so` }, BYTES);
    }
    const keys = Object.keys(capture.stats.per_library);
    expect(keys.length).toBe(MAX_TRACKED_LIBRARIES + 1);
    expect(capture.stats.per_library[OTHER_LIBRARIES]).toEqual({ read: 3, write: 0, bytes: 15 });
  });
});

describe('FritapCapture friTap 2.7 records', () => {
  const RANDOM = 'ab'.repeat(32);
  /** friTap's host tuple for RANDOM (friTap/synthetic_endpoints.py at v2.7.2). */
  const CLIENT = '198.18.106.78:54066';
  const SERVER = '198.19.42.252:443';
  const NO_ADDRESS = { contentType: 'datalog', protocol: 'tls', function: 'SSL_write' };
  const capture = new FritapCapture({});
  const payloadOf = (message: object, data: Buffer | null = BYTES) => capture.handleSend(message, data)!.payload;

  it('includes client_random (lower case) and stream_id (0 is valid) and keeps real addresses', () => {
    const payload = payloadOf({ ...DATALOG, function: 'SSL_read', client_random: RANDOM.toUpperCase(), stream_id: 0 });
    expect(payload).toMatchObject({ client_random: RANDOM, stream_id: 0, src: '127.0.0.1:443', dst: '10.0.0.1:1234' });
    expect(payload).not.toHaveProperty('endpoints_synthetic');
  });

  it('omits absent or placeholder values', () => {
    const payload = payloadOf({ ...DATALOG, function: 'SSL_read', client_random: '???', stream_id: null });
    expect(payload).not.toHaveProperty('client_random');
    expect(payload).not.toHaveProperty('stream_id');
  });

  it('gives address-less records the tuple friTap derives from the client_random, by direction', () => {
    expect(payloadOf({ ...NO_ADDRESS, client_random: RANDOM })).toMatchObject({ src: CLIENT, dst: SERVER, endpoints_synthetic: true });
    expect(payloadOf({ ...NO_ADDRESS, client_random: RANDOM, function: 'SSL_read' })).toMatchObject({ src: SERVER, dst: CLIENT, endpoints_synthetic: true });
    expect(payloadOf({ ...NO_ADDRESS, client_random: 'cd'.repeat(32) }).src).not.toBe(CLIENT);
  });

  it('falls back to a usable ssl_session_id', () => {
    const first = payloadOf({ ...NO_ADDRESS, ssl_session_id: 's1' });
    expect(first.endpoints_synthetic).toBe(true);
    expect(payloadOf({ ...NO_ADDRESS, ssl_session_id: 's1', function: 'SSL_read' })).toMatchObject({ src: first.dst, dst: first.src });
    expect(payloadOf({ ...NO_ADDRESS, ssl_session_id: 's2' }).src).not.toBe(first.src);
  });

  it.each([[undefined], [null], [''], [0], ['0000']])('keeps the unspecified endpoints without any connection id (%j)', (ssl_session_id) => {
    const payload = payloadOf({ ...NO_ADDRESS, ssl_session_id });
    expect(payload).toMatchObject({ src: '0.0.0.0:0', dst: '0.0.0.0:0' });
    expect(payload).not.toHaveProperty('endpoints_synthetic');
  });

  it('keeps the OHTTP plaintext bytes, bounded like datalog records', () => {
    const message = { contentType: 'ohttp_plaintext', direction: 'request', source: 'nss', protocol: 'ohttp' };
    expect(capture.handleSend(message, BYTES)).toEqual({
      type: 'fritap_event',
      payload: { ...message, length: 5, hex: BYTES.toString('hex'), utf8_preview: 'hello', truncated: false },
    });
    const big = payloadOf(message, Buffer.alloc(1000, 0x41));
    expect(big).toMatchObject({ length: 1000, truncated: true });
    expect((big.hex as string).length).toBe(MAX_RECORD_HEX_BYTES * 2);
    expect(capture.handleSend(message, null)?.payload).toEqual(message);
  });

  it('turns request_context into its own record kind', () => {
    const fields = { event: 'start', req_id: 'rc-1', url: 'https://example.com/', method: 'GET', frames: ['a.b.c'], protocol: 'tls' };
    expect(capture.handleSend({ contentType: 'request_context', ...fields }, null)).toEqual({ type: 'fritap_request_context', payload: fields });
  });
});

describe('pcap of address-less records', () => {
  it('writes both directions of a connection as one synthetic stream', () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'fritap-syn-')), 'out.pcap');
    const capture = new FritapCapture({ pcapPath: file });
    const message = { contentType: 'datalog', client_random: 'ab'.repeat(32) };
    capture.handleSend({ ...message, function: 'SSL_write' }, BYTES);
    capture.handleSend({ ...message, function: 'SSL_read' }, BYTES);
    capture.close();
    const pcap = fs.readFileSync(file);
    fs.rmSync(path.dirname(file), { recursive: true, force: true });
    const addresses = (packet: number) => [pcap.subarray(packet + 12, packet + 16).join('.'), pcap.subarray(packet + 16, packet + 20).join('.')];
    const first = 24 + 16;
    const second = first + 20 + 20 + BYTES.length + 16;
    expect(addresses(first)).toEqual(['198.18.106.78', '198.19.42.252']);
    expect(addresses(second)).toEqual(['198.19.42.252', '198.18.106.78']);
  });
});
