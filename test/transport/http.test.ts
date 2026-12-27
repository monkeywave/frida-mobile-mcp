import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { request as httpRequest } from 'node:http';
import { networkInterfaces, tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import {
  startHttpServer,
  isLoopbackHost,
  allowedHostHeaders,
  isAllowedHostHeader,
  isAllowedOrigin,
  checkBearerToken,
  assertHttpOptions,
  type HttpServerHandle,
} from '../../src/transport/http.js';
import { McpServer } from '@modelcontextprotocol/server';
import { createSessionServer, DEFAULT_CONFIG } from '../../src/lib.js';
import { getState } from '../../src/state.js';

const TOKEN = 'test-token-123';
const INITIALIZE_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } },
});

interface RawResponse {
  status: number;
  body: string;
}

function rawPost(port: number, headers: Record<string, string>, body = INITIALIZE_BODY, method = 'POST'): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port,
        path: '/mcp',
        method,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          ...headers,
        },
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

describe('http transport helpers', () => {
  it('recognises loopback hosts', () => {
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('localhost')).toBe(true);
    expect(isLoopbackHost('::1')).toBe(true);
    expect(isLoopbackHost('0.0.0.0')).toBe(false);
    expect(isLoopbackHost('192.168.1.5')).toBe(false);
  });

  it('builds allowed host headers for loopback binds', () => {
    const allowed = allowedHostHeaders('127.0.0.1', 4321);
    expect(allowed).toContain('localhost:4321');
    expect(allowed).toContain('127.0.0.1:4321');
    expect(allowed).toContain('[::1]:4321');
  });

  it('accepts own interface IPs and loopback names, but no other names, for wildcard binds', () => {
    const own = Object.values(networkInterfaces()).flatMap((addresses) => addresses ?? []);
    expect(own.length).toBeGreaterThan(0);
    for (const bindHost of ['0.0.0.0', '::']) {
      const allowed = allowedHostHeaders(bindHost, 4321);
      for (const { address, family } of own) {
        const host = family === 'IPv6' ? `[${address}]` : address;
        expect(allowed).toContain(host);
        expect(allowed).toContain(`${host}:4321`);
      }
      expect(allowed).toEqual(expect.arrayContaining(['localhost', 'localhost:4321', '127.0.0.1:4321', '[::1]:4321']));
      expect(allowed).not.toContain('evil.example.com');
    }
  });

  it('does not accept other interface IPs when bound to a specific address', () => {
    expect(allowedHostHeaders('192.0.2.5', 4321)).toEqual(['192.0.2.5', '192.0.2.5:4321']);
  });

  it('adds configured hosts case-insensitively, honouring an explicit port', () => {
    const allowed = allowedHostHeaders('127.0.0.1', 4321, ['MCP.Example.com', 'proxy.example.com:8443', '2001:db8::1']);
    expect(isAllowedHostHeader('mcp.EXAMPLE.com', allowed)).toBe(true);
    expect(isAllowedHostHeader('mcp.example.com:4321', allowed)).toBe(true);
    expect(isAllowedHostHeader('mcp.example.com:9999', allowed)).toBe(false);
    expect(isAllowedHostHeader('proxy.example.com:8443', allowed)).toBe(true);
    expect(isAllowedHostHeader('proxy.example.com', allowed)).toBe(false);
    expect(isAllowedHostHeader('[2001:db8::1]:4321', allowed)).toBe(true);
    expect(isAllowedOrigin('https://mcp.example.com', allowed)).toBe(true);
  });

  it('validates origins against the allowed hosts', () => {
    const allowed = allowedHostHeaders('127.0.0.1', 4321);
    expect(isAllowedOrigin(undefined, allowed)).toBe(true);
    expect(isAllowedOrigin('http://localhost:4321', allowed)).toBe(true);
    expect(isAllowedOrigin('http://evil.example.com', allowed)).toBe(false);
    expect(isAllowedOrigin('not a url', allowed)).toBe(false);
  });

  it('checks bearer tokens in constant time', () => {
    expect(checkBearerToken('Bearer secret', 'secret')).toBe(true);
    expect(checkBearerToken('bearer secret', 'secret')).toBe(true);
    expect(checkBearerToken('Bearer nope', 'secret')).toBe(false);
    expect(checkBearerToken(undefined, 'secret')).toBe(false);
  });

  it('rejects blank bearer tokens and tolerates surrounding whitespace', () => {
    expect(checkBearerToken('Bearer    ', 'secret')).toBe(false);
    expect(checkBearerToken('Bearer   secret  ', 'secret')).toBe(true);
  });

  it('rejects pathological whitespace headers in linear time (ReDoS regression)', () => {
    // A mid-header line break makes `$` fail, forcing the old /^Bearer\s+(.+)$/ to backtrack quadratically.
    const header = 'Bearer ' + ' '.repeat(50_000) + '!\n!';
    const started = performance.now();
    expect(checkBearerToken(header, 'secret')).toBe(false);
    expect(performance.now() - started).toBeLessThan(100);
  });

  it('refuses non-loopback binds without a token', () => {
    expect(() => assertHttpOptions({ host: '0.0.0.0' })).toThrow(/token/);
    expect(() => assertHttpOptions({ host: '0.0.0.0', token: 'x' })).not.toThrow();
    expect(() => assertHttpOptions({ host: '127.0.0.1' })).not.toThrow();
  });

  it('refuses allowed hosts without a token even on loopback', () => {
    const allowedHosts = ['mcp.example.com'];
    expect(() => assertHttpOptions({ host: '127.0.0.1', allowedHosts })).toThrow(/without a token/);
    expect(() => assertHttpOptions({ host: '127.0.0.1', allowedHosts, token: 'x' })).not.toThrow();
    expect(() => assertHttpOptions({ host: '127.0.0.1', allowedHosts: [] })).not.toThrow();
  });

  it.each(['https://mcp.example.com', 'mcp.example.com/mcp', '*.example.com', 'a b', 'host:port', ''])(
    'rejects the malformed allowed host "%s"',
    (entry) => {
      expect(() => assertHttpOptions({ host: '127.0.0.1', token: 'x', allowedHosts: [entry] })).toThrow(/Invalid allowed host/);
    },
  );
});

describe('startHttpServer', () => {
  let handle: HttpServerHandle;

  beforeAll(async () => {
    const config = { ...DEFAULT_CONFIG, auditLogPath: join(tmpdir(), 'frida-mcp-http-test-audit.jsonl') };
    handle = await startHttpServer({
      host: '127.0.0.1',
      port: 0,
      token: TOKEN,
      createSessionServer: () => createSessionServer({ config }),
    });
  });

  afterAll(async () => {
    await handle.close();
  });

  it('listens on an ephemeral loopback port at /mcp', () => {
    expect(handle.port).toBeGreaterThan(0);
    expect(handle.url).toBe(`http://127.0.0.1:${handle.port}/mcp`);
  });

  it('serves initialize and tools/list to an SDK client, then ends the session on DELETE', async () => {
    const transport = new StreamableHTTPClientTransport(new URL(handle.url), {
      requestInit: { headers: { Authorization: `Bearer ${TOKEN}` } },
    });
    const client = new Client({ name: 'http-test', version: '0.0.0' });
    await client.connect(transport);
    expect(handle.sessionCount()).toBe(1);

    const { tools } = await client.listTools();
    expect(tools.length).toBeGreaterThanOrEqual(30);
    expect(tools.map((t) => t.name)).toContain('get_status');

    await transport.terminateSession();
    expect(handle.sessionCount()).toBe(0);
    await client.close();
  });

  it('rejects requests without a bearer token with 401', async () => {
    const res = await rawPost(handle.port, {});
    expect(res.status).toBe(401);
  });

  it('rejects a wrong bearer token with 401', async () => {
    const res = await rawPost(handle.port, { Authorization: 'Bearer wrong' });
    expect(res.status).toBe(401);
  });

  it('rejects a foreign Host header with 403', async () => {
    const res = await rawPost(handle.port, { Authorization: `Bearer ${TOKEN}`, Host: 'evil.example.com' });
    expect(res.status).toBe(403);
  });

  it('rejects a foreign Origin header with 403', async () => {
    const res = await rawPost(handle.port, { Authorization: `Bearer ${TOKEN}`, Origin: 'http://evil.example.com' });
    expect(res.status).toBe(403);
  });

  it('returns 404 for an unknown session id', async () => {
    const res = await rawPost(handle.port, { Authorization: `Bearer ${TOKEN}`, 'Mcp-Session-Id': 'does-not-exist' });
    expect(res.status).toBe(404);
  });

  it('returns 400 for a non-initialize request without a session', async () => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const res = await rawPost(handle.port, { Authorization: `Bearer ${TOKEN}` }, body);
    expect(res.status).toBe(400);
  });
});

describe('startHttpServer on a wildcard bind', () => {
  const auth = { Authorization: `Bearer ${TOKEN}` };
  // Falls back to loopback on a machine without a network; the Host rules are the same.
  const ownAddress =
    Object.values(networkInterfaces())
      .flatMap((addresses) => addresses ?? [])
      .find(({ family, internal }) => family === 'IPv4' && !internal)?.address ?? '127.0.0.1';
  let handle: HttpServerHandle;

  beforeAll(async () => {
    const config = { ...DEFAULT_CONFIG, auditLogPath: join(tmpdir(), 'frida-mcp-http-test-audit.jsonl') };
    handle = await startHttpServer({
      host: '0.0.0.0',
      port: 0,
      token: TOKEN,
      allowedHosts: ['MCP.example.com'],
      createSessionServer: () => createSessionServer({ config }),
    });
  });

  afterAll(async () => {
    await handle.close();
  });

  it('accepts an own interface IP as Host, with and without the port', async () => {
    expect((await rawPost(handle.port, { ...auth, Host: `${ownAddress}:${handle.port}` })).status).toBe(200);
    expect((await rawPost(handle.port, { ...auth, Host: ownAddress })).status).toBe(200);
  });

  it('accepts loopback names and configured hosts', async () => {
    expect((await rawPost(handle.port, { ...auth, Host: `localhost:${handle.port}` })).status).toBe(200);
    expect((await rawPost(handle.port, { ...auth, Host: 'mcp.example.com' })).status).toBe(200);
  });

  it('rejects unknown host names and foreign IPs with 403', async () => {
    expect((await rawPost(handle.port, { ...auth, Host: `rebind.example.net:${handle.port}` })).status).toBe(403);
    expect((await rawPost(handle.port, { ...auth, Host: `192.0.2.77:${handle.port}` })).status).toBe(403);
  });

  it('still requires the token for an accepted Host', async () => {
    expect((await rawPost(handle.port, { Host: `${ownAddress}:${handle.port}` })).status).toBe(401);
  });
});

describe('HTTP session lifecycle', () => {
  const MINUTE = 60_000;
  let handle: HttpServerHandle;
  let servers: McpServer[];
  let finishTool: () => void;

  /** A session server with one tool, `slow`, that runs until `finishTool()`. */
  function createTestServer(): McpServer {
    const server = new McpServer({ name: 'test', version: '0' }, { capabilities: { tools: {} } });
    const done = new Promise<void>((resolve) => (finishTool = resolve));
    server.registerTool('slow', { description: 'slow' }, async () => {
      await done;
      return { content: [{ type: 'text' as const, text: 'done' }] };
    });
    vi.spyOn(server, 'close');
    servers.push(server);
    return server;
  }

  async function start(sessionIdleTimeoutMinutes?: number): Promise<void> {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'performance'] });
    servers = [];
    handle = await startHttpServer({ host: '127.0.0.1', port: 0, sessionIdleTimeoutMinutes, createSessionServer: createTestServer });
  }

  function open(method: string, body?: unknown, sessionId?: string, accept = 'application/json, text/event-stream') {
    const abort = new AbortController();
    const response = fetch(handle.url, {
      method,
      signal: abort.signal,
      headers: {
        'Content-Type': 'application/json',
        Accept: accept,
        ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
      },
      body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    });
    return { abort: () => abort.abort(), response };
  }

  async function initialize(): Promise<string> {
    const res = await open('POST', INITIALIZE_BODY).response;
    await res.text();
    await settle();
    return res.headers.get('mcp-session-id') as string;
  }

  /** Let real socket events (response close, client disconnect) reach the server. */
  const settle = () => new Promise((resolve) => setTimeout(resolve, 50));
  const callSlow = { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'slow', arguments: {} } };

  afterEach(async () => {
    finishTool?.();
    await handle.close();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('closes a session after the default 60 idle minutes and answers 404 afterwards', async () => {
    await start();
    const id = await initialize();
    vi.advanceTimersByTime(59 * MINUTE);
    expect(handle.sessionCount()).toBe(1);
    vi.advanceTimersByTime(2 * MINUTE);
    expect(handle.sessionCount()).toBe(0);
    expect(servers[0].close).toHaveBeenCalledTimes(1);
    expect((await open('POST', { jsonrpc: '2.0', id: 2, method: 'tools/list' }, id).response).status).toBe(404);
  });

  it('restarts the idle period on every request', async () => {
    await start(10);
    const id = await initialize();
    vi.advanceTimersByTime(9 * MINUTE);
    await (await open('POST', { jsonrpc: '2.0', id: 2, method: 'tools/list' }, id).response).text();
    await settle();
    vi.advanceTimersByTime(9 * MINUTE);
    expect(handle.sessionCount()).toBe(1);
    vi.advanceTimersByTime(2 * MINUTE);
    expect(handle.sessionCount()).toBe(0);
  });

  it('keeps a session with an open SSE stream, and reaps it once the stream is gone', async () => {
    await start(10);
    const id = await initialize();
    const stream = open('GET', undefined, id, 'text/event-stream');
    expect((await stream.response).status).toBe(200);
    vi.advanceTimersByTime(100 * MINUTE);
    expect(handle.sessionCount()).toBe(1);
    stream.abort();
    await settle();
    vi.advanceTimersByTime(11 * MINUTE);
    expect(handle.sessionCount()).toBe(0);
  });

  it('keeps a session whose request still runs after the client disconnected', async () => {
    await start(10);
    const id = await initialize();
    const call = open('POST', callSlow, id);
    call.response.catch(() => undefined);
    await settle();
    call.abort();
    await settle();
    vi.advanceTimersByTime(100 * MINUTE);
    expect(handle.sessionCount()).toBe(1);
    finishTool();
    await settle();
    vi.advanceTimersByTime(11 * MINUTE);
    expect(handle.sessionCount()).toBe(0);
  });

  it('does not count a cancelled request as running', async () => {
    await start(10);
    const id = await initialize();
    const call = open('POST', callSlow, id);
    call.response.catch(() => undefined);
    await settle();
    const cancelled = { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 7 } };
    expect((await open('POST', cancelled, id).response).status).toBe(202);
    call.abort();
    await settle();
    vi.advanceTimersByTime(11 * MINUTE);
    expect(handle.sessionCount()).toBe(0);
  });

  it('never reaps with a timeout of 0', async () => {
    await start(0);
    await initialize();
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(10_000 * MINUTE);
    expect(handle.sessionCount()).toBe(1);
  });

  it('stops the reaper on close', async () => {
    await start(10);
    expect(vi.getTimerCount()).toBe(1);
    await handle.close();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('closes the server of an initialize the transport rejects', async () => {
    await start(10);
    const res = await open('POST', INITIALIZE_BODY, undefined, 'application/json').response;
    expect(res.status).toBe(406);
    await settle();
    expect(handle.sessionCount()).toBe(0);
    expect(servers[0].close).toHaveBeenCalledTimes(1);
  });

  it('closes the server when connecting it fails', async () => {
    await start(10);
    vi.spyOn(McpServer.prototype, 'connect').mockRejectedValueOnce(new Error('boom'));
    expect((await open('POST', INITIALIZE_BODY).response).status).toBe(500);
    expect(servers[0].close).toHaveBeenCalledTimes(1);
  });

  it('leaves the process-global Frida sessions attached when it reaps', async () => {
    const state = getState();
    const detach = vi.fn();
    state.sessions.set('frida-1', { session: { detach } } as never);
    try {
      const config = { ...DEFAULT_CONFIG, auditLogPath: join(tmpdir(), 'frida-mcp-http-test-audit.jsonl') };
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'performance'] });
      handle = await startHttpServer({
        host: '127.0.0.1', port: 0, sessionIdleTimeoutMinutes: 10, createSessionServer: () => createSessionServer({ config }),
      });
      await initialize();
      vi.advanceTimersByTime(11 * MINUTE);
      await settle();
      expect(handle.sessionCount()).toBe(0);
      expect(detach).not.toHaveBeenCalled();
      expect(getState().sessions.has('frida-1')).toBe(true);
    } finally {
      state.sessions.delete('frida-1');
    }
  });
});
