import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const { execFile } = vi.hoisted(() => ({ execFile: vi.fn() }));
vi.mock('node:child_process', async (importOriginal) => ({ ...(await importOriginal<typeof import('node:child_process')>()), execFile }));
vi.mock('../../src/helpers/logger.js', () => ({ log: vi.fn(), initLogger: vi.fn(), audit: vi.fn() }));

import { log } from '../../src/helpers/logger.js';
import { buildFritapConfigBatch, locateFritapAgent } from '../../src/fritap/agent-loader.js';
import { loadDefaultPatterns, mergePatterns, patternsForAgent } from '../../src/fritap/default-patterns.js';

let packageDir: string;
let patternsDir: string;

beforeEach(() => {
  packageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fritap-patterns-'));
  patternsDir = path.join(packageDir, 'patterns');
  fs.mkdirSync(patternsDir);
});

afterEach(() => fs.rmSync(packageDir, { recursive: true, force: true }));

function write(name: string, content: unknown): void {
  fs.writeFileSync(path.join(patternsDir, name), typeof content === 'string' ? content : JSON.stringify(content));
}

describe('loadDefaultPatterns', () => {
  it('merges default_patterns.json first, then the other default files by name', () => {
    write('default_patterns.json', { _meta: { v: 'base', keep: 1 }, openssl: { linux: ['base'] } });
    write('default_mtproto.json', { _meta: { v: 'mtproto' }, tgnet: { android: ['m'] } });
    write('default_a.json', { _meta: { v: 'a' } });
    write('user_patterns.json', { _meta: { v: 'ignored' } });
    expect(loadDefaultPatterns(patternsDir)).toEqual({
      patterns: { _meta: { v: 'mtproto', keep: 1 }, openssl: { linux: ['base'] }, tgnet: { android: ['m'] } },
      warnings: [],
    });
  });

  it.each([['invalid JSON', '{ nope'], ['not an object', '[1]']])('skips a malformed file with a warning (%s)', (_label, content) => {
    write('default_patterns.json', content);
    write('default_mtproto.json', { tgnet: {} });
    const result = loadDefaultPatterns(patternsDir);
    expect(result.patterns).toEqual({ tgnet: {} });
    expect(result.warnings).toEqual([expect.stringContaining('default_patterns.json')]);
    expect(log).toHaveBeenCalledWith('warn', result.warnings[0]);
  });

  it('yields null without files or directory', () => {
    expect(loadDefaultPatterns(patternsDir)).toEqual({ patterns: null, warnings: [] });
    expect(loadDefaultPatterns(path.join(packageDir, 'missing'))).toEqual({ patterns: null, warnings: [] });
  });
});

describe('mergePatterns / patternsForAgent', () => {
  it('replaces leaves and lists, merges objects, and does not mutate the base', () => {
    const base = { a: { list: [1, 2], keep: 1 }, b: { c: 1 } };
    expect(mergePatterns(base, { a: { list: [3] }, b: 'x' })).toEqual({ a: { list: [3], keep: 1 }, b: 'x' });
    expect(base).toEqual({ a: { list: [1, 2], keep: 1 }, b: { c: 1 } });
  });

  it('keeps a "__proto__" key as plain data', () => {
    const merged = mergePatterns({}, JSON.parse('{"__proto__":{"polluted":true}}'));
    expect(Object.keys(merged)).toEqual(['__proto__']);
    expect((merged as any).polluted).toBeUndefined();
  });

  it('puts the user patterns (object or JSON string) on top, and passes them through without defaults', () => {
    const defaults = { a: { x: 1, y: 1 } };
    expect(patternsForAgent(defaults, undefined)).toBe(defaults);
    expect(patternsForAgent(defaults, { a: { y: 2 } })).toEqual({ a: { x: 1, y: 2 } });
    expect(patternsForAgent(defaults, '{"a":{"y":3}}')).toEqual({ a: { x: 1, y: 3 } });
    expect(patternsForAgent(undefined, '{"a":1}')).toBe('{"a":1}');
    expect(buildFritapConfigBatch({ patterns: patternsForAgent(undefined, undefined) }).patterns).toBeNull();
  });
});

describe('locateFritapAgent with the pip package', () => {
  beforeEach(() => {
    fs.writeFileSync(path.join(packageDir, 'fritap_agent.js'), '📦\n8 /a.js\n✄\nvar a=1;');
    execFile.mockImplementation((_cmd: string, args: string[], _opts: unknown, done: (e: Error | null, out: string) => void) =>
      done(null, args[1].includes('__file__') ? `${packageDir}\n` : '2.7.2\n'));
  });

  it('attaches the merged defaults and surfaces a malformed file as a warning', async () => {
    write('default_patterns.json', { openssl: {} });
    write('default_mtproto.json', '{');
    const agent = await locateFritapAgent({ env: {} });
    expect(agent).toMatchObject({ origin: 'python', version: '2.7.2', defaultPatterns: { openssl: {} } });
    expect(agent.warnings).toContainEqual(expect.stringContaining('default_mtproto.json'));
  });

  it('attaches nothing for other origins, even next to a patterns directory', async () => {
    write('default_patterns.json', { openssl: {} });
    const agent = await locateFritapAgent({ env: { FRITAP_AGENT_PATH: path.join(packageDir, 'fritap_agent.js') } });
    expect(agent.origin).toBe('env');
    expect(agent).not.toHaveProperty('defaultPatterns');
  });
});
