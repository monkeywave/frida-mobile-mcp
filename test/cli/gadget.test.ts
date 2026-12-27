import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  buildGadgetConfig,
  renderGadgetConfig,
  gadgetGuidance,
  defaultConfigName,
  runGadget,
  defaultGadgetIo,
  readCredentialFile,
  type GadgetIo,
  type GadgetOptions,
} from '../../src/cli/gadget.js';

function listenOpts(overrides: Partial<GadgetOptions> = {}): GadgetOptions {
  return { interaction: 'listen', platform: 'android', ...overrides };
}

function scriptOpts(overrides: Partial<GadgetOptions> = {}): GadgetOptions {
  return { interaction: 'script', platform: 'android', scriptPath: '/data/local/tmp/agent.js', ...overrides };
}

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';

function connectOpts(overrides: Partial<GadgetOptions> = {}): GadgetOptions {
  return {
    interaction: 'connect', platform: 'ios', address: 'portal.example.com', token: 'cluster-token', certificate: PEM, ...overrides,
  };
}

function fakeIo(): GadgetIo & { lines: string[]; written: Record<string, string>; modes: Record<string, number | undefined> } {
  const lines: string[] = [];
  const written: Record<string, string> = {};
  const modes: Record<string, number | undefined> = {};
  return {
    lines,
    written,
    modes,
    writeFile: (p, text, mode) => { written[p] = text; modes[p] = mode; },
    mkdirp: vi.fn(),
    log: (line) => { lines.push(line); },
  };
}

describe('buildGadgetConfig', () => {
  it('builds a listen interaction with sane defaults', () => {
    expect(buildGadgetConfig(listenOpts())).toEqual({
      interaction: { type: 'listen', address: '127.0.0.1', port: 27042, on_port_conflict: 'fail', on_load: 'wait' },
    });
  });

  it('honours listen overrides', () => {
    const config = buildGadgetConfig(
      listenOpts({ address: '0.0.0.0', port: 1337, onPortConflict: 'pick-next', onLoad: 'resume' }),
    );
    expect(config.interaction).toEqual({
      type: 'listen', address: '0.0.0.0', port: 1337, on_port_conflict: 'pick-next', on_load: 'resume',
    });
  });

  it('builds a script interaction with the on-device path', () => {
    expect(buildGadgetConfig(scriptOpts())).toEqual({
      interaction: { type: 'script', path: '/data/local/tmp/agent.js', on_change: 'reload' },
    });
  });

  it('adds a runtime override only when given', () => {
    expect(buildGadgetConfig(listenOpts()).runtime).toBeUndefined();
    expect(buildGadgetConfig(listenOpts({ runtime: 'v8' })).runtime).toBe('v8');
  });

  it('rejects a script interaction with no path', () => {
    expect(() => buildGadgetConfig({ interaction: 'script', platform: 'android' })).toThrow(/requires a script path/);
    expect(() => buildGadgetConfig(scriptOpts({ scriptPath: '  ' }))).toThrow(/requires a script path/);
  });

  it('builds a connect interaction with the Portal cluster port as default', () => {
    expect(buildGadgetConfig(connectOpts())).toEqual({
      interaction: { type: 'connect', address: 'portal.example.com', port: 27052, token: 'cluster-token', certificate: PEM },
    });
    expect(buildGadgetConfig(connectOpts({ port: 31415 })).interaction).toMatchObject({ port: 31415 });
  });

  it('requires address, token and certificate for connect', () => {
    expect(() => buildGadgetConfig(connectOpts({ address: undefined }))).toThrow(/--address/);
    expect(() => buildGadgetConfig(connectOpts({ token: '  ' }))).toThrow(/--token-file/);
    expect(() => buildGadgetConfig(connectOpts({ certificate: undefined }))).toThrow(/--certificate-file/);
  });

  it('emits code_signing only for iOS and only when given', () => {
    expect(buildGadgetConfig(listenOpts({ platform: 'ios' }))).not.toHaveProperty('code_signing');
    expect(buildGadgetConfig(listenOpts({ platform: 'ios', codeSigning: 'required' })).code_signing).toBe('required');
    expect(buildGadgetConfig(listenOpts({ platform: 'ios', codeSigning: 'optional' })).code_signing).toBe('optional');
    expect(buildGadgetConfig(listenOpts({ codeSigning: 'required' }))).not.toHaveProperty('code_signing');
  });
});

describe('renderGadgetConfig', () => {
  it('renders pretty JSON ending in a newline', () => {
    const text = renderGadgetConfig(listenOpts());
    expect(text.endsWith('\n')).toBe(true);
    expect(JSON.parse(text)).toEqual(buildGadgetConfig(listenOpts()));
  });
});

describe('defaultConfigName', () => {
  it('ships as a .so inside lib/<abi> on Android and .config on iOS', () => {
    expect(defaultConfigName('android')).toBe('libgadget.config.so');
    expect(defaultConfigName('ios')).toBe('FridaGadget.config');
  });
});

describe('gadgetGuidance', () => {
  it('gives apktool/apksigner steps for Android', () => {
    const text = gadgetGuidance(listenOpts(), 'libgadget.config.so');
    expect(text).toContain('apktool d target.apk');
    expect(text).toContain('apksigner sign');
    expect(text).toContain('lib/arm64-v8a/');
  });

  it('gives codesign/Frameworks steps for iOS', () => {
    const text = gadgetGuidance(listenOpts({ platform: 'ios' }), 'FridaGadget.config');
    expect(text).toContain('Frameworks/');
    expect(text).toContain('codesign -f');
    expect(text).toContain('optool install');
    expect(text).toContain('zip -qr Target_gadget.ipa Payload');
    expect(text).toContain('entitlements');
    expect(text).toContain('provisioning profile');
  });

  it('copies a custom-named iOS config to the name Gadget looks for', () => {
    const text = gadgetGuidance(listenOpts({ platform: 'ios' }), 'custom.json');
    expect(text).toContain('cp custom.json Payload/Target.app/Frameworks/FridaGadget.config');
  });

  it('explains the code-signing trade-off for iOS only', () => {
    const unset = gadgetGuidance(listenOpts({ platform: 'ios' }), 'FridaGadget.config');
    expect(unset).toContain('code_signing not set');
    expect(unset).toMatch(/disables Frida's Interceptor/);
    expect(unset).toMatch(/Recommended for jailed devices without a debugger/);
    expect(gadgetGuidance(listenOpts({ platform: 'ios', codeSigning: 'required' }), 'FridaGadget.config')).toContain('code_signing=required');
    expect(gadgetGuidance(listenOpts(), 'libgadget.config.so')).not.toContain('code_signing');
  });

  it.each(['ios', 'android'] as const)('warns about the embedded token and Portal limits for connect on %s', (platform) => {
    const text = gadgetGuidance(connectOpts({ platform }), defaultConfigName(platform));
    expect(text).toContain('portal.example.com:27052');
    expect(text).toMatch(/WARNING: the config embeds the Portal cluster token/);
    expect(text).toContain('cannot spawn');
    expect(text).toContain(`FRIDA_MCP_REMOTE_PLATFORM=${platform}`);
    expect(text).not.toContain('cluster-token');
  });

  it('tells the listen user the FRIDA_MCP_REMOTE address and adb forward', () => {
    const text = gadgetGuidance(listenOpts({ port: 1337 }), 'libgadget.config.so');
    expect(text).toContain('FRIDA_MCP_REMOTE=127.0.0.1:1337');
    expect(text).toContain('adb forward tcp:1337 tcp:1337');
  });

  it('tells the script user there is no listening port', () => {
    const text = gadgetGuidance(scriptOpts(), 'libgadget.config.so');
    expect(text).toContain('NO');
    expect(text).toContain('/data/local/tmp/agent.js');
  });
});

describe('runGadget', () => {
  it('writes the config to the platform default and logs guidance', () => {
    const io = fakeIo();
    const code = runGadget(listenOpts(), io);
    expect(code).toBe(0);
    const [target, text] = Object.entries(io.written)[0];
    expect(target.endsWith('libgadget.config.so')).toBe(true);
    expect(JSON.parse(text)).toEqual(buildGadgetConfig(listenOpts()));
    expect(io.lines.join('\n')).toContain('apktool');
  });

  it('writes to an explicit --out path and keeps its basename in the guidance', () => {
    const io = fakeIo();
    const code = runGadget(listenOpts({ out: '/tmp/out/my.config.so' }), io);
    expect(code).toBe(0);
    expect(io.written['/tmp/out/my.config.so']).toBeDefined();
    expect(io.lines.join('\n')).toContain('my.config.so');
  });

  it('prints instead of writing when print is set', () => {
    const io = fakeIo();
    const code = runGadget(listenOpts({ print: true }), io);
    expect(code).toBe(0);
    expect(Object.keys(io.written)).toHaveLength(0);
    expect(io.lines.join('\n')).toContain('"type": "listen"');
  });

  it('returns 1 for a script interaction with no path', () => {
    const io = fakeIo();
    const code = runGadget({ interaction: 'script', platform: 'android' }, io);
    expect(code).toBe(1);
    expect(io.lines.join('\n')).toMatch(/requires a script path/);
  });

  it('returns 2 for an unknown interaction or platform', () => {
    expect(runGadget({ interaction: 'bogus' as never, platform: 'android' }, fakeIo())).toBe(2);
    expect(runGadget({ interaction: 'listen', platform: 'bogus' as never }, fakeIo())).toBe(2);
  });

  it('returns 2 for a typo in an enum option instead of writing an invalid config', () => {
    const io = fakeIo();
    const code = runGadget(listenOpts({ onLoad: 'resumee' as never }), io);
    expect(code).toBe(2);
    expect(Object.keys(io.written)).toHaveLength(0);
    expect(io.lines.join('\n')).toMatch(/Invalid --on-load "resumee"/);
  });

  it('rejects bad on-port-conflict / on-change / runtime values', () => {
    expect(runGadget(listenOpts({ onPortConflict: 'nope' as never }), fakeIo())).toBe(2);
    expect(runGadget(scriptOpts({ onChange: 'nope' as never }), fakeIo())).toBe(2);
    expect(runGadget(listenOpts({ runtime: 'jsc' as never }), fakeIo())).toBe(2);
    expect(runGadget(listenOpts({ platform: 'ios', codeSigning: 'always' as never }), fakeIo())).toBe(2);
  });

  it('returns 1 for missing connect credentials without writing a config', () => {
    const io = fakeIo();
    expect(runGadget(connectOpts({ token: undefined }), io)).toBe(1);
    expect(Object.keys(io.written)).toHaveLength(0);
    expect(io.lines.join('\n')).toMatch(/requires a Portal cluster token/);
  });

  it('writes a token-bearing config with mode 0600 and other configs with the default mode', () => {
    const io = fakeIo();
    expect(runGadget(connectOpts({ out: '/tmp/out/connect.config' }), io)).toBe(0);
    expect(runGadget(listenOpts({ out: '/tmp/out/listen.config' }), io)).toBe(0);
    expect(io.modes['/tmp/out/connect.config']).toBe(0o600);
    expect(io.modes['/tmp/out/listen.config']).toBeUndefined();
  });

  it('refuses options that the chosen interaction or platform would silently ignore', () => {
    expect(runGadget(listenOpts({ token: 'cluster-token' }), fakeIo())).toBe(2);
    expect(runGadget(scriptOpts({ certificate: PEM }), fakeIo())).toBe(2);
    expect(runGadget(listenOpts({ codeSigning: 'required' }), fakeIo())).toBe(2);
  });
});

describe('filesystem helpers', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'fmcp-gadget-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('reads a credential file and leaves an unset flag undefined', () => {
    const path = join(dir, 'token');
    writeFileSync(path, 'cluster-token\n');
    expect(readCredentialFile('--token-file', path)).toBe('cluster-token\n');
    expect(readCredentialFile('--token-file', undefined)).toBeUndefined();
  });

  it('names the flag and path when a credential file cannot be read', () => {
    expect(() => readCredentialFile('--token-file', join(dir, 'missing'))).toThrow(/Cannot read --token-file ".*missing": ENOENT/);
    expect(() => readCredentialFile('--certificate-file', dir)).toThrow(/Cannot read --certificate-file/);
  });

  it.skipIf(process.platform === 'win32')('restricts new and existing files to the requested mode', () => {
    const io = defaultGadgetIo();
    const fresh = join(dir, 'fresh.config');
    const existing = join(dir, 'existing.config');
    writeFileSync(existing, 'old');
    chmodSync(existing, 0o644);
    for (const path of [fresh, existing]) {
      io.writeFile(path, 'secret', 0o600);
      expect(statSync(path).mode & 0o777).toBe(0o600);
      expect(readFileSync(path, 'utf8')).toBe('secret');
    }
  });
});
