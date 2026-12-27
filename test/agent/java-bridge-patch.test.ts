import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import {
  CLASS_INIT_PROBE_MARKER,
  JAVA_BRIDGE_PATCH_MARKER,
  isJavaBridgeThreadDetachSkipped,
  patchJavaBridgeInCompiledBundle,
  replaceClassInitProbe,
  skipJavaBridgeThreadDetach,
} from '../../src/agent/java-bridge-patch.js';

/** Upstream index.js form of Runtime._dispose (frida-java-bridge 7.0.13). */
const UPSTREAM_DISPOSE = [
  '  _dispose () {',
  '    const { vm } = this;',
  '    vm.perform(env => {',
  '      ClassFactory._disposeAll(env);',
  '      Env.dispose(env);',
  '    });',
  '    Script.nextTick(() => {',
  '      VM.dispose(vm);',
  '    });',
  '  }',
  'Script.bindWeak(runtime, () => { runtime._dispose(); });',
].join('\n');

/** The same code as esbuild emits it inside friTap's frida-compile bundle (renamed identifiers). */
const ESBUILD_DISPOSE = UPSTREAM_DISPOSE.replace('const { vm } = this;', 'const { vm: vm3 } = this;')
  .replace('VM.dispose(vm);', 'VM.dispose(vm3);')
  .replace('vm.perform(env => {', 'vm3.perform((env) => {');

function compiledBundle(modules: Array<[string, string]>): string {
  const header = modules.map(([p, c]) => `${Buffer.byteLength(c)} ${p}\n`).join('');
  return `📦\n${header}✄\n${modules.map(([, c]) => c).join('\n✄\n')}`;
}

describe('skipJavaBridgeThreadDetach', () => {
  it('comments out only the VM.dispose call and keeps the hook-reverting dispose steps', () => {
    const result = skipJavaBridgeThreadDetach(UPSTREAM_DISPOSE);
    expect(result).toMatchObject({ patched: true, status: 'patched' });
    expect(result.source).toContain(`${JAVA_BRIDGE_PATCH_MARKER} /* VM.dispose(vm); */`);
    expect(result.source).not.toMatch(/^\s*VM\.dispose\(vm\);/m);
    expect(result.source).toContain('ClassFactory._disposeAll(env);');
    expect(result.source).toContain('Env.dispose(env);');
    expect(result.source).toContain('Script.bindWeak(runtime, () => { runtime._dispose(); });');
  });

  it('is idempotent', () => {
    const once = skipJavaBridgeThreadDetach(UPSTREAM_DISPOSE).source;
    expect(skipJavaBridgeThreadDetach(once)).toEqual({ source: once, patched: true, status: 'already-patched' });
    expect(isJavaBridgeThreadDetachSkipped(once)).toBe(true);
  });

  it('handles the esbuild-renamed form', () => {
    const result = skipJavaBridgeThreadDetach(ESBUILD_DISPOSE);
    expect(result.status).toBe('patched');
    expect(result.source).toContain('/* VM.dispose(vm3); */');
  });

  it('reports pattern-not-found and leaves the source untouched when upstream changed', () => {
    const changed = 'const runtime = new Runtime();\nexport default runtime;\n';
    expect(skipJavaBridgeThreadDetach(changed)).toEqual({ source: changed, patched: false, status: 'pattern-not-found' });
  });

  it('matches the installed frida-java-bridge index.js', () => {
    const indexFile = path.resolve('node_modules', 'frida-java-bridge', 'index.js');
    expect(skipJavaBridgeThreadDetach(readFileSync(indexFile, 'utf8')).status).toBe('patched');
  });
});

describe('patchJavaBridgeInCompiledBundle', () => {
  it('patches the module and rewrites its byte size in the header', () => {
    const bundle = compiledBundle([['/agent/fritap_agent.js', `// ünïcode\n${ESBUILD_DISPOSE}`]]);
    const result = patchJavaBridgeInCompiledBundle(bundle);
    expect(result.status).toBe('patched');
    const [, sizeLine, separator, ...rest] = result.source.split('\n');
    const body = rest.join('\n');
    expect(separator).toBe('✄');
    expect(sizeLine).toBe(`${Buffer.byteLength(body)} /agent/fritap_agent.js`);
    expect(body).toContain(JAVA_BRIDGE_PATCH_MARKER);
  });

  it('keeps multi-module bundles consistent', () => {
    const bundle = compiledBundle([['/a.js', 'console.log(1);'], ['/b.js', ESBUILD_DISPOSE]]);
    const result = patchJavaBridgeInCompiledBundle(bundle);
    expect(result.status).toBe('patched');
    expect(result.source).toBe(compiledBundle([['/a.js', 'console.log(1);'], ['/b.js', skipJavaBridgeThreadDetach(ESBUILD_DISPOSE).source]]));
  });

  it('is idempotent', () => {
    const once = patchJavaBridgeInCompiledBundle(compiledBundle([['/x.js', ESBUILD_DISPOSE]])).source;
    expect(patchJavaBridgeInCompiledBundle(once)).toEqual({ source: once, patched: true, status: 'already-patched' });
  });

  it('reports pattern-not-found for bundles without the bridge or with an inconsistent header', () => {
    const noBridge = compiledBundle([['/x.js', 'console.log(1);']]);
    expect(patchJavaBridgeInCompiledBundle(noBridge)).toEqual({ source: noBridge, patched: false, status: 'pattern-not-found' });
    const badSize = `📦\n5 /x.js\n✄\n${ESBUILD_DISPOSE}`;
    expect(patchJavaBridgeInCompiledBundle(badSize).status).toBe('pattern-not-found');
    expect(patchJavaBridgeInCompiledBundle(ESBUILD_DISPOSE).status).toBe('pattern-not-found');
  });

  const realAgent = process.env.FRITAP_AGENT_PATH;
  it.skipIf(!realAgent || !existsSync(realAgent))('patches a real friTap agent bundle (FRITAP_AGENT_PATH)', () => {
    const result = patchJavaBridgeInCompiledBundle(readFileSync(realAgent!, 'utf8'));
    expect(result.status).toBe('patched');
    expect(result.source).toMatch(/\/\* VM\w*\.dispose\(vm\d*\); \*\//);
  });
});

/** The probe in lib/android.js of frida-java-bridge 7.1.0. */
const UPSTREAM_PROBE = [
  'export function ensureClassInitialized (env, classRef) {',
  "  env.getFieldId(classRef, 'x', 'Z');",
  '  env.exceptionClear();',
  '}',
].join('\n');
/** The same code as bundled in friTap v2.7.2. */
const ESBUILD_PROBE = UPSTREAM_PROBE.replaceAll("'", '"');

describe('replaceClassInitProbe', () => {
  it.each([
    ['npm source', UPSTREAM_PROBE, 'env.getMethodId(classRef, "hashCode", "()I");'],
    ['esbuild bundle', ESBUILD_PROBE, 'env.getMethodId(classRef, "hashCode", "()I");'],
    ['renamed identifiers', 'env2.getFieldId(ref$1, "x", "Z");\nenv2.exceptionClear();', 'env2.getMethodId(ref$1, "hashCode", "()I");'],
    ['minified', 'a.getFieldId(b,`x`,`Z`),a.exceptionClear()', 'a.getMethodId(b, "hashCode", "()I"),a.exceptionClear()'],
  ])('rewrites the probe: %s', (_label, source, expected) => {
    const result = replaceClassInitProbe(source);
    expect(result).toMatchObject({ patched: true, status: 'patched' });
    expect(result.source).toContain(`${CLASS_INIT_PROBE_MARKER} ${expected}`);
    expect(result.source).toContain('.exceptionClear()');
    expect(result.source).not.toContain('getFieldId');
  });

  it('is idempotent', () => {
    const once = replaceClassInitProbe(ESBUILD_PROBE).source;
    expect(replaceClassInitProbe(once)).toEqual({ source: once, patched: true, status: 'already-patched' });
  });

  it.each([
    ['another field', 'env.getFieldId(clazzRef, "name", "Ljava/lang/String;"); env.exceptionClear();'],
    ['a real boolean field x, no exceptionClear', 'const id = env.getFieldId(classRef, "x", "Z"); use(id);'],
    ['exceptionClear on another object', 'env.getFieldId(classRef, "x", "Z"); other.exceptionClear();'],
    ['mismatched quotes', 'env.getFieldId(classRef, "x\', "Z"); env.exceptionClear();'],
    ['the 7.0.13 form', 'env.getClassName(classRef);'],
  ])('leaves %s alone', (_label, source) => {
    expect(replaceClassInitProbe(source)).toEqual({ source, patched: false, status: 'pattern-not-found' });
  });
});

describe('patchJavaBridgeInCompiledBundle with both patches', () => {
  it('v2.7.2 shape: applies both and keeps the header size right', () => {
    const module = `// ünïcode\n${ESBUILD_PROBE}\n${ESBUILD_DISPOSE}`;
    const result = patchJavaBridgeInCompiledBundle(compiledBundle([['/agent/fritap_agent.js', module]]));
    expect(result).toMatchObject({ patched: true, status: 'patched', classInitProbe: 'patched' });
    const expected = skipJavaBridgeThreadDetach(replaceClassInitProbe(module).source).source;
    expect(result.source).toBe(compiledBundle([['/agent/fritap_agent.js', expected]]));
    expect(patchJavaBridgeInCompiledBundle(result.source)).toEqual({
      source: result.source, patched: true, status: 'already-patched', classInitProbe: 'already-patched',
    });
  });

  it('v2.6.5 shape: only the dispose patch, no probe status', () => {
    const result = patchJavaBridgeInCompiledBundle(compiledBundle([['/x.js', ESBUILD_DISPOSE]]));
    expect(result.status).toBe('patched');
    expect(result).not.toHaveProperty('classInitProbe');
  });

  it('still reports a failed dispose patch when the probe was replaced', () => {
    const result = patchJavaBridgeInCompiledBundle(compiledBundle([['/x.js', ESBUILD_PROBE]]));
    expect(result).toMatchObject({ patched: false, status: 'pattern-not-found', classInitProbe: 'patched' });
    expect(result.source).toBe(compiledBundle([['/x.js', replaceClassInitProbe(ESBUILD_PROBE).source]]));
  });

  it('applies the probe patch when the dispose site was already patched', () => {
    const dispose = skipJavaBridgeThreadDetach(ESBUILD_DISPOSE).source;
    const result = patchJavaBridgeInCompiledBundle(compiledBundle([['/x.js', `${ESBUILD_PROBE}\n${dispose}`]]));
    expect(result).toMatchObject({ status: 'already-patched', classInitProbe: 'patched' });
    expect(result.source).toContain(CLASS_INIT_PROBE_MARKER);
  });
});
