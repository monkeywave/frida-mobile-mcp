/**
 * Two independent source patches for frida-java-bridge, each with its own status:
 * {@link skipJavaBridgeThreadDetach} (all versions) and {@link replaceClassInitProbe} (7.1.0 only).
 *
 * 1. Workaround for frida-java-bridge 7.0.13 with several scripts in one process.
 *
 * Each script has its own bridge instance. On unload, `Script.bindWeak(runtime, ...)` runs
 * `runtime._dispose()`, which (1) reverts the script's method hooks and global ART patches
 * (`ClassFactory._disposeAll`), (2) deletes its global refs (`Env.dispose`) and then, on the next
 * tick, (3) `VM.dispose(vm)` detaches the JS thread from the VM when this instance attached it.
 * Step 3 breaks every sibling script: their bridge instances still cache a JNIEnv for that thread,
 * and their next DeleteGlobalRef aborts the app with "JNI DETECTED ERROR IN APPLICATION: a thread
 * is making JNI calls without being attached".
 *
 * The patch comments out only the `VM.dispose(...)` call inside `_dispose`, so the JS thread stays
 * attached while hooks are still reverted (skipping all of `_dispose` leaves ART methods pointing
 * at freed trampolines and crashes the app on the next call). The JS thread is a Frida-owned
 * thread; ART detaches it on thread exit, so leaving it attached is harmless.
 *
 * 2. Class-init probe of frida-java-bridge 7.1.0 (bundled in friTap v2.7.2). `ensureClassInitialized`
 * in lib/android.js looks up a field that does not exist, `env.getFieldId(classRef, "x", "Z")`, only
 * for its side effect of initializing the class. On Android 16 QPR2 / 17 that lookup crashes the app
 * for array classes (frida-packages/frida-java-bridge#422). GetMethodID initializes the class the
 * same way, and every class, arrays included, has `hashCode()I`, so the lookup succeeds.
 *
 * Consumers: build/bundle-bridges.mjs (classic bundle, rollup transform on index.js; plain Node,
 * runs before tsc, so it transpiles this file on the fly), the ESM compile path (compiler.ts,
 * patches the project copy of the package) and the friTap agent (agent-loader.ts, a frida-compile
 * bundle patched in memory via {@link patchJavaBridgeInCompiledBundle}).
 * Keep this module self-contained: no imports, so the build script can load it standalone.
 */

export const JAVA_BRIDGE_PATCH_MARKER = '/* frida-mobile-mcp: JS thread stays attached (multi-script unload) */';
/** `Script.nextTick(() => { VM.dispose(vm); })` in Runtime._dispose; esbuild may rename both identifiers. */
const VM_DISPOSE_CALL_PATTERN = /(Script\.nextTick\(\s*\(\)\s*=>\s*\{\s*)(VM\w*\.dispose\(\s*[\w$]+\s*\);)/;

export type JavaBridgePatchStatus = 'patched' | 'already-patched' | 'pattern-not-found';

export interface JavaBridgePatchResult {
  source: string;
  /** True when the returned source carries the workaround (newly applied or already present). */
  patched: boolean;
  status: JavaBridgePatchStatus;
}

export function isJavaBridgeThreadDetachSkipped(source: string): boolean {
  return source.includes(JAVA_BRIDGE_PATCH_MARKER);
}

/**
 * Comment out the JS-thread detach (`VM.dispose(vm)`) in frida-java-bridge's Runtime._dispose.
 * Works on index.js and on bundles that inline it. Idempotent. Returns the source unchanged
 * with 'pattern-not-found' when upstream changed.
 */
export function skipJavaBridgeThreadDetach(source: string): JavaBridgePatchResult {
  if (isJavaBridgeThreadDetachSkipped(source)) return patchResult(source, 'already-patched');
  if (!VM_DISPOSE_CALL_PATTERN.test(source)) return patchResult(source, 'pattern-not-found');
  const patched = source.replace(VM_DISPOSE_CALL_PATTERN, (_m, head: string, call: string) =>
    `${head}${JAVA_BRIDGE_PATCH_MARKER} /* ${call} */`);
  return patchResult(patched, 'patched');
}

function patchResult(source: string, status: JavaBridgePatchStatus): JavaBridgePatchResult {
  return { source, patched: status !== 'pattern-not-found', status };
}

export const CLASS_INIT_PROBE_MARKER = '/* frida-mobile-mcp: safe class-init probe (frida-java-bridge#422) */';
/**
 * `env.getFieldId(classRef, "x", "Z"); env.exceptionClear()`: any identifiers and quote style. The
 * exceptionClear() on the same object is required, so a genuine lookup of a field "x" is not touched.
 */
const CLASS_INIT_PROBE_PATTERN =
  /(?<![\w$.])([\w$]+)\.getFieldId\(\s*([\w$]+)\s*,\s*(["'`])x\3\s*,\s*(["'`])Z\4\s*\)(?=\s*[;,]?\s*\1\.exceptionClear\(\s*\))/g;

/**
 * Replace the crashing class-init probe of frida-java-bridge 7.1.0. Works on lib/android.js and on
 * bundles that inline it. Idempotent. 'pattern-not-found' is the normal outcome for every bridge
 * version without the probe (e.g. 7.0.13), so callers must not warn about it.
 */
export function replaceClassInitProbe(source: string): JavaBridgePatchResult {
  const patched = source.replace(CLASS_INIT_PROBE_PATTERN, (_m, env: string, classRef: string) =>
    `${CLASS_INIT_PROBE_MARKER} ${env}.getMethodId(${classRef}, "hashCode", "()I")`);
  if (patched !== source) return patchResult(patched, 'patched');
  return patchResult(source, source.includes(CLASS_INIT_PROBE_MARKER) ? 'already-patched' : 'pattern-not-found');
}

/** Result for a whole bundle: `status`/`patched` describe the thread-detach patch only. */
export interface JavaBridgeBundlePatchResult extends JavaBridgePatchResult {
  /** Outcome of {@link replaceClassInitProbe}; absent when the bundled bridge has no such probe. */
  classInitProbe?: Exclude<JavaBridgePatchStatus, 'pattern-not-found'>;
}

const BUNDLE_MAGIC = '📦\n';
const BUNDLE_SEPARATOR = '\n✄\n';

/**
 * Apply {@link skipJavaBridgeThreadDetach} and {@link replaceClassInitProbe} to every module of a
 * frida-compile bundle (`📦\n<bytes> <path>\n...✄\n<module>\n✄\n<module>`) and rewrite the byte sizes
 * in the header. The patches are independent: `status` stays 'pattern-not-found' when the bundle
 * cannot be parsed or has no VM.dispose call, even if the class-init probe was replaced.
 */
export function patchJavaBridgeInCompiledBundle(bundle: string): JavaBridgeBundlePatchResult {
  const parsed = parseCompiledBundle(bundle);
  if (!parsed) return patchResult(bundle, 'pattern-not-found');
  const detach = parsed.modules.map((m) => skipJavaBridgeThreadDetach(m.contents));
  const probe = detach.map((r) => replaceClassInitProbe(r.source));
  const status = bundleStatus(detach);
  const classInitProbe = bundleStatus(probe);
  const changed = status === 'patched' || classInitProbe === 'patched';
  const modules = parsed.modules.map((m, i) => ({ path: m.path, contents: probe[i].source }));
  return {
    ...patchResult(changed ? serializeCompiledBundle(modules) : bundle, status),
    ...(classInitProbe === 'pattern-not-found' ? {} : { classInitProbe }),
  };
}

function bundleStatus(results: JavaBridgePatchResult[]): JavaBridgePatchStatus {
  if (results.some((r) => r.status === 'patched')) return 'patched';
  return results.some((r) => r.status === 'already-patched') ? 'already-patched' : 'pattern-not-found';
}

interface BundleModule { path: string; contents: string }

function parseCompiledBundle(bundle: string): { modules: BundleModule[] } | null {
  if (!bundle.startsWith(BUNDLE_MAGIC)) return null;
  const headerEnd = bundle.indexOf('\n✄\n');
  if (headerEnd < 0) return null;
  const entries = bundle.slice(BUNDLE_MAGIC.length, headerEnd).split('\n').map((line) => /^(\d+) (.+)$/.exec(line));
  if (entries.some((e) => e === null)) return null;
  let body = Buffer.from(bundle.slice(headerEnd + BUNDLE_SEPARATOR.length), 'utf8');
  const modules: BundleModule[] = [];
  for (const [i, entry] of entries.entries()) {
    const size = Number(entry![1]);
    if (body.length < size) return null;
    modules.push({ path: entry![2], contents: body.subarray(0, size).toString('utf8') });
    body = body.subarray(size);
    const separator = i < entries.length - 1 ? BUNDLE_SEPARATOR : '';
    if (body.subarray(0, Buffer.byteLength(separator)).toString('utf8') !== separator) return null;
    body = body.subarray(Buffer.byteLength(separator));
  }
  return body.length === 0 ? { modules } : null;
}

function serializeCompiledBundle(modules: BundleModule[]): string {
  const header = modules.map((m) => `${Buffer.byteLength(m.contents, 'utf8')} ${m.path}\n`).join('');
  return `${BUNDLE_MAGIC}${header}✄\n${modules.map((m) => m.contents).join(BUNDLE_SEPARATOR)}`;
}
