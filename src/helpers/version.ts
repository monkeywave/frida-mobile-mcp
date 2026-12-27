import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);

/** Package version read from package.json so every surface reports the same number. */
export function getPackageVersion(): string {
  try {
    const pkg = require('../../package.json') as { version?: string };
    return pkg.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

/**
 * `frida/package.json` is not in the package exports map, so resolve the entry point
 * (`build/src/frida.js`) and walk up to the package root instead.
 */
export function readFridaNodeVersion(): string | null {
  try {
    const entry = require.resolve('frida');
    const manifestPath = path.join(path.dirname(entry), '..', '..', 'package.json');
    const manifest = require(manifestPath) as { version?: string };
    return manifest.version ?? null;
  } catch {
    return null;
  }
}
