/**
 * Facts about Frida's fallback for Android devices without a reachable frida-server ("jailed"
 * access): frida-core injects a frida-gadget from this host into a debuggable app over adb/JDWP.
 * Frida does all the work; this module only knows where it expects the gadget and where to get it.
 * Source: frida-core 17.32.3, src/droidy/droidy-host-session.vala (`open_gadget`).
 */
import { homedir } from 'node:os';
import path from 'node:path';
import { readFridaNodeVersion } from './version.js';

/** The name is fixed in frida-core, also when the device is not arm64. */
const GADGET_FILE_NAME = 'gadget-android-arm64.so';

export const JAILED_ANDROID_LIMITATION =
  'access is "jailed": no compatible frida-server is reachable on this Android device. Frida can still attach to and spawn ' +
  'debuggable apps by injecting a frida-gadget from this host; system processes, kill, spawn gating and library injection ' +
  'need frida-server. See frida_help topic "advanced".';

/** GitHub release asset URL of the Android gadget for a frida version + release arch (e.g. 17.32.3, arm64). */
export function fridaGadgetAssetUrl(version: string, arch: string): string {
  const tag = version.replace(/^v/, '');
  return `https://github.com/frida/frida/releases/download/${tag}/frida-gadget-${tag}-android-${arch}.so.xz`;
}

/**
 * Where frida-core looks for the gadget: GLib's user cache dir. Null on Windows without
 * XDG_CACHE_HOME, where GLib asks the shell for a folder Node cannot query; Frida's own error
 * message names the path there.
 */
export function defaultGadgetPath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): string | null {
  if (env.XDG_CACHE_HOME) return path.join(env.XDG_CACHE_HOME, 'frida', GADGET_FILE_NAME);
  return platform === 'win32' ? null : path.join(home, '.cache', 'frida', GADGET_FILE_NAME);
}

/** Map Frida's `querySystemParameters().arch` to the arch suffix of the release assets. */
export function fridaArchToAssetArch(arch: string): string {
  const suffixes: Record<string, string> = { ia32: 'x86', x64: 'x86_64' };
  return suffixes[arch] ?? arch;
}

/** Download instruction for the gadget; without `arch` it gives the arm64 URL and names the others. */
export function gadgetInstallHint(gadgetPath: string, arch?: string, version = readFridaNodeVersion()): string {
  const url = fridaGadgetAssetUrl(version ?? '<frida-node version>', arch ?? 'arm64');
  const otherArchs = arch ? '' : ' (arm64; for another device ABI replace arm64 in the URL with arm, x86 or x86_64)';
  return `Download ${url}${otherArchs}, decompress it (xz -d) and save it on this host as ${gadgetPath}. Keep that file name for every ABI.`;
}

/** Whether device info describes an Android device Frida only reaches without frida-server. */
export function isJailedAndroid(params: { access?: string; os?: { id?: string } }): boolean {
  return params.access === 'jailed' && params.os?.id === 'android';
}
