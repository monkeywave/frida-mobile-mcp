import { describe, it, expect } from 'vitest';
import path from 'node:path';
import {
  defaultGadgetPath,
  fridaArchToAssetArch,
  fridaGadgetAssetUrl,
  gadgetInstallHint,
  isJailedAndroid,
} from '../../src/helpers/jailed-android.js';

const ARM64_URL = 'https://github.com/frida/frida/releases/download/17.32.3/frida-gadget-17.32.3-android-arm64.so.xz';

describe('jailed Android helpers', () => {
  it('builds the gadget release asset URL and strips a v prefix', () => {
    expect(fridaGadgetAssetUrl('17.32.3', 'arm64')).toBe(ARM64_URL);
    expect(fridaGadgetAssetUrl('v17.32.3', 'arm64')).toBe(ARM64_URL);
  });

  it('follows the GLib user cache dir rules', () => {
    const file = path.join('frida', 'gadget-android-arm64.so');
    expect(defaultGadgetPath({}, 'linux', '/home/u')).toBe(path.join('/home/u', '.cache', file));
    expect(defaultGadgetPath({}, 'darwin', '/Users/u')).toBe(path.join('/Users/u', '.cache', file));
    expect(defaultGadgetPath({ XDG_CACHE_HOME: '/xdg' }, 'win32', '/u')).toBe(path.join('/xdg', file));
    expect(defaultGadgetPath({}, 'win32', '/u')).toBeNull();
  });

  it.each([['ia32', 'x86'], ['x64', 'x86_64'], ['arm', 'arm'], ['arm64', 'arm64']])('maps arch %s to %s', (arch, asset) => {
    expect(fridaArchToAssetArch(arch)).toBe(asset);
  });

  it('gives the URL and path, and names other ABIs only when the arch is unknown', () => {
    const known = gadgetInstallHint('/c/g.so', 'x86_64', '17.32.3');
    expect(known).toContain('android-x86_64.so.xz');
    expect(known).toContain('/c/g.so');
    expect(known).not.toContain('another device ABI');
    expect(gadgetInstallHint('/c/g.so', undefined, '17.32.3')).toContain(ARM64_URL);
    expect(gadgetInstallHint('/c/g.so', undefined, '17.32.3')).toContain('another device ABI');
    expect(gadgetInstallHint('/c/g.so', 'arm', null)).toContain('<frida-node version>');
  });

  it('detects only Android devices with jailed access', () => {
    expect(isJailedAndroid({ access: 'jailed', os: { id: 'android' } })).toBe(true);
    expect(isJailedAndroid({ access: 'full', os: { id: 'android' } })).toBe(false);
    expect(isJailedAndroid({ access: 'jailed', os: { id: 'ios' } })).toBe(false);
    expect(isJailedAndroid({})).toBe(false);
  });
});
