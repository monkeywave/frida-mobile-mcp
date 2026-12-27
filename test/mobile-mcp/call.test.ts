import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

/** serial -> AVD name reported by the fake `adb -s <serial> emu avd name`; absent = not running. */
const { avdNames, callTool, execFile } = vi.hoisted(() => {
  const avdNames = new Map<string, string>();
  const execFile = vi.fn((_cmd: string, args: string[], _opts: unknown, done: (err: Error | null, stdout: string) => void) => {
    const name = avdNames.get(args[1]);
    if (name) done(null, `${name}\r\nOK\r\n`);
    else done(new Error('device not found'), '');
  });
  return { avdNames, callTool: vi.fn(), execFile };
});
vi.mock('node:child_process', async (importOriginal) => ({ ...(await importOriginal<object>()), execFile }));
vi.mock('../../src/mobile-mcp/proxy.js', () => ({ getMobileMcpProxy: async () => ({ callTool }) }));

import { callMobileAction } from '../../src/mobile-mcp/call.js';
import { clearMobileDeviceCache } from '../../src/mobile-mcp/device-resolve.js';
import { initState, getState } from '../../src/state.js';
import { TEST_CONFIG } from '../helpers/mock-fixtures.js';

const EMULATOR = 'emulator-5556';
const AVD = 'Pixel_9_Pro';
const PHONE = 'PIXEL7ABC123';
const TAP = 'mobile_click_on_screen_at_coordinates';
const NOT_ALLOWED = { code: 'DEVICE_NOT_ALLOWED' };

function allow(...allowedDevices: string[]): void {
  initState({ ...TEST_CONFIG, allowedDevices });
}

describe('callMobileAction allowedDevices', () => {
  beforeEach(() => {
    clearMobileDeviceCache();
    avdNames.clear();
    avdNames.set(EMULATOR, AVD);
    callTool.mockReset().mockResolvedValue('ok');
  });
  afterEach(() => getState().stopCleanupTimer());

  it('forwards any device when no allowlist is set', async () => {
    allow();
    await callMobileAction(TAP, { device: 'anything' }, undefined);
    await callMobileAction(TAP, { x: 1 }, undefined);
    expect(callTool.mock.calls).toEqual([[TAP, { device: 'anything' }], [TAP, { x: 1 }]]);
  });

  it('rejects an explicit device that is not listed, even when the session device is', async () => {
    allow(PHONE);
    for (const device of ['OTHER', '', null, 7]) {
      await expect(callMobileAction(TAP, { device }, PHONE)).rejects.toMatchObject(NOT_ALLOWED);
    }
    expect(callTool).not.toHaveBeenCalled();
  });

  it('rejects an unlisted filled-in device', async () => {
    allow(PHONE);
    await expect(callMobileAction(TAP, {}, 'OTHER')).rejects.toMatchObject(NOT_ALLOWED);
    expect(callTool).not.toHaveBeenCalled();
  });

  it('accepts a listed emulator by Frida id (filled in as AVD name) and by AVD name', async () => {
    allow(PHONE, EMULATOR);
    await callMobileAction(TAP, {}, EMULATOR);
    await callMobileAction(TAP, { device: AVD }, undefined);
    expect(callTool.mock.calls).toEqual([[TAP, { device: AVD }], [TAP, { device: AVD }]]);
  });

  it('rejects the AVD name of an emulator that is not listed', async () => {
    avdNames.set('emulator-5554', 'Other_AVD');
    allow(EMULATOR);
    await expect(callMobileAction(TAP, { device: 'Other_AVD' }, EMULATOR)).rejects.toMatchObject(NOT_ALLOWED);
  });

  it('accepts the AVD name of a listed emulator that was started after an earlier check', async () => {
    avdNames.clear();
    allow(EMULATOR);
    await expect(callMobileAction(TAP, { device: AVD }, undefined)).rejects.toMatchObject(NOT_ALLOWED);
    avdNames.set(EMULATOR, AVD);
    await expect(callMobileAction(TAP, { device: AVD }, undefined)).resolves.toBe('ok');
  });

  it('checks the device of every mobile_batch_commands step', async () => {
    allow(PHONE);
    const batch = (device: string) => ({ steps: [{ name: TAP, arguments: { x: 1 } }, { name: TAP, arguments: { device } }] });
    await expect(callMobileAction('mobile_batch_commands', batch('OTHER'), PHONE)).rejects.toMatchObject(NOT_ALLOWED);
    await expect(callMobileAction('mobile_batch_commands', batch(PHONE), PHONE)).resolves.toBe('ok');
  });

  it('fails closed without a known device, except for actions that take none', async () => {
    allow(PHONE);
    await expect(callMobileAction('mobile_take_screenshot', undefined, undefined)).rejects.toMatchObject(NOT_ALLOWED);
    expect(callTool).not.toHaveBeenCalled();

    await expect(callMobileAction('mobile_list_available_devices', undefined, undefined)).resolves.toBe('ok');
    expect(callTool).toHaveBeenCalledWith('mobile_list_available_devices', {});
  });
});
