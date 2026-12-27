import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const { execFile } = vi.hoisted(() => ({ execFile: vi.fn() }));
vi.mock('node:child_process', () => ({ execFile }));

import { resolveMobileDeviceId, clearMobileDeviceCache, forgetMobileDevice } from '../../src/mobile-mcp/device-resolve.js';

const SERIAL = 'emulator-5556';
type AdbCallback = (err: Error | null, stdout: string) => void;
const adbAnswers = (name: string | null) =>
  execFile.mockImplementation((_cmd: string, _args: string[], _opts: object, cb: AdbCallback) =>
    name ? cb(null, `${name}\r\nOK\r\n`) : cb(new Error('adb timeout'), ''));

describe('AVD name cache', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    execFile.mockReset();
    clearMobileDeviceCache();
  });
  afterEach(() => { vi.useRealTimers(); });

  it('reuses a name briefly, then notices another AVD on the same port', async () => {
    adbAnswers('Pixel_9');
    expect(await resolveMobileDeviceId(SERIAL)).toBe('Pixel_9');
    adbAnswers('Pixel_5');
    expect(await resolveMobileDeviceId(SERIAL)).toBe('Pixel_9');
    vi.advanceTimersByTime(60_000);
    expect(await resolveMobileDeviceId(SERIAL)).toBe('Pixel_5');
  });

  it('keeps an expired name when adb fails once', async () => {
    adbAnswers('Pixel_9');
    await resolveMobileDeviceId(SERIAL);
    vi.advanceTimersByTime(60_000);
    adbAnswers(null);
    expect(await resolveMobileDeviceId(SERIAL)).toBe('Pixel_9');
  });

  it('forgets the name of a lost device at once', async () => {
    adbAnswers('Pixel_9');
    await resolveMobileDeviceId(SERIAL);
    forgetMobileDevice(SERIAL);
    adbAnswers('Pixel_5');
    expect(await resolveMobileDeviceId(SERIAL)).toBe('Pixel_5');
  });
});
