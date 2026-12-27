import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

vi.mock('frida', () => ({
  default: {
    getDeviceManager: () => ({}),
    getLocalDevice: vi.fn(),
    getUsbDevice: vi.fn(),
    Cancellable: { withTimeout: vi.fn(() => ({ isCancelled: false })) },
  },
}));

import { DeviceManager, addRemoteDeviceForState, loadRemoteCertificate } from '../../src/device/manager.js';
import { deviceToDetailedInfo, resolveDevice, toRemoteDeviceOptions } from '../../src/device/resolver.js';
import { initState, getState } from '../../src/state.js';
import { makeDevice, TEST_CONFIG } from '../helpers/mock-fixtures.js';

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';

describe('toRemoteDeviceOptions', () => {
  it('returns undefined when no auth is given', () => {
    expect(toRemoteDeviceOptions({})).toBeUndefined();
    expect(toRemoteDeviceOptions()).toBeUndefined();
  });

  it('keeps only the given fields', () => {
    expect(toRemoteDeviceOptions({ token: 't' })).toEqual({ token: 't' });
    expect(toRemoteDeviceOptions({ token: 't', certificate: PEM })).toEqual({ token: 't', certificate: PEM });
  });
});

describe('loadRemoteCertificate', () => {
  let dir: string;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'fmcp-cert-')); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('reads a certificate path into PEM text', () => {
    const path = join(dir, 'server.pem');
    writeFileSync(path, PEM);
    expect(loadRemoteCertificate(path)).toBe(PEM);
  });

  it('passes PEM text and undefined through', () => {
    expect(loadRemoteCertificate(PEM)).toBe(PEM);
    expect(loadRemoteCertificate(undefined)).toBeUndefined();
  });

  it('throws INVALID_ARGUMENT for an unreadable path', () => {
    expect(() => loadRemoteCertificate(join(dir, 'missing.pem'))).toThrow(expect.objectContaining({ code: 'INVALID_ARGUMENT' }));
  });
});

describe('resolveDevice (remote)', () => {
  it('passes token/certificate to addRemoteDevice', async () => {
    const remote = makeDevice({ id: 'socket@h:1' });
    const fake = { addRemoteDevice: vi.fn().mockResolvedValue(remote) } as any;

    await resolveDevice(fake, { type: 'remote', host: 'h:1', token: 'tok', certificate: PEM });

    expect(fake.addRemoteDevice).toHaveBeenCalledWith('h:1', { token: 'tok', certificate: PEM });
  });

  it('passes no options when no auth is given', async () => {
    const fake = { addRemoteDevice: vi.fn().mockResolvedValue(makeDevice()) } as any;

    await resolveDevice(fake, { type: 'remote', host: 'h:1' });

    expect(fake.addRemoteDevice).toHaveBeenCalledWith('h:1', undefined);
  });
});

describe('DeviceManager.addRemoteDevice', () => {
  let dir: string;
  beforeEach(() => {
    initState({ ...TEST_CONFIG });
    dir = mkdtempSync(join(tmpdir(), 'fmcp-cert-'));
  });
  afterEach(() => {
    getState().stopCleanupTimer();
    rmSync(dir, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  it('forwards the token and the certificate file contents', async () => {
    const path = join(dir, 'server.pem');
    writeFileSync(path, PEM);
    const remote = makeDevice({ id: 'socket@h:1' });
    const fake = { addRemoteDevice: vi.fn().mockResolvedValue(remote) } as any;
    const manager = new DeviceManager(fake, { ...TEST_CONFIG });

    await expect(manager.addRemoteDevice('h:1', { token: 'tok', certificate: path })).resolves.toBe(remote);
    expect(fake.addRemoteDevice).toHaveBeenCalledWith('h:1', { token: 'tok', certificate: PEM });
  });

  it('applies the allowlist to the added device', async () => {
    const fake = { addRemoteDevice: vi.fn().mockResolvedValue(makeDevice({ id: 'socket@h:1' })) } as any;
    const manager = new DeviceManager(fake, { ...TEST_CONFIG, allowedDevices: ['dev1'] });

    await expect(manager.addRemoteDevice('h:1')).rejects.toMatchObject({ code: 'DEVICE_NOT_FOUND' });
  });

  it('resolve() loads the certificate path before reaching frida', async () => {
    const path = join(dir, 'server.pem');
    writeFileSync(path, PEM);
    const fake = { addRemoteDevice: vi.fn().mockResolvedValue(makeDevice({ id: 'socket@h:1' })) } as any;
    const manager = new DeviceManager(fake, { ...TEST_CONFIG });

    await manager.resolve({ type: 'remote', host: 'h:1', token: 'tok', certificate: path });

    expect(fake.addRemoteDevice).toHaveBeenCalledWith('h:1', { token: 'tok', certificate: PEM });
  });
});

describe('addRemoteDeviceForState (startup --remote)', () => {
  let dir: string;
  beforeEach(() => {
    initState({ ...TEST_CONFIG });
    dir = mkdtempSync(join(tmpdir(), 'fmcp-cert-'));
  });
  afterEach(() => {
    getState().stopCleanupTimer();
    rmSync(dir, { recursive: true, force: true });
  });

  it('loads the certificate path before handing it to the raw frida manager', async () => {
    const path = join(dir, 'server.pem');
    writeFileSync(path, PEM);
    const remote = makeDevice({ id: 'socket@h:1' });
    const raw = { addRemoteDevice: vi.fn().mockResolvedValue(remote) } as any;

    await expect(addRemoteDeviceForState({ deviceManager: raw, config: { ...TEST_CONFIG } }, 'h:1', { token: 'tok', certificate: path }))
      .resolves.toBe(remote);
    expect(raw.addRemoteDevice).toHaveBeenCalledWith('h:1', { token: 'tok', certificate: PEM });
  });

  it('rejects a remote device that is not on the allowlist', async () => {
    const raw = { addRemoteDevice: vi.fn().mockResolvedValue(makeDevice({ id: 'socket@h:1' })) } as any;

    await expect(addRemoteDeviceForState({ deviceManager: raw, config: { ...TEST_CONFIG, allowedDevices: ['dev1'] } }, 'h:1'))
      .rejects.toMatchObject({ code: 'DEVICE_NOT_FOUND' });
  });
});

describe('remote platform override (FRIDA_MCP_REMOTE_PLATFORM)', () => {
  const unsupported = () => vi.fn().mockRejectedValue(new Error('not supported'));
  const config = { ...TEST_CONFIG, remotePlatform: 'ios' as const };
  const managerFor = (device: unknown) => new DeviceManager({ getDeviceById: vi.fn().mockResolvedValue(device) } as any, config);

  beforeEach(() => { initState({ ...TEST_CONFIG }); });
  afterEach(() => { getState().stopCleanupTimer(); });

  it('is used when a remote device cannot report system parameters', async () => {
    const portal = makeDevice({ id: 'socket@portal-a', type: 'remote', querySystemParameters: unsupported() });
    await expect(managerFor(portal).detectPlatform(portal as any)).resolves.toBe('ios');
    await expect(managerFor(portal).getDeviceInfo(portal.id)).resolves.toMatchObject({ platform: 'ios' });
  });

  it('never overrides what the device reports', async () => {
    const server = makeDevice({ id: 'socket@server-b', type: 'remote' });
    await expect(managerFor(server).detectPlatform(server as any)).resolves.toBe('android');
    await expect(deviceToDetailedInfo(server as any, 'ios')).resolves.toMatchObject({ platform: 'android' });
  });

  it('does not apply to USB devices', async () => {
    const usb = makeDevice({ id: 'usb-c', type: 'usb', querySystemParameters: unsupported() });
    await expect(managerFor(usb).detectPlatform(usb as any)).resolves.toBe('unknown');
    expect((await deviceToDetailedInfo(usb as any, 'ios')).platform).toBeUndefined();
  });
});

describe('lost devices', () => {
  const config = { ...TEST_CONFIG };
  /** A device that the test can "unplug". */
  function pluggable(over: Record<string, unknown> = {}) {
    const plug = { lost: false };
    return { device: makeDevice({ isLost: () => plug.lost, ...over }) as any, unplug: () => { plug.lost = true; } };
  }

  beforeEach(() => { initState({ ...TEST_CONFIG }); });
  afterEach(() => { getState().stopCleanupTimer(); });

  it('getDevice caches a live device and looks a lost one up again, watching the new one', async () => {
    const { device: old, unplug } = pluggable();
    const replugged = makeDevice() as any;
    const getDeviceById = vi.fn().mockResolvedValueOnce(old).mockResolvedValueOnce(replugged);
    const manager = new DeviceManager({ getDeviceById } as any, config);

    await manager.getDevice('dev1');
    await expect(manager.getDevice('dev1')).resolves.toBe(old);
    expect(getDeviceById).toHaveBeenCalledTimes(1);

    unplug();
    await expect(manager.getDevice('dev1')).resolves.toBe(replugged);
    expect(replugged.processCrashed.connect).toHaveBeenCalledTimes(1);
  });

  it('listDevices keeps a live watched device, replaces a lost one, and the new one gets watched on use', async () => {
    const { device: old, unplug } = pluggable();
    const replugged = makeDevice() as any;
    const manager = new DeviceManager({
      getDeviceById: vi.fn().mockResolvedValue(old),
      enumerateDevices: vi.fn().mockResolvedValue([replugged]),
    } as any, config);
    await manager.getDevice('dev1');

    await manager.listDevices();
    await expect(manager.getDevice('dev1')).resolves.toBe(old);

    unplug();
    await manager.listDevices();
    await expect(manager.getDevice('dev1')).resolves.toBe(replugged);
    expect(replugged.processCrashed.connect).toHaveBeenCalledTimes(1);
  });

  it('resolve() without a selector returns to the lost selection by id and selects it', async () => {
    const { device: old, unplug } = pluggable();
    const replugged = makeDevice() as any;
    const getDeviceById = vi.fn().mockResolvedValue(replugged);
    const manager = new DeviceManager({ getDeviceById } as any, config);
    getState().selectedDevice = old;
    unplug();

    await expect(manager.resolve()).resolves.toBe(replugged);
    expect(getDeviceById).toHaveBeenCalledWith('dev1', expect.any(Number));
    expect(getState().selectedDevice).toBe(replugged);
  });

  it('resolve() reports a lost selection that is still gone instead of picking another device', async () => {
    const { device: old, unplug } = pluggable();
    const manager = new DeviceManager({
      getDeviceById: vi.fn().mockRejectedValue(new Error('timeout')),
      enumerateDevices: vi.fn().mockResolvedValue([makeDevice({ id: 'other' })]),
    } as any, config);
    getState().selectedDevice = old;
    unplug();

    await expect(manager.resolve()).rejects.toMatchObject({ code: 'DEVICE_NOT_FOUND' });
  });

  it('detectPlatform asks a new device with a reused id, and a remote device every time', async () => {
    const manager = new DeviceManager({} as any, config);
    const ios = vi.fn().mockResolvedValue({ os: { id: 'ios' } });
    await expect(manager.detectPlatform(makeDevice({ id: 'reused' }) as any)).resolves.toBe('android');
    await expect(manager.detectPlatform(makeDevice({ id: 'reused', querySystemParameters: ios }) as any)).resolves.toBe('ios');

    const remote = makeDevice({ id: 'socket@h:1', type: 'remote' });
    await expect(manager.detectPlatform(remote as any)).resolves.toBe('android');
    remote.querySystemParameters.mockResolvedValue({ os: { id: 'ios' } });
    await expect(manager.detectPlatform(remote as any)).resolves.toBe('ios');
  });

  it('detectPlatform queries a USB device only once', async () => {
    const usb = makeDevice();
    const manager = new DeviceManager({} as any, config);
    await manager.detectPlatform(usb as any);
    await manager.detectPlatform(usb as any);
    expect(usb.querySystemParameters).toHaveBeenCalledTimes(1);
  });
});

describe('deviceToDetailedInfo access mode', () => {
  it.each(['full', 'jailed'])('reports access %s', async (access) => {
    const device = makeDevice({ querySystemParameters: vi.fn().mockResolvedValue({ platform: 'linux', os: { id: 'android' }, access }) });
    expect(await deviceToDetailedInfo(device as any)).toMatchObject({ access });
  });

  it('omits access when frida does not report it', async () => {
    expect(await deviceToDetailedInfo(makeDevice() as any)).not.toHaveProperty('access');
  });
});
