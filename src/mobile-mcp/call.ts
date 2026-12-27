import { getMobileMcpProxy } from './proxy.js';
import { resolveMobileDeviceId } from './device-resolve.js';
import { getState } from '../state.js';
import { FridaMcpError } from '../helpers/errors.js';

/** mobile-mcp actions that neither take a device nor act on one, so an allowlist does not block them. */
const ACTIONS_WITHOUT_DEVICE: ReadonlySet<string> = new Set([
  'mobile_list_available_devices',
  'mobile_list_remote_devices',
  'mobile_login_to_cloud_provider',
]);

/**
 * Call a mobile-mcp action, resolving and injecting the device so UI actions target the right
 * one. mobile-mcp names emulators by AVD, not adb serial, so the frida device id is translated
 * via device-resolve. An explicit `params.device` always wins; the gap is only filled in. Shared
 * by mobile_action and trigger_and_wait so the resolve→merge→call sequence lives in one place.
 * Every device the call names or would be given must pass the `allowedDevices` allowlist.
 */
export async function callMobileAction(
  action: string,
  params: Record<string, unknown> | undefined,
  fridaDeviceId: string | undefined,
): Promise<unknown> {
  await assertDevicesAllowed(action, params, fridaDeviceId);
  const proxy = await getMobileMcpProxy();
  const deviceId = await resolveMobileDeviceId(fridaDeviceId);
  const merged: Record<string, unknown> = { ...(params ?? {}) };
  if (deviceId && merged.device === undefined) merged.device = deviceId;
  return proxy.callTool(action, merged);
}

/** Enforce `allowedDevices` (no-op when it is empty) for explicit devices and the one filled in. */
async function assertDevicesAllowed(
  action: string,
  params: Record<string, unknown> | undefined,
  fridaDeviceId: string | undefined,
): Promise<void> {
  const { allowedDevices } = getState().config;
  if (allowedDevices.length === 0) return;

  const devices = collectDeviceParams(params);
  if (params?.device === undefined && !ACTIONS_WITHOUT_DEVICE.has(action)) {
    if (!fridaDeviceId) throw undeterminedDeviceError(action, allowedDevices);
    devices.push(fridaDeviceId);
  }
  for (const device of devices) {
    if (!(await isAllowedDevice(device, allowedDevices))) throw deviceNotAllowedError(device, allowedDevices);
  }
}

/** Every `device` value at any depth: the steps of mobile_batch_commands may each name their own. */
function collectDeviceParams(value: unknown): unknown[] {
  if (Array.isArray(value)) return value.flatMap(collectDeviceParams);
  if (value === null || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([key, nested]) =>
    key === 'device' && nested !== undefined ? [nested] : collectDeviceParams(nested));
}

/** The allowlist holds Frida ids; mobile-mcp's own name for an allowed device (AVD name) is accepted too. */
async function isAllowedDevice(device: unknown, allowedDevices: string[]): Promise<boolean> {
  if (typeof device !== 'string') return false;
  if (allowedDevices.includes(device)) return true;
  for (const allowed of allowedDevices) {
    if ((await resolveMobileDeviceId(allowed)) === device) return true;
  }
  return false;
}

function deviceNotAllowedError(device: unknown, allowedDevices: string[]): FridaMcpError {
  const name = typeof device === 'string' ? device : JSON.stringify(device);
  return new FridaMcpError(
    'DEVICE_NOT_ALLOWED',
    `Device "${name}" is not in the configured allowedDevices allowlist (${allowedDevices.join(', ')}).`,
    [{ tool: 'list_devices', reason: 'See the connected devices and their ids' }],
    { requested_device: device, allowed_devices: allowedDevices },
  );
}

function undeterminedDeviceError(action: string, allowedDevices: string[]): FridaMcpError {
  return new FridaMcpError(
    'DEVICE_NOT_ALLOWED',
    `allowedDevices is configured but no device is known for "${action}", so mobile-mcp could pick one that is not allowed. ` +
      'Pass session_id or params.device, or select a device first.',
    [{ tool: 'select_device', reason: 'Select an allowed device' }],
    { action, allowed_devices: allowedDevices },
  );
}
