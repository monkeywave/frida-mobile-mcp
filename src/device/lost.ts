import type frida from 'frida';

/**
 * Whether frida gave this device up (unplugged, emulator gone, frida-server connection closed for
 * good). A lost Device object never recovers: the device must be looked up again by id.
 */
export function isDeviceLost(device: frida.Device): boolean {
  try {
    return device.isLost?.() === true;
  } catch {
    return false;
  }
}
