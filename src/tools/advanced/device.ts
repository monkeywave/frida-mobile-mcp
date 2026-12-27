import { z } from 'zod';
import { toolOutputSchema } from '../../helpers/output-schema.js';
import type { McpServer } from '@modelcontextprotocol/server';
import type { DeviceManager } from '../../device/manager.js';
import { getState } from '../../state.js';
import { buildResult, formatToolResponse } from '../../helpers/result-builder.js';
import { FridaMcpError, wrapFridaError } from '../../helpers/errors.js';
import { responseFormatSchema } from '../../constants.js';
import { JAILED_ANDROID_LIMITATION, isJailedAndroid } from '../../helpers/jailed-android.js';
import type { DeviceInfo } from '../../types.js';

/** `limitations` entries for a device that is only reachable without frida-server. */
function accessLimitations(info: DeviceInfo): string[] | undefined {
  const os = info.os ? (JSON.parse(info.os) as { id?: string }) : undefined;
  return isJailedAndroid({ access: info.access, os }) ? [JAILED_ANDROID_LIMITATION] : undefined;
}

export function registerAdvancedDeviceTools(server: McpServer, deviceManager: DeviceManager): void {
  server.registerTool(
    'list_devices',
    {
      title: 'List Devices',
      description: 'Enumerate all Frida-visible devices including local, USB, and remote devices. Equivalent to frida-ls-devices CLI command.',
      inputSchema: z.object({
        response_format: responseFormatSchema,
      }),
      outputSchema: toolOutputSchema(),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ response_format }) => {
      try {
        const devices = await deviceManager.listDevices();
        return formatToolResponse(buildResult({ devices }, [
          { tool: 'select_device', reason: 'Select a specific device' },
          { tool: 'explore_app', reason: 'Start exploring an app' },
        ]), response_format);
      } catch (err) {
        return formatToolResponse(wrapFridaError(err).toErrorResponse(), response_format);
      }
    }
  );

  server.registerTool(
    'select_device',
    {
      title: 'Select Device',
      description: 'Explicitly select the active Frida device for subsequent operations.',
      inputSchema: z.object({
        device_id: z.string().optional().describe('Device ID from list_devices'),
        type: z.enum(['usb', 'local', 'remote']).optional().describe('Device type'),
        host: z.string().optional().describe('Remote host:port for remote devices'),
        token: z.string().optional().describe('Remote only: auth token the frida-server was started with (--token). Never echoed back.'),
        certificate: z.string().optional().describe('Remote only: path to the PEM certificate of a TLS frida-server (--certificate)'),
        response_format: responseFormatSchema,
      }),
      outputSchema: toolOutputSchema(),
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ device_id, type, host, token, certificate, response_format }) => {
      try {
        const state = getState();
        const device = await deviceManager.resolve({ deviceId: device_id, type: type as any, host, token, certificate });
        state.selectedDevice = device;
        const info = await deviceManager.getDeviceInfo(device.id);
        // The result is built only from device info; the token/certificate never enter it.
        return formatToolResponse(buildResult({
          selected_device: info,
          message: `Device selected: ${device.name} (${device.id})`,
        }, [
          { tool: 'explore_app', reason: 'Start exploring an app on this device' },
          { tool: 'list_processes', reason: 'List running processes' },
        ], { limitations: accessLimitations(info) }), response_format);
      } catch (err) {
        return formatToolResponse(wrapFridaError(maskTokenInError(err, token)).toErrorResponse(), response_format);
      }
    }
  );

  server.registerTool(
    'get_device_info',
    {
      title: 'Get Device Info',
      description: 'Get detailed information about a device including OS version, architecture, and access mode (full, or jailed when no frida-server is reachable).',
      inputSchema: z.object({
        device_id: z.string().optional().describe('Device ID. Uses selected device if not specified.'),
        response_format: responseFormatSchema,
      }),
      outputSchema: toolOutputSchema(),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ device_id, response_format }) => {
      try {
        const state = getState();
        const id = device_id || state.selectedDeviceId;
        if (!id) {
          return formatToolResponse(buildResult({ error: 'No device selected. Use select_device or provide device_id.' }, [
            { tool: 'list_devices', reason: 'List available devices' },
          ]), response_format);
        }
        const info = await deviceManager.getDeviceInfo(id);
        return formatToolResponse(buildResult({ device: info }, [], { limitations: accessLimitations(info) }), response_format);
      } catch (err) {
        return formatToolResponse(wrapFridaError(err).toErrorResponse(), response_format);
      }
    }
  );
}

/**
 * frida (or a resolver error) could echo the remote auth token in its message. Mask it on the
 * raw message string before wrapping, so it cannot reach the error message or context.
 */
export function maskTokenInError(err: unknown, token: string | undefined): unknown {
  if (!token) return err;
  const message = err instanceof Error ? err.message : String(err);
  if (!message.includes(token)) return err;
  const masked = message.split(token).join('***');
  if (err instanceof FridaMcpError) {
    err.message = masked;
    return err;
  }
  return new Error(masked);
}
