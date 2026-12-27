import { randomUUID } from 'node:crypto';
import { gadgetInstallHint } from './jailed-android.js';
import type { ErrorCategory, ErrorDetails, ErrorResponse, RecoveryAction } from '../types.js';

/** Optional classification overrides; defaults are derived from the error code. */
export interface ErrorMeta {
  category?: ErrorCategory;
  retryable?: boolean;
  remediation?: string;
}

/**
 * Error code -> category/retryable defaults (REA/ReVa error envelope conventions).
 * Codes not listed here fall back to `provider` / not retryable.
 */
const ERROR_CLASSIFICATION: Record<string, { category: ErrorCategory; retryable: boolean }> = {
  INVALID_ARGUMENT: { category: 'request', retryable: false },
  INVALID_REQUEST: { category: 'request', retryable: false },
  SESSION_NOT_FOUND: { category: 'request', retryable: false },
  SCRIPT_NOT_FOUND: { category: 'request', retryable: false },
  HOOK_NOT_FOUND: { category: 'request', retryable: false },
  PROCESS_NOT_FOUND: { category: 'request', retryable: false },
  // Same vocabulary as the hook liveness reason; retryable because the class may load later.
  CLASS_NOT_LOADED: { category: 'request', retryable: true },
  EVIDENCE_NOT_FOUND: { category: 'request', retryable: false },
  CUSTOM_SCRIPTS_DISABLED: { category: 'authorization', retryable: false },
  MEMORY_WRITE_DISABLED: { category: 'authorization', retryable: false },
  ADB_SHELL_DISABLED: { category: 'authorization', retryable: false },
  NATIVE_INJECTION_DISABLED: { category: 'authorization', retryable: false },
  DEVICE_NOT_ALLOWED: { category: 'authorization', retryable: false },
  DEVICE_NOT_FOUND: { category: 'capability', retryable: false },
  MOBILE_MCP_UNAVAILABLE: { category: 'capability', retryable: false },
  FRITAP_AGENT_UNAVAILABLE: { category: 'capability', retryable: false },
  FRIDA_SERVER_NOT_RUNNING: { category: 'capability', retryable: false },
  GADGET_MISSING: { category: 'capability', retryable: false },
  APP_NOT_DEBUGGABLE: { category: 'capability', retryable: false },
  PLATFORM_UNSUPPORTED: { category: 'capability', retryable: false },
  RPC_TIMEOUT: { category: 'timeout', retryable: true },
  FRIDA_TIMEOUT: { category: 'timeout', retryable: true },
  RATE_LIMIT_EXCEEDED: { category: 'resource', retryable: true },
  RATE_LIMITED: { category: 'resource', retryable: true },
  SESSION_LIMIT_REACHED: { category: 'resource', retryable: true },
  SESSION_LOST: { category: 'provider', retryable: false },
  SCRIPT_ERROR: { category: 'provider', retryable: false },
  FRIDA_ERROR: { category: 'provider', retryable: false },
};

export function classifyErrorCode(code: string): { category: ErrorCategory; retryable: boolean } {
  return ERROR_CLASSIFICATION[code] ?? { category: 'provider', retryable: false };
}

export class FridaMcpError extends Error {
  code: string;
  category: ErrorCategory;
  retryable: boolean;
  remediation?: string;
  recoveryActions: RecoveryAction[];
  context: Record<string, unknown>;
  details?: ErrorDetails;

  constructor(
    code: string,
    message: string,
    recoveryActions: RecoveryAction[] = [],
    context: Record<string, unknown> = {},
    meta: ErrorMeta = {}
  ) {
    super(message);
    this.name = 'FridaMcpError';
    this.code = code;
    this.recoveryActions = recoveryActions;
    this.context = context;
    const defaults = classifyErrorCode(code);
    this.category = meta.category ?? defaults.category;
    this.retryable = meta.retryable ?? defaults.retryable;
    this.remediation = meta.remediation ?? remediationFromRecoveryActions(recoveryActions);
  }

  /** Attach what was observed before the failure (REA `details.partial_observation`). Returns `this`. */
  withPartialObservation(observation: unknown): this {
    this.details = { ...this.details, partial_observation: observation };
    return this;
  }

  toErrorResponse(): ErrorResponse {
    return {
      error: {
        code: this.code,
        category: this.category,
        message: this.message,
        retryable: this.retryable,
        ...(this.remediation ? { remediation: this.remediation } : {}),
        recovery_actions: this.recoveryActions,
        context: this.context,
        ...(this.details ? { details: this.details } : {}),
        evidence_id: randomUUID(),
      },
    };
  }
}

/** The first `user_intervention` recovery action doubles as the human-readable remediation. */
function remediationFromRecoveryActions(actions: RecoveryAction[]): string | undefined {
  const intervention = actions.find((a) => a.action === 'user_intervention' && a.message);
  return intervention?.message;
}

export class DeviceNotFoundError extends FridaMcpError {
  constructor(requested?: string, available?: string[]) {
    super(
      'DEVICE_NOT_FOUND',
      requested
        ? `Device "${requested}" not found or disconnected.`
        : 'No USB device detected.',
      [
        { tool: 'get_status', reason: 'Check available devices' },
        {
          action: 'user_intervention',
          message: 'Connect a device and ensure frida-server is running on it',
        },
      ],
      { requested_device: requested, available_devices: available }
    );
  }
}

export class ProcessNotFoundError extends FridaMcpError {
  constructor(target: string) {
    super(
      'PROCESS_NOT_FOUND',
      `Process "${target}" not found on the device.`,
      [
        { tool: 'get_status', reason: 'List running processes' },
        { tool: 'explore_app', args: { target }, reason: 'Try launching the app first' },
      ],
      { target }
    );
  }
}

export class SessionLostError extends FridaMcpError {
  constructor(sessionId: string, reason?: string) {
    super(
      'SESSION_LOST',
      `Session "${sessionId}" detached${reason ? `: ${reason}` : ''}.`,
      [
        { tool: 'get_status', reason: 'Check current session state' },
        { tool: 'explore_app', reason: 'Re-attach to the target app' },
      ],
      { session_id: sessionId, reason }
    );
  }
}

export class ScriptError extends FridaMcpError {
  constructor(message: string, scriptSource?: string) {
    super(
      'SCRIPT_ERROR',
      `Script error: ${message}`,
      [
        { tool: 'frida_help', args: { topic: 'examples' }, reason: 'See script examples' },
      ],
      { script_preview: scriptSource?.slice(0, 200) }
    );
  }
}

export class CustomScriptDisabledError extends FridaMcpError {
  constructor(detail?: string) {
    super(
      'CUSTOM_SCRIPTS_DISABLED',
      detail ?? 'Custom script execution is disabled. Use pre-built scripts or enable allowCustomScripts in config.',
      [
        { tool: 'run_prebuilt_script', reason: 'Use a pre-built script instead' },
        { tool: 'frida_help', args: { topic: 'scripts' }, reason: 'See available pre-built scripts' },
        {
          action: 'user_intervention',
          message: 'Set allowCustomScripts: true in ~/.config/frida-mobile-mcp/config.json',
        },
      ],
      {},
      {
        category: 'authorization',
        remediation: 'Enable custom scripts by setting allowCustomScripts: true in ~/.config/frida-mobile-mcp/config.json (or pass --allow-custom-scripts), then retry. Prefer run_prebuilt_script when a built-in script covers the task.',
      }
    );
  }
}

export class MemoryWriteDisabledError extends FridaMcpError {
  constructor(detail?: string) {
    super(
      'MEMORY_WRITE_DISABLED',
      detail ?? 'Memory write operations are disabled by default for safety.',
      [
        { tool: 'read_memory', reason: 'Read memory instead (always allowed)' },
        {
          action: 'user_intervention',
          message: 'Set memoryWriteEnabled: true in ~/.config/frida-mobile-mcp/config.json',
        },
      ]
    );
  }
}

export class AdbShellDisabledError extends FridaMcpError {
  constructor(detail?: string) {
    super(
      'ADB_SHELL_DISABLED',
      detail ?? 'adb_shell runs arbitrary device commands and is disabled by default.',
      [
        {
          action: 'user_intervention',
          message: 'Set allowAdbShell: true in ~/.config/frida-mobile-mcp/config.json (or FRIDA_MCP_ALLOW_ADB_SHELL=1)',
        },
      ],
      {},
      {
        category: 'authorization',
        remediation: 'Enable allowAdbShell (config or FRIDA_MCP_ALLOW_ADB_SHELL=1) to run raw device shell commands, then retry. Prefer the typed adb tools (adb_logcat/pull/push/forward) when they cover the task.',
      }
    );
  }
}

export class NativeInjectionDisabledError extends FridaMcpError {
  constructor(detail?: string) {
    super(
      'NATIVE_INJECTION_DISABLED',
      detail ?? 'Native library injection is disabled by default: it runs arbitrary native code in the target.',
      [
        { tool: 'run_prebuilt_script', reason: 'Prefer a built-in script when it covers the task' },
        {
          action: 'user_intervention',
          message: 'Set allowNativeInjection: true in ~/.config/frida-mobile-mcp/config.json (or FRIDA_MCP_ALLOW_NATIVE_INJECTION=1)',
        },
      ],
      {},
      {
        category: 'authorization',
        remediation: 'Enable allowNativeInjection (config or FRIDA_MCP_ALLOW_NATIVE_INJECTION=1) to let inject_library load a native .so/.dylib into the target, then retry. It is a separate capability from allowCustomScripts.',
      }
    );
  }
}

export class MobileMcpUnavailableError extends FridaMcpError {
  constructor(reason: string) {
    super(
      'MOBILE_MCP_UNAVAILABLE',
      `mobile-mcp is not available: ${reason}`,
      [
        {
          action: 'user_intervention',
          message: 'Install mobile-mcp: npm install -g @mobilenext/mobile-mcp',
        },
        { tool: 'get_status', reason: 'All Frida tools continue to work normally' },
      ],
      { reason }
    );
  }
}

export class RateLimitError extends FridaMcpError {
  constructor(tool: string, limit: number) {
    super(
      'RATE_LIMIT_EXCEEDED',
      `Rate limit exceeded for ${tool}. Maximum ${limit} calls per minute.`,
      [
        { action: 'user_intervention', message: 'Wait a moment and try again' },
      ],
      { tool, limit },
      { category: 'resource', retryable: true, remediation: `Wait up to a minute and retry; the limit is ${limit} ${tool} calls per minute.` }
    );
  }
}

export class FritapAgentUnavailableError extends FridaMcpError {
  constructor(reason: string, searched: string[] = []) {
    super(
      'FRITAP_AGENT_UNAVAILABLE',
      `friTap agent bundle (fritap_agent.js) not found: ${reason}`,
      [
        {
          action: 'user_intervention',
          message: 'Install friTap (pip install friTap) or set FRITAP_AGENT_PATH=/path/to/fritap_agent.js, or call capture_tls with allow_download: true',
        },
        { tool: 'bypass_ssl_pinning', reason: 'Pinning bypass works without friTap' },
        { tool: 'run_prebuilt_script', args: { script_name: 'network_inspector' }, reason: 'HTTP-level monitoring without friTap' },
      ],
      { reason, searched },
      {
        category: 'capability',
        remediation: 'Run `pip install friTap` (the bundle is friTap/fritap_agent.js inside the package), or set FRITAP_AGENT_PATH to a frida-compile bundle, or allow the tool to download the pinned release with allow_download: true.',
      }
    );
  }
}

export class FridaServerNotRunningError extends FridaMcpError {
  constructor(message: string) {
    super(
      'FRIDA_SERVER_NOT_RUNNING',
      message,
      [
        { tool: 'frida_server_status', reason: 'Android: check frida-server and get the matching download URL' },
        { tool: 'get_device_info', reason: 'Check the access mode (full or jailed)' },
        {
          action: 'user_intervention',
          message: 'Start a frida-server matching frida-node on the device (Android: frida_server_start, needs root). ' +
            'On a non-rooted Android device this operation is not available; attaching to and spawning debuggable apps is.',
        },
      ]
    );
  }
}

/** Attach/spawn without frida-server needs a gadget file on the host, and Frida did not find it. */
export class GadgetMissingError extends FridaMcpError {
  constructor(message: string, gadgetPath: string) {
    super(
      'GADGET_MISSING',
      message,
      [
        { action: 'user_intervention', message: `${gadgetInstallHint(gadgetPath)} On a rooted device, start frida-server instead.` },
        { tool: 'frida_server_status', reason: 'Get the device ABI and the matching gadget and frida-server URLs' },
      ],
      { gadget_path: gadgetPath }
    );
  }
}

export class AppNotDebuggableError extends FridaMcpError {
  constructor(message: string) {
    super(
      'APP_NOT_DEBUGGABLE',
      message,
      [
        {
          action: 'user_intervention',
          message: 'Without frida-server only apps built with android:debuggable="true" can be instrumented. ' +
            'Use a debug build of the app, or a rooted device/emulator running frida-server.',
        },
        { tool: 'frida_server_status', reason: 'On a rooted device: check why frida-server is not reachable' },
      ]
    );
  }
}

/** Errors frida-core 17.32 raises on the frida-server-less Android path (droidy-host-session.vala, injector.vala). */
function errorFromJailedAndroid(message: string): FridaMcpError | null {
  const gadgetPath = /Need Gadget to attach on jailed Android; its default location is: (.+)/.exec(message)?.[1];
  if (gadgetPath) return new GadgetMissingError(message, gadgetPath);
  if (message.includes('only debuggable apps are supported on jailed Android')) return new AppNotDebuggableError(message);
  return null;
}

/** `error.code` set by frida-node >= 17.32.2; undefined on older versions and non-Frida errors. */
function fridaErrorCode(err: unknown): string | undefined {
  const code = (err as { code?: unknown } | null | undefined)?.code;
  return typeof code === 'string' ? code : undefined;
}

/** Classify by Frida's own error code, which does not depend on the message wording. */
function errorFromFridaCode(code: string | undefined, message: string): FridaMcpError | null {
  switch (code) {
    case 'process-not-found':
    case 'executable-not-found':
      return new ProcessNotFoundError(message);
    case 'server-not-running':
      return new FridaServerNotRunningError(message);
    case 'timed-out':
      return new FridaMcpError('FRIDA_TIMEOUT', message, [
        { tool: 'get_status', reason: 'Check current state, then retry' },
      ]);
    default:
      return null;
  }
}

export function wrapFridaError(err: unknown): FridaMcpError {
  if (err instanceof FridaMcpError) return err;

  const message = err instanceof Error ? err.message : String(err);

  const jailed = errorFromJailedAndroid(message);
  if (jailed) return jailed;

  const byCode = errorFromFridaCode(fridaErrorCode(err), message);
  if (byCode) return byCode;

  if (/unable to find device|device not found/i.test(message)) {
    return new DeviceNotFoundError();
  }
  if (/unable to connect to remote frida-server/i.test(message)) {
    return new FridaServerNotRunningError(message);
  }
  if (message.includes('unable to find process')) {
    return new ProcessNotFoundError(message);
  }
  if (message.includes('detached')) {
    return new SessionLostError('unknown', message);
  }
  if (message.includes('script')) {
    return new ScriptError(message);
  }

  return new FridaMcpError('FRIDA_ERROR', message, [
    { tool: 'get_status', reason: 'Check current state' },
  ]);
}
