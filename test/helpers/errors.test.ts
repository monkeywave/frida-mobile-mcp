import { describe, it, expect } from 'vitest';
import {
  FridaMcpError,
  DeviceNotFoundError,
  ProcessNotFoundError,
  SessionLostError,
  ScriptError,
  CustomScriptDisabledError,
  MemoryWriteDisabledError,
  MobileMcpUnavailableError,
  RateLimitError,
  FritapAgentUnavailableError,
  wrapFridaError,
} from '../../src/helpers/errors.js';

describe('FridaMcpError', () => {
  it('creates error with code and message', () => {
    const err = new FridaMcpError('TEST_CODE', 'test message');
    expect(err.code).toBe('TEST_CODE');
    expect(err.message).toBe('test message');
    expect(err.recoveryActions).toEqual([]);
  });

  it('converts to error response format', () => {
    const err = new FridaMcpError('TEST', 'msg', [{ tool: 'get_status', reason: 'check' }]);
    const response = err.toErrorResponse();
    expect(response.error.code).toBe('TEST');
    expect(response.error.recovery_actions).toHaveLength(1);
    expect(response.error.recovery_actions[0].tool).toBe('get_status');
  });
});

describe('Specialized Errors', () => {
  it('DeviceNotFoundError has correct code and recovery actions', () => {
    const err = new DeviceNotFoundError('usb', ['local']);
    expect(err.code).toBe('DEVICE_NOT_FOUND');
    expect(err.recoveryActions.length).toBeGreaterThan(0);
    expect(err.context.available_devices).toEqual(['local']);
  });

  it('ProcessNotFoundError suggests explore_app', () => {
    const err = new ProcessNotFoundError('com.example');
    expect(err.code).toBe('PROCESS_NOT_FOUND');
    expect(err.recoveryActions.some(a => a.tool === 'explore_app')).toBe(true);
  });

  it('CustomScriptDisabledError suggests run_prebuilt_script', () => {
    const err = new CustomScriptDisabledError();
    expect(err.code).toBe('CUSTOM_SCRIPTS_DISABLED');
    expect(err.recoveryActions.some(a => a.tool === 'run_prebuilt_script')).toBe(true);
  });

  it('MemoryWriteDisabledError suggests read_memory', () => {
    const err = new MemoryWriteDisabledError();
    expect(err.code).toBe('MEMORY_WRITE_DISABLED');
    expect(err.recoveryActions.some(a => a.tool === 'read_memory')).toBe(true);
  });

  it('RateLimitError includes tool and limit', () => {
    const err = new RateLimitError('script', 10);
    expect(err.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(err.message).toContain('10');
  });
});

describe('wrapFridaError', () => {
  it('passes through FridaMcpError unchanged', () => {
    const original = new CustomScriptDisabledError();
    expect(wrapFridaError(original)).toBe(original);
  });

  it('wraps unknown errors with FRIDA_ERROR code', () => {
    const wrapped = wrapFridaError(new Error('random error'));
    expect(wrapped.code).toBe('FRIDA_ERROR');
    expect(wrapped.message).toBe('random error');
  });

  it('classifies device not found errors', () => {
    const wrapped = wrapFridaError(new Error('unable to find device with id'));
    expect(wrapped.code).toBe('DEVICE_NOT_FOUND');
    expect(wrapFridaError(new Error('Device not found')).code).toBe('DEVICE_NOT_FOUND');
  });

  it.each([
    ['process-not-found', 'PROCESS_NOT_FOUND'],
    ['executable-not-found', 'PROCESS_NOT_FOUND'],
    ['timed-out', 'FRIDA_TIMEOUT'],
  ])('prefers the frida error code %s over the message text', (fridaCode, expected) => {
    const err = Object.assign(new Error('some script text'), { code: fridaCode });
    expect(wrapFridaError(err).code).toBe(expected);
  });

  it('maps a missing gadget to GADGET_MISSING with the exact path and download URL', () => {
    const gadgetPath = '/Users/a script/.cache/frida/gadget-android-arm64.so';
    const err = Object.assign(
      new Error(`Need Gadget to attach on jailed Android; its default location is: ${gadgetPath}`),
      { code: 'not-supported' },
    );
    const wrapped = wrapFridaError(err);
    expect(wrapped).toMatchObject({ code: 'GADGET_MISSING', category: 'capability', context: { gadget_path: gadgetPath } });
    expect(wrapped.remediation).toContain(gadgetPath);
    expect(wrapped.remediation).toMatch(/releases\/download\/17\.[\d.]+\/frida-gadget-17\.[\d.]+-android-arm64\.so\.xz/);
  });

  it('maps a refused JDWP connection to APP_NOT_DEBUGGABLE', () => {
    const message = 'Unable to attach to pid 42; only debuggable apps are supported on jailed Android';
    const wrapped = wrapFridaError(Object.assign(new Error(message), { code: 'not-supported' }));
    expect(wrapped).toMatchObject({ code: 'APP_NOT_DEBUGGABLE', category: 'capability', message });
    expect(wrapped.remediation).toContain('android:debuggable');
  });

  it('maps an unreachable frida-server by code and by message', () => {
    const byCode = wrapFridaError(Object.assign(new Error('anything'), { code: 'server-not-running' }));
    const byMessage = wrapFridaError(new Error('Unable to connect to remote frida-server: closed'));
    for (const wrapped of [byCode, byMessage]) {
      expect(wrapped).toMatchObject({ code: 'FRIDA_SERVER_NOT_RUNNING', category: 'capability' });
      expect(wrapped.recoveryActions.map((a) => a.tool)).toContain('frida_server_status');
    }
  });

  it('falls back to the message for codes it does not map', () => {
    const err = Object.assign(new Error('unable to find process'), { code: 'EPERM' });
    expect(wrapFridaError(err).code).toBe('PROCESS_NOT_FOUND');
  });
});

describe('Error envelope classification (REA/ReVa conventions)', () => {
  it('maps RATE_LIMIT_EXCEEDED to resource and retryable', () => {
    const res = new RateLimitError('script', 10).toErrorResponse();
    expect(res.error.category).toBe('resource');
    expect(res.error.retryable).toBe(true);
    expect(res.error.remediation).toContain('retry');
    expect(res.error.recovery_actions.length).toBeGreaterThan(0);
  });

  it('maps CUSTOM_SCRIPTS_DISABLED to authorization with remediation text', () => {
    const res = new CustomScriptDisabledError().toErrorResponse();
    expect(res.error.category).toBe('authorization');
    expect(res.error.retryable).toBe(false);
    expect(res.error.remediation).toContain('allowCustomScripts');
  });

  it('maps DEVICE_NOT_FOUND to capability', () => {
    const res = new DeviceNotFoundError('usb').toErrorResponse();
    expect(res.error.category).toBe('capability');
    expect(res.error.retryable).toBe(false);
  });

  it('maps timeouts to timeout/retryable', () => {
    expect(new FridaMcpError('RPC_TIMEOUT', 'x').category).toBe('timeout');
    expect(new FridaMcpError('RPC_TIMEOUT', 'x').retryable).toBe(true);
    expect(new FridaMcpError('FRIDA_TIMEOUT', 'x').category).toBe('timeout');
    expect(new FridaMcpError('FRIDA_TIMEOUT', 'x').retryable).toBe(true);
  });

  it('maps SESSION_NOT_FOUND and INVALID_ARGUMENT to request', () => {
    expect(new FridaMcpError('SESSION_NOT_FOUND', 'x').category).toBe('request');
    expect(new FridaMcpError('INVALID_ARGUMENT', 'x').category).toBe('request');
  });

  it('falls back to provider for unknown codes', () => {
    const err = new FridaMcpError('SOMETHING_ELSE', 'x');
    expect(err.category).toBe('provider');
    expect(err.retryable).toBe(false);
  });

  it('derives remediation from a user_intervention recovery action', () => {
    const err = new MemoryWriteDisabledError();
    expect(err.remediation).toContain('memoryWriteEnabled');
    expect(err.toErrorResponse().error.remediation).toContain('memoryWriteEnabled');
  });

  it('accepts explicit overrides', () => {
    const err = new FridaMcpError('FRIDA_ERROR', 'x', [], {}, { category: 'timeout', retryable: true, remediation: 'retry' });
    const res = err.toErrorResponse();
    expect(res.error.category).toBe('timeout');
    expect(res.error.retryable).toBe(true);
    expect(res.error.remediation).toBe('retry');
  });

  it('omits remediation when none is known', () => {
    const res = new FridaMcpError('FRIDA_ERROR', 'x').toErrorResponse();
    expect('remediation' in res.error).toBe(false);
  });

  it('FritapAgentUnavailableError is a capability error with pip remediation', () => {
    const err = new FritapAgentUnavailableError('not installed', ['/a', '/b']);
    expect(err.code).toBe('FRITAP_AGENT_UNAVAILABLE');
    expect(err.category).toBe('capability');
    expect(err.remediation).toContain('pip install friTap');
    expect(err.context.searched).toEqual(['/a', '/b']);
  });
});

describe('toErrorResponse evidence_id', () => {
  it('stamps a fresh uuid evidence_id on every error body', () => {
    const err = new FridaMcpError('SESSION_NOT_FOUND', 'gone');
    const first = err.toErrorResponse().error.evidence_id;
    expect(first).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(err.toErrorResponse().error.evidence_id).not.toBe(first);
  });

  it('classifies EVIDENCE_NOT_FOUND as a non-retryable request error', () => {
    const err = new FridaMcpError('EVIDENCE_NOT_FOUND', 'unknown id');
    expect(err.category).toBe('request');
    expect(err.retryable).toBe(false);
  });
});

describe('details.partial_observation', () => {
  it('emits details.partial_observation attached via withPartialObservation', () => {
    const err = new FridaMcpError('FRIDA_ERROR', 'x').withPartialObservation({ seen: [1, 2] });
    expect(err.toErrorResponse().error.details).toEqual({ partial_observation: { seen: [1, 2] } });
  });

  it('attaches a partial observation via withPartialObservation and returns this', () => {
    const err = new FridaMcpError('FRIDA_ERROR', 'x');
    expect(err.withPartialObservation({ hits: 3 })).toBe(err);
    expect(err.toErrorResponse().error.details?.partial_observation).toEqual({ hits: 3 });
  });

  it('omits the details key when nothing was observed', () => {
    const res = new FridaMcpError('FRIDA_ERROR', 'x').toErrorResponse();
    expect('details' in res.error).toBe(false);
  });

  it('ScriptTimeoutError carries partial messages in both context and details', async () => {
    const { ScriptTimeoutError } = await import('../../src/tools/script.js');
    const messages = [{ type: 'send', payload: 'a' }, { type: 'send', payload: 'b' }];
    const err = new ScriptTimeoutError(1000, 'sc1', messages, false);
    expect(err.context.partial_messages).toEqual(messages);
    const res = err.toErrorResponse();
    expect(res.error.details?.partial_observation).toEqual({ partial_messages: messages });
  });

  it('ScriptTimeoutError caps partial messages at 50 in both places', async () => {
    const { ScriptTimeoutError } = await import('../../src/tools/script.js');
    const messages = Array.from({ length: 60 }, (_, i) => ({ i }));
    const err = new ScriptTimeoutError(1000, 'sc1', messages, true);
    expect((err.context.partial_messages as unknown[]).length).toBe(50);
    expect(((err.details?.partial_observation as any).partial_messages as unknown[]).length).toBe(50);
  });
});
