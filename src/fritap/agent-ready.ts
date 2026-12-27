/**
 * Waiting for friTap's `agent_ready` message before a suspended target is resumed.
 *
 * script.load() returns after the agent's top-level code, but on Android (and Linux QUIC-only) the
 * hooks are installed in setTimeout(0) phases after that. friTap v2.7.x sends `agent_ready` once
 * those phases are done; resuming earlier lets the first TLS handshakes run unhooked.
 *
 * The message arrives while the target is still suspended: the phases run on Frida's own JS thread
 * and Java.perform() only queues its callback until the app class loader exists, it does not block.
 * So `agent_ready` covers the native hooks; Java hooks still follow after the resume. friTap's host
 * waits at the same point (wait_for_agent_ready). Older agents never send the message.
 */
import type frida from 'frida';
import { log } from '../helpers/logger.js';

const AGENT_READY_CONTENT_TYPE = 'agent_ready';
const AGENT_READY_LITERAL = /(["'`])agent_ready\1/;

/** Longest wait for the message itself. */
export const AGENT_READY_TIMEOUT_MS = 4_000;
/**
 * Latest resume, counted from before the spawn. Android kills an app that stays suspended for more
 * than ~10 s, and spawn, attach and load already use part of that.
 */
export const SUSPENDED_START_BUDGET_MS = 8_000;

/** 'gone': the script was destroyed (target exited or session lost) before it reported. */
export type AgentReadyOutcome = 'ready' | 'timeout' | 'gone';

/** Whether this agent bundle sends `agent_ready` (friTap v2.6.5 and older do not). */
export function agentReportsReady(agentSource: string): boolean {
  return AGENT_READY_LITERAL.test(agentSource);
}

/** Time left to wait for the message when the spawn began at `spawnStartedAt`; 0 when the budget is used up. */
export function agentReadyWaitMs(spawnStartedAt: number, now: number = Date.now()): number {
  return Math.max(0, Math.min(AGENT_READY_TIMEOUT_MS, SUSPENDED_START_BUDGET_MS - (now - spawnStartedAt)));
}

/** Watch a script for `agent_ready`. Call before script.load(): the message can arrive during the load. */
export function watchAgentReady(script: frida.Script): Promise<'ready' | 'gone'> {
  return new Promise((resolve) => {
    script.message.connect((message: frida.Message) => {
      if (message.type === 'send' && isAgentReady(message.payload)) resolve('ready');
    });
    script.destroyed.connect(() => resolve('gone'));
  });
}

/** Wait for a watched agent within the start budget. Never throws: on a timeout the caller resumes anyway. */
export async function awaitAgentReady(ready: Promise<'ready' | 'gone'>, spawnStartedAt: number): Promise<AgentReadyOutcome> {
  const waitMs = agentReadyWaitMs(spawnStartedAt);
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<'timeout'>((resolve) => { timer = setTimeout(() => resolve('timeout'), waitMs); });
  const outcome = await Promise.race([ready, timeout]).finally(() => clearTimeout(timer));
  if (outcome === 'timeout') {
    log('warn', `friTap did not report its hooks installed within ${waitMs} ms; resuming anyway (handshakes at app start may lack keys)`);
  }
  return outcome;
}

function isAgentReady(payload: unknown): boolean {
  return typeof payload === 'object' && payload !== null
    && (payload as Record<string, unknown>).contentType === AGENT_READY_CONTENT_TYPE;
}
