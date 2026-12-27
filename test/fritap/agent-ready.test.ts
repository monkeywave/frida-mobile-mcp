import { describe, it, expect, vi, afterEach } from 'vitest';

vi.mock('../../src/helpers/logger.js', () => ({ log: vi.fn(), initLogger: vi.fn(), audit: vi.fn() }));

import { log } from '../../src/helpers/logger.js';
import {
  AGENT_READY_TIMEOUT_MS,
  agentReadyWaitMs,
  agentReportsReady,
  awaitAgentReady,
  SUSPENDED_START_BUDGET_MS,
  watchAgentReady,
} from '../../src/fritap/agent-ready.js';

function fakeScript() {
  const messageHandlers: Array<(m: unknown) => void> = [];
  const destroyedHandlers: Array<() => void> = [];
  return {
    script: {
      message: { connect: (h: (m: unknown) => void) => messageHandlers.push(h) },
      destroyed: { connect: (h: () => void) => destroyedHandlers.push(h) },
    } as any,
    send: (payload: unknown) => messageHandlers.forEach((h) => h({ type: 'send', payload })),
    destroy: () => destroyedHandlers.forEach((h) => h()),
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.mocked(log).mockClear();
});

describe('agentReportsReady', () => {
  it('detects the content type literal in the agent source only', () => {
    expect(agentReportsReady('var AGENT_READY_CONTENT_TYPE = "agent_ready";')).toBe(true);
    expect(agentReportsReady("send({contentType:'agent_ready'})")).toBe(true);
    expect(agentReportsReady('send({ contentType: "platform_report" }); // no agent_ready here')).toBe(false);
  });
});

describe('agentReadyWaitMs', () => {
  it('is capped by the timeout and by what is left of the suspended-start budget', () => {
    expect(agentReadyWaitMs(1_000, 1_000)).toBe(AGENT_READY_TIMEOUT_MS);
    expect(agentReadyWaitMs(0, SUSPENDED_START_BUDGET_MS - 500)).toBe(500);
    expect(agentReadyWaitMs(0, SUSPENDED_START_BUDGET_MS + 5_000)).toBe(0);
  });
});

describe('awaitAgentReady', () => {
  it('sees a message sent during the load, before the wait starts', async () => {
    const agent = fakeScript();
    const ready = watchAgentReady(agent.script);
    agent.send('config_batch');
    agent.send({ contentType: 'agent_ready' });
    await expect(awaitAgentReady(ready, Date.now())).resolves.toBe('ready');
    expect(log).not.toHaveBeenCalled();
  });

  it('stops waiting when the script is destroyed', async () => {
    const agent = fakeScript();
    const waiting = awaitAgentReady(watchAgentReady(agent.script), Date.now());
    agent.destroy();
    await expect(waiting).resolves.toBe('gone');
  });

  it('logs and gives up after the timeout', async () => {
    vi.useFakeTimers();
    const agent = fakeScript();
    const waiting = awaitAgentReady(watchAgentReady(agent.script), Date.now());
    agent.send({ contentType: 'platform_report' });
    await vi.advanceTimersByTimeAsync(AGENT_READY_TIMEOUT_MS);
    await expect(waiting).resolves.toBe('timeout');
    expect(log).toHaveBeenCalledWith('warn', expect.stringContaining('resuming anyway'));
  });
});
