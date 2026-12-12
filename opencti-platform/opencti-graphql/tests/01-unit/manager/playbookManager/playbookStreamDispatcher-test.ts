import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PlaybookStreamDispatcher } from '../../../../src/manager/playbookManager/playbookStreamDispatcher';

const SECOND = 1000;
const MINUTE = 60 * SECOND;

const sleep = (ms: number) => new Promise<void>((resolve) => {
  setTimeout(resolve, ms);
});

const buildDispatcher = (overrides: Partial<ConstructorParameters<typeof PlaybookStreamDispatcher>[0]> = {}) => new PlaybookStreamDispatcher({
  maxConcurrency: 8,
  maxConcurrencyPerPlaybook: 4,
  maxPending: 1000,
  maxExecutionsPerEntity: 20,
  executionWindowMs: 15 * MINUTE,
  ...overrides,
});

describe('Playbook stream dispatcher', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('a stream playbook whose step takes 120 s does not delay another playbook on a later event', async () => {
    const dispatcher = buildDispatcher();
    const started: Array<{ playbookId: string; at: number }> = [];
    const t0 = Date.now();
    // Playbook A: a 120 s step (an AI agent call) on report-1
    await dispatcher.dispatch({
      playbookId: 'playbook-a',
      entityId: 'report-1',
      eventId: '1-0',
      run: async () => {
        started.push({ playbookId: 'playbook-a', at: Date.now() - t0 });
        await sleep(120 * SECOND);
      },
    });
    // One second later in the stream, playbook B matches another entity
    await vi.advanceTimersByTimeAsync(SECOND);
    await dispatcher.dispatch({
      playbookId: 'playbook-b',
      entityId: 'report-2',
      eventId: '2-0',
      run: async () => {
        started.push({ playbookId: 'playbook-b', at: Date.now() - t0 });
      },
    });
    await vi.advanceTimersByTimeAsync(0);
    const startOfB = started.find((s) => s.playbookId === 'playbook-b');
    expect(startOfB).toBeDefined();
    // B starts at its own event time, not after A's 120 s step
    expect(startOfB!.at).toBeLessThan(5 * SECOND);
    expect(dispatcher.stats().running).toBe(1);
    await vi.advanceTimersByTimeAsync(120 * SECOND);
    await dispatcher.idle();
    expect(dispatcher.stats()).toMatchObject({ running: 0, pending: 0, executed: 2 });
  });

  it('one playbook never takes every slot: other playbooks keep running', async () => {
    const dispatcher = buildDispatcher({ maxConcurrency: 4, maxConcurrencyPerPlaybook: 2 });
    const startedB: string[] = [];
    for (let i = 0; i < 10; i += 1) {
      await dispatcher.dispatch({ playbookId: 'slow', entityId: `report-${i}`, eventId: `${i}-0`, run: () => sleep(120 * SECOND) });
    }
    await dispatcher.dispatch({ playbookId: 'fast', entityId: 'report-x', eventId: '11-0', run: async () => {
      startedB.push('report-x');
    } });
    await vi.advanceTimersByTimeAsync(0);
    expect(startedB).toEqual(['report-x']);
    expect(dispatcher.stats().running).toBe(2);
    await vi.advanceTimersByTimeAsync(10 * 120 * SECOND);
    await dispatcher.idle();
    expect(dispatcher.stats()).toMatchObject({ running: 0, pending: 0, executed: 11 });
  });

  it('500 updates on one entity in 15 min give a bounded number of executions, the last on the latest state', async () => {
    const dispatcher = buildDispatcher();
    const executedStates: number[] = [];
    // One update every 1.8 s for 15 minutes, each step takes 140 s
    for (let i = 0; i < 500; i += 1) {
      const version = i;
      await dispatcher.dispatch({
        playbookId: 'categorizer',
        entityId: 'report-storm',
        eventId: `${i}-0`,
        run: async () => {
          executedStates.push(version);
          await sleep(140 * SECOND);
        },
      });
      await vi.advanceTimersByTimeAsync(1800);
    }
    await vi.advanceTimersByTimeAsync(30 * MINUTE);
    await dispatcher.idle();
    // At most one execution in flight per (playbook, entity): about 15 min / 140 s, far from 500
    expect(executedStates.length).toBeLessThanOrEqual(10);
    expect(executedStates[0]).toBe(0);
    expect(executedStates[executedStates.length - 1]).toBe(499);
    expect(dispatcher.stats().coalesced).toBeGreaterThanOrEqual(490);
  });

  it('loop guard: caps the executions per entity in the window and defers the latest event, never drops it', async () => {
    const warn = vi.fn();
    const conf = await import('../../../../src/config/conf');
    const warnSpy = vi.spyOn(conf.logApp, 'warn').mockImplementation(warn);
    const dispatcher = buildDispatcher({ maxExecutionsPerEntity: 3, executionWindowMs: 10 * MINUTE });
    const executedStates: number[] = [];
    // Fast steps (a ping-pong between playbooks): an event every 2 s for 2 minutes
    for (let i = 0; i < 60; i += 1) {
      const version = i;
      await dispatcher.dispatch({ playbookId: 'ping', entityId: 'report-loop', eventId: `${i}-0`, run: async () => {
        executedStates.push(version);
      } });
      await vi.advanceTimersByTimeAsync(2 * SECOND);
    }
    expect(executedStates).toEqual([0, 1, 2]);
    expect(dispatcher.stats().deferred).toBe(1);
    expect(warn).toHaveBeenCalledTimes(1);
    // At the end of the window the latest event runs once
    await vi.advanceTimersByTimeAsync(10 * MINUTE);
    await dispatcher.idle();
    expect(executedStates).toEqual([0, 1, 2, 59]);
    warnSpy.mockRestore();
  });

  it('a failing execution is logged and frees its slot', async () => {
    const conf = await import('../../../../src/config/conf');
    const errorSpy = vi.spyOn(conf.logApp, 'error').mockImplementation(() => {});
    const dispatcher = buildDispatcher({ maxConcurrency: 1, maxConcurrencyPerPlaybook: 1 });
    const executed: string[] = [];
    await dispatcher.dispatch({ playbookId: 'p', entityId: 'e1', eventId: '1-0', run: async () => {
      throw new Error('boom');
    } });
    await dispatcher.dispatch({ playbookId: 'p', entityId: 'e2', eventId: '2-0', run: async () => {
      executed.push('e2');
    } });
    await vi.advanceTimersByTimeAsync(0);
    await dispatcher.idle();
    expect(executed).toEqual(['e2']);
    expect(errorSpy).toHaveBeenCalledTimes(1);
    errorSpy.mockRestore();
  });

  it('applies backpressure when too many executions wait', async () => {
    const dispatcher = buildDispatcher({ maxConcurrency: 1, maxConcurrencyPerPlaybook: 1, maxPending: 2 });
    await dispatcher.dispatch({ playbookId: 'p', entityId: 'e0', eventId: '0-0', run: () => sleep(10 * SECOND) });
    await dispatcher.dispatch({ playbookId: 'p', entityId: 'e1', eventId: '1-0', run: () => sleep(10 * SECOND) });
    await dispatcher.dispatch({ playbookId: 'p', entityId: 'e2', eventId: '2-0', run: () => sleep(10 * SECOND) });
    let accepted = false;
    const blocked = dispatcher.dispatch({ playbookId: 'p', entityId: 'e3', eventId: '3-0', run: async () => {} }).then(() => {
      accepted = true;
    });
    await vi.advanceTimersByTimeAsync(0);
    expect(accepted).toBe(false);
    expect(dispatcher.stats().pending).toBe(2);
    await vi.advanceTimersByTimeAsync(10 * SECOND);
    await blocked;
    expect(accepted).toBe(true);
    await vi.advanceTimersByTimeAsync(30 * SECOND);
    await dispatcher.idle();
    expect(dispatcher.stats().executed).toBe(4);
  });
});
