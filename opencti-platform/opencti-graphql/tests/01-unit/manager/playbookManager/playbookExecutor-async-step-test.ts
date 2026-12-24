import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (declared before the SUT import) ──────────────────────────────

vi.mock('../../../../src/database/redis', () => ({
  redisPlaybookUpdate: vi.fn(),
}));

vi.mock('../../../../src/modules/playbook/playbook-components', () => ({
  PLAYBOOK_COMPONENTS: {},
}));

vi.mock('../../../../src/manager/playbookManager/playbookManagerUtils', () => ({
  isDebugPlaybook: vi.fn(() => false),
}));

vi.mock('../../../../src/manager/telemetryManager', () => ({
  addPlaybookExecutionCount: vi.fn(),
}));

vi.mock('../../../../src/modules/playbook/playbook-step-logs', () => ({
  findPlaybookName: vi.fn(async () => 'My playbook'),
}));

vi.mock('../../../../src/config/conf', () => ({
  logApp: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import { findPlaybookName } from '../../../../src/modules/playbook/playbook-step-logs';
import { playbookExecutor } from '../../../../src/manager/playbookManager/playbookExecutor';
import { redisPlaybookUpdate } from '../../../../src/database/redis';
import { logApp } from '../../../../src/config/conf';
import { PLAYBOOK_COMPONENTS } from '../../../../src/modules/playbook/playbook-components';
import type { ComponentDefinition, PlaybookComponent } from '../../../../src/modules/playbook/playbook-types';
import type { StixBundle } from '../../../../src/types/stix-2-1-common';

// ── Fixtures ────────────────────────────────────────────────────────────

const BUNDLE = { id: 'bundle--1', type: 'bundle', spec_version: '2.1', objects: [] } as unknown as StixBundle;

const component = (overrides: Partial<PlaybookComponent<object>>) => ({
  id: 'COMPONENT',
  name: 'Component',
  description: '',
  icon: '',
  is_entry_point: false,
  is_internal: true,
  ports: [{ id: 'out', type: 'out' }, { id: 'unmodified', type: 'out' }],
  configuration_schema: undefined,
  schema: async () => undefined,
  executor: vi.fn(),
  ...overrides,
}) as unknown as PlaybookComponent<object>;

const node = (id: string, componentId: string) => ({ id, name: id, component_id: componentId, configuration: '{}', position: { x: 0, y: 0 } });

const NEXT = component({ id: 'NEXT', executor: vi.fn(async ({ bundle }) => ({ output_port: undefined, bundle })) });

const DEFINITION = {
  nodes: [node('step', 'STEP'), node('next', 'NEXT')],
  links: [{ id: 'l1', from: { id: 'step', port: 'unmodified' }, to: { id: 'next' } }],
} as unknown as ComponentDefinition;

const run = (step: PlaybookComponent<object>, externalCallback?: { externalStartDate: string }) => playbookExecutor({
  eventId: 'event-id',
  executionId: 'execution-id',
  playbookId: 'playbook-id',
  dataInstanceId: 'data-instance-id',
  definition: DEFINITION,
  previousStep: null,
  nextStep: { component: step, instance: DEFINITION.nodes[0] },
  previousStepBundle: BUNDLE,
  bundle: BUNDLE,
  externalCallback,
});

const recorded = () => vi.mocked(redisPlaybookUpdate).mock.calls.map(([envelop, unless]) => ({ envelop, unless }));

// ── Tests ───────────────────────────────────────────────────────────────

describe('playbookExecutor and asynchronous steps', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (PLAYBOOK_COMPONENTS as Record<string, PlaybookComponent<object>>).NEXT = NEXT;
  });

  it('records a step that failed but goes on as failed, then follows its port', async () => {
    const step = component({ executor: vi.fn(async ({ bundle }) => ({ output_port: 'unmodified', bundle, error: 'XTM One answered HTTP 404: Flow not found' })) });

    await run(step);

    const [first] = recorded();
    expect(first.envelop.step_step).toMatchObject({ status: 'error', error: 'XTM One answered HTTP 404: Flow not found' });
    expect(NEXT.executor).toHaveBeenCalledTimes(1);
  });

  it('records a step that succeeded as before', async () => {
    const step = component({ executor: vi.fn(async ({ bundle }) => ({ output_port: 'unmodified', bundle })) });

    await run(step);

    expect(recorded()[0].envelop.step_step).toMatchObject({ status: 'success', error: undefined });
  });

  it('shows an asynchronous step as waiting, unless its end is already recorded', async () => {
    const step = component({ is_internal: false, notify: vi.fn(async () => ({ message: 'XTM One flow run run-1 started, waiting for its end' })) });

    await run(step);

    const [waiting] = recorded();
    expect(waiting.envelop.step_step).toMatchObject({ message: 'XTM One flow run run-1 started, waiting for its end', status: 'success' });
    expect(waiting.unless).toBe('step_step');
    expect(step.executor).not.toHaveBeenCalled();
  });

  it('records nothing for an asynchronous step that reports nothing', async () => {
    const step = component({ is_internal: false, notify: vi.fn(async () => undefined) });

    await run(step);

    expect(redisPlaybookUpdate).not.toHaveBeenCalled();
  });

  it('warns when an asynchronous step fails to notify', async () => {
    const failure = new Error('notification failure');
    const step = component({ is_internal: false, notify: vi.fn(async () => {
      throw failure;
    }) });

    await expect(run(step)).resolves.toBeUndefined();

    expect(logApp.warn).toHaveBeenCalledExactlyOnceWith('[OPENCTI-MODULE] Playbook manager asynchronous step error', {
      cause: failure,
      manager: 'PLAYBOOK_MANAGER',
      playbookId: 'playbook-id',
      executionId: 'execution-id',
      stepId: 'step',
      step_name: 'step',
    });
  });

  it('records the end of the asynchronous step when it resumes', async () => {
    const step = component({ is_internal: false, notify: vi.fn(), executor: vi.fn(async ({ bundle }) => ({ output_port: 'out', bundle })) });

    await run(step, { externalStartDate: '2026-12-11T10:00:00.000Z' });

    expect(step.notify).not.toHaveBeenCalled();
    const [end] = recorded();
    expect(end.envelop.step_step).toMatchObject({ status: 'success', in_timestamp: '2026-12-11T10:00:00.000Z' });
    expect(end.unless).toBeUndefined();
  });
});

describe('playbookExecutor and long running steps', () => {
  const MINUTE = 60 * 1000;
  const stillRunning = '[OPENCTI-MODULE] Playbook manager step still running';

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const slowStep = (duration: number) => component({
    executor: vi.fn(({ bundle }) => new Promise<{ output_port: undefined; bundle: StixBundle }>((resolve) => {
      setTimeout(() => resolve({ output_port: undefined, bundle }), duration);
    })),
  });

  it('stays silent for a step shorter than the threshold, also after its end', async () => {
    const execution = run(slowStep(4 * MINUTE));
    await vi.advanceTimersByTimeAsync(30 * MINUTE);
    await execution;

    expect(logApp.warn).not.toHaveBeenCalled();
  });

  it('warns every 5 minutes while a step is running, then stops', async () => {
    const execution = run(slowStep(11 * MINUTE));
    await vi.advanceTimersByTimeAsync(30 * MINUTE);
    await execution;

    expect(vi.mocked(logApp.warn).mock.calls).toEqual([5, 10].map((minutes) => [stillRunning, {
      manager: 'PLAYBOOK_MANAGER',
      playbookId: 'playbook-id',
      executionId: 'execution-id',
      eventId: 'event-id',
      stepId: 'step',
      playbook_name: 'My playbook',
      step_name: 'step',
      elapsed_ms: minutes * MINUTE,
    }]));
  });

  it('does not warn when the step ends while the playbook name is being looked up', async () => {
    vi.mocked(findPlaybookName).mockImplementationOnce(() => new Promise((resolve) => {
      setTimeout(() => resolve('My playbook'), 2 * MINUTE);
    }));

    const execution = run(slowStep(6 * MINUTE));
    await vi.advanceTimersByTimeAsync(30 * MINUTE);
    await execution;

    expect(logApp.warn).not.toHaveBeenCalled();
  });
});
