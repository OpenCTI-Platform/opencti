import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (declared before the SUT import) ──────────────────────────────

vi.mock('../../../../../src/modules/playbook/components/ai-agent-shared', () => ({
  isXtmOneConfigured: vi.fn(),
  resolveAgentJwtUser: vi.fn(),
  resolveRunAsUserId: vi.fn(),
  AGENT_CALL_TIMEOUT_MS: 600000,
}));

vi.mock('../../../../../src/modules/playbook/components/xtm-one-flow-shared', () => ({
  buildFlowIdOneOf: vi.fn(),
  listXtmFlows: vi.fn(),
  runXtmFlow: vi.fn(),
}));

vi.mock('../../../../../src/config/conf', () => ({
  logApp: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import { PLAYBOOK_XTM_ONE_FLOW_COMPONENT } from '../../../../../src/modules/playbook/components/xtm-one-flow-component';
import { isXtmOneConfigured, resolveAgentJwtUser, resolveRunAsUserId } from '../../../../../src/modules/playbook/components/ai-agent-shared';
import { buildFlowIdOneOf, listXtmFlows, runXtmFlow } from '../../../../../src/modules/playbook/components/xtm-one-flow-shared';
import type { StixBundle } from '../../../../../src/types/stix-2-1-common';
import type { ExecutorParameters } from '../../../../../src/modules/playbook/playbook-types';

// ── Fixtures ────────────────────────────────────────────────────────────

const FLOW_ID = 'f1047000-0000-4000-8000-000000000001';
const KEPT_INDICATOR_ID = 'indicator--22222222-2222-2222-2222-222222222222';

const ORIGINAL_BUNDLE: StixBundle = {
  id: 'bundle--original',
  spec_version: '2.1',
  type: 'bundle',
  objects: [
    { id: 'indicator--11111111-1111-1111-1111-111111111111', type: 'indicator', spec_version: '2.1' } as any,
    { id: KEPT_INDICATOR_ID, type: 'indicator', spec_version: '2.1' } as any,
  ],
};

const FLOW_OUTPUT = JSON.stringify({
  type: 'bundle',
  id: 'bundle--from-the-flow',
  objects: [{ id: KEPT_INDICATOR_ID, type: 'indicator', spec_version: '2.1' }],
});

const JWT_USER = { id: 'jwt-user-id', user_email: 'jwt-user@org.test' };

type Configuration = { flow_id: string; prompt?: string; run_as?: { label: string; value: string } };

const buildExecutorParams = (configuration: Configuration, bundle: StixBundle = ORIGINAL_BUNDLE) => ({
  eventId: 'event-id',
  executionId: 'execution-id',
  playbookId: 'playbook-id',
  dataInstanceId: 'data-instance-id',
  previousPlaybookNodeId: undefined,
  previousStepBundle: null,
  bundle,
  playbookNode: {
    id: 'node-id',
    name: 'Flow Node',
    component_id: PLAYBOOK_XTM_ONE_FLOW_COMPONENT.id,
    configuration,
  },
}) as unknown as ExecutorParameters<Configuration>;

// ── Tests ───────────────────────────────────────────────────────────────

describe('PLAYBOOK_XTM_ONE_FLOW_COMPONENT', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(isXtmOneConfigured).mockReturnValue(true);
    vi.mocked(resolveRunAsUserId).mockReturnValue(undefined);
    vi.mocked(resolveAgentJwtUser).mockResolvedValue(JWT_USER);
    vi.mocked(listXtmFlows).mockResolvedValue([{ id: FLOW_ID, name: 'Decay batch', description: '' }]);
    vi.mocked(runXtmFlow).mockResolvedValue({ run_id: 'run-1', status: 'completed', output: FLOW_OUTPUT, error: null });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('component metadata', () => {
    it('is an internal transform step with `out` and `unmodified` ports', () => {
      expect(PLAYBOOK_XTM_ONE_FLOW_COMPONENT.is_internal).toBe(true);
      expect(PLAYBOOK_XTM_ONE_FLOW_COMPONENT.is_entry_point).toBe(false);
      expect(PLAYBOOK_XTM_ONE_FLOW_COMPONENT.category).toBe('transform_and_enrich');
      expect(PLAYBOOK_XTM_ONE_FLOW_COMPONENT.ports.map((p) => p.id).sort()).toEqual(['out', 'unmodified']);
    });
  });

  describe('schema()', () => {
    it('hydrates the flow picker from XTM One, listed as the seeded platform admin', async () => {
      vi.mocked(buildFlowIdOneOf).mockResolvedValue([{ const: FLOW_ID, title: 'Decay batch' }]);

      const schema = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.schema();

      expect(resolveAgentJwtUser).toHaveBeenCalledWith();
      expect(buildFlowIdOneOf).toHaveBeenCalledWith(JWT_USER);
      expect((schema as any).properties.flow_id.oneOf).toEqual([{ const: FLOW_ID, title: 'Decay batch' }]);
    });
  });

  describe('executor', () => {
    it('sends the whole bundle and continues with the bundle the flow returns, envelope kept', async () => {
      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(
        buildExecutorParams({ flow_id: FLOW_ID, prompt: 'Keep the still malicious ones.' }),
      );

      expect(runXtmFlow).toHaveBeenCalledWith(FLOW_ID, ORIGINAL_BUNDLE, 'Keep the still malicious ones.', JWT_USER);
      expect(result.output_port).toBe('out');
      expect(result.bundle.id).toBe('bundle--original');
      expect(result.bundle.objects.map((o) => o.id)).toEqual([KEPT_INDICATOR_ID]);
    });

    it('checks the flow and runs it as the run-as identity', async () => {
      vi.mocked(resolveRunAsUserId).mockReturnValue('run-as-id');

      await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(
        buildExecutorParams({ flow_id: FLOW_ID, run_as: { label: 'Analyst', value: 'run-as-id' } }),
      );

      expect(resolveAgentJwtUser).toHaveBeenCalledWith('run-as-id');
      expect(listXtmFlows).toHaveBeenCalledWith(JWT_USER);
    });

    it('returns the bundle unmodified without calling XTM One when no flow is configured', async () => {
      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildExecutorParams({ flow_id: '' }));

      expect(result).toEqual({ output_port: 'unmodified', bundle: ORIGINAL_BUNDLE });
      expect(runXtmFlow).not.toHaveBeenCalled();
    });

    it('returns the bundle unmodified when XTM One is not configured', async () => {
      vi.mocked(isXtmOneConfigured).mockReturnValue(false);

      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildExecutorParams({ flow_id: FLOW_ID }));

      expect(result.output_port).toBe('unmodified');
      expect(resolveAgentJwtUser).not.toHaveBeenCalled();
      expect(runXtmFlow).not.toHaveBeenCalled();
    });

    it('returns the bundle unmodified when no identity can be resolved', async () => {
      vi.mocked(resolveAgentJwtUser).mockResolvedValue(null);

      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildExecutorParams({ flow_id: FLOW_ID }));

      expect(result.output_port).toBe('unmodified');
      expect(runXtmFlow).not.toHaveBeenCalled();
    });

    it('does not run a flow the run-as identity can no longer call', async () => {
      vi.mocked(listXtmFlows).mockResolvedValue([]);

      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildExecutorParams({ flow_id: FLOW_ID }));

      expect(result.output_port).toBe('unmodified');
      expect(runXtmFlow).not.toHaveBeenCalled();
    });

    it.each([
      ['the call failed', null],
      ['the run failed', { run_id: 'run-1', status: 'failed', output: null, error: 'node failed' }],
      ['the run was stopped', { run_id: 'run-1', status: 'cancelled', output: null, error: 'Stopped' }],
      ['the output is not a bundle', { run_id: 'run-1', status: 'completed', output: 'Done.', error: null }],
    ])('returns the bundle unmodified when %s', async (_case, answer) => {
      vi.mocked(runXtmFlow).mockResolvedValue(answer);

      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildExecutorParams({ flow_id: FLOW_ID }));

      expect(result).toEqual({ output_port: 'unmodified', bundle: ORIGINAL_BUNDLE });
    });
  });
});
