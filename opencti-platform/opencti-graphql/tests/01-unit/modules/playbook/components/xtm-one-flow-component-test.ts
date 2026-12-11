import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (declared before the SUT import) ──────────────────────────────

vi.mock('../../../../../src/modules/playbook/components/ai-agent-shared', () => ({
  isXtmOneConfigured: vi.fn(),
  resolveAgentJwtUser: vi.fn(),
  resolveRunAsUserId: vi.fn(),
}));

vi.mock('../../../../../src/modules/playbook/components/xtm-one-flow-shared', () => ({
  buildFlowIdOneOf: vi.fn(),
  listXtmFlows: vi.fn(),
  startXtmFlow: vi.fn(),
}));

vi.mock('../../../../../src/modules/playbook/components/xtm-one-flow-callback', () => ({
  mintFlowCallbackToken: vi.fn(),
  XTM_ONE_FLOW_CALLBACK_PATH: '/playbook/xtm-one-flow/callback',
  XTM_ONE_FLOW_ERROR_FIELD: 'x_opencti_xtm_one_flow_error',
}));

vi.mock('../../../../../src/manager/playbookManager/playbookManager', () => ({
  resumePlaybookStep: vi.fn(),
}));

vi.mock('../../../../../src/utils/access', () => ({
  executionContext: vi.fn(() => ({})),
  SYSTEM_USER: { id: 'system' },
}));

vi.mock('../../../../../src/config/conf', () => ({
  logApp: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import { PLAYBOOK_XTM_ONE_FLOW_COMPONENT } from '../../../../../src/modules/playbook/components/xtm-one-flow-component';
import { isXtmOneConfigured, resolveAgentJwtUser, resolveRunAsUserId } from '../../../../../src/modules/playbook/components/ai-agent-shared';
import { buildFlowIdOneOf, listXtmFlows, startXtmFlow } from '../../../../../src/modules/playbook/components/xtm-one-flow-shared';
import { mintFlowCallbackToken } from '../../../../../src/modules/playbook/components/xtm-one-flow-callback';
import { resumePlaybookStep } from '../../../../../src/manager/playbookManager/playbookManager';
import type { StixBundle } from '../../../../../src/types/stix-2-1-common';
import type { ExecutorParameters } from '../../../../../src/modules/playbook/playbook-types';

// ── Fixtures ────────────────────────────────────────────────────────────

const FLOW_ID = 'f1047000-0000-4000-8000-000000000001';
const ERROR_FIELD = 'x_opencti_xtm_one_flow_error';

const ORIGINAL_BUNDLE: StixBundle = {
  id: 'bundle--original',
  spec_version: '2.1',
  type: 'bundle',
  objects: [{ id: 'indicator--11111111-1111-1111-1111-111111111111', type: 'indicator', spec_version: '2.1' } as any],
};

const JWT_USER = { id: 'jwt-user-id', user_email: 'jwt-user@org.test' };

type Configuration = { flow_id: string; prompt?: string; run_as?: { label: string; value: string } };

const buildParams = (configuration: Configuration, bundle: StixBundle = ORIGINAL_BUNDLE) => ({
  eventId: 'event-id',
  executionId: 'execution-id',
  playbookId: 'playbook-id',
  dataInstanceId: 'data-instance-id',
  previousPlaybookNodeId: 'previous-node-id',
  previousStepBundle: null,
  bundle,
  playbookNode: {
    id: 'node-id',
    name: 'Flow Node',
    component_id: PLAYBOOK_XTM_ONE_FLOW_COMPONENT.id,
    configuration,
  },
}) as unknown as ExecutorParameters<Configuration>;

const notify = (params: ExecutorParameters<Configuration>) => PLAYBOOK_XTM_ONE_FLOW_COMPONENT.notify!(params);

// ── Tests ───────────────────────────────────────────────────────────────

describe('PLAYBOOK_XTM_ONE_FLOW_COMPONENT', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(isXtmOneConfigured).mockReturnValue(true);
    vi.mocked(resolveRunAsUserId).mockReturnValue(undefined);
    vi.mocked(resolveAgentJwtUser).mockResolvedValue(JWT_USER);
    vi.mocked(listXtmFlows).mockResolvedValue([{ id: FLOW_ID, name: 'Decay batch', description: '' }]);
    vi.mocked(mintFlowCallbackToken).mockResolvedValue('one-time-token');
    vi.mocked(startXtmFlow).mockResolvedValue('run-1');
    vi.mocked(resumePlaybookStep).mockResolvedValue(true);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('component metadata', () => {
    it('is an asynchronous transform step with `out` and `unmodified` ports', () => {
      expect(PLAYBOOK_XTM_ONE_FLOW_COMPONENT.is_internal).toBe(false);
      expect(PLAYBOOK_XTM_ONE_FLOW_COMPONENT.notify).toBeDefined();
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

  describe('notify', () => {
    it('starts the flow on the whole bundle with a one-time callback for this step, and does not wait', async () => {
      await notify(buildParams({ flow_id: FLOW_ID, prompt: 'Keep the still malicious ones.' }));

      expect(mintFlowCallbackToken).toHaveBeenCalledWith(expect.objectContaining({
        execution_id: 'execution-id',
        event_id: 'event-id',
        playbook_id: 'playbook-id',
        step_id: 'node-id',
        previous_step_id: 'previous-node-id',
        data_instance_id: 'data-instance-id',
      }));
      expect(startXtmFlow).toHaveBeenCalledWith(
        FLOW_ID,
        ORIGINAL_BUNDLE,
        'Keep the still malicious ones.',
        { path: '/playbook/xtm-one-flow/callback', token: 'one-time-token' },
        JWT_USER,
      );
      expect(resumePlaybookStep).not.toHaveBeenCalled();
    });

    it('checks the flow and starts it as the run-as identity', async () => {
      vi.mocked(resolveRunAsUserId).mockReturnValue('run-as-id');

      await notify(buildParams({ flow_id: FLOW_ID, run_as: { label: 'Analyst', value: 'run-as-id' } }));

      expect(resolveAgentJwtUser).toHaveBeenCalledWith('run-as-id');
      expect(listXtmFlows).toHaveBeenCalledWith(JWT_USER);
    });

    it.each([
      ['no flow is configured', () => {}, { flow_id: '' }],
      ['XTM One is not configured', () => vi.mocked(isXtmOneConfigured).mockReturnValue(false), { flow_id: FLOW_ID }],
      ['no identity can be resolved', () => vi.mocked(resolveAgentJwtUser).mockResolvedValue(null), { flow_id: FLOW_ID }],
      ['the identity can no longer call the flow', () => vi.mocked(listXtmFlows).mockResolvedValue([]), { flow_id: FLOW_ID }],
      ['XTM One does not start the run', () => vi.mocked(startXtmFlow).mockResolvedValue(null), { flow_id: FLOW_ID }],
    ])('continues at once on `unmodified` when %s', async (_case, arrange, configuration) => {
      arrange();

      await notify(buildParams(configuration));

      expect(resumePlaybookStep).toHaveBeenCalledTimes(1);
      const [, , resume] = vi.mocked(resumePlaybookStep).mock.calls[0];
      expect(resume.step_id).toBe('node-id');
      expect(resume.previous_step_id).toBe('previous-node-id');
      expect(resume.previousBundle).toEqual(ORIGINAL_BUNDLE);
      expect((resume.bundle as any)[ERROR_FIELD]).toEqual(expect.any(String));
    });
  });

  describe('executor (on the callback)', () => {
    it('continues on `out` with the bundle the flow returned', async () => {
      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildParams({ flow_id: FLOW_ID }));

      expect(result).toEqual({ output_port: 'out', bundle: ORIGINAL_BUNDLE });
    });

    it('continues on `unmodified` with the bundle as given when the flow returned none', async () => {
      const marked = { ...ORIGINAL_BUNDLE, [ERROR_FIELD]: 'node failed' } as unknown as StixBundle;

      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildParams({ flow_id: FLOW_ID }, marked));

      expect(result).toEqual({ output_port: 'unmodified', bundle: ORIGINAL_BUNDLE });
    });
  });
});
