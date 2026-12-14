import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (declared before the SUT import) ──────────────────────────────

vi.mock('../../../../../src/modules/playbook/components/ai-agent-shared', () => ({
  isXtmOneConfigured: vi.fn(),
  resolveAgentJwtUser: vi.fn(),
  resolveRunAsUserId: vi.fn(),
}));

vi.mock('../../../../../src/modules/playbook/components/xtm-one-flow-shared', () => ({
  buildFlowIdOneOf: vi.fn(),
  startXtmFlow: vi.fn(),
}));

vi.mock('../../../../../src/modules/playbook/components/xtm-one-flow-callback', () => ({
  claimFlowCallbackToken: vi.fn(),
  mintFlowCallbackToken: vi.fn(),
  resumeFlowStep: vi.fn(),
  savePendingFlowRun: vi.fn(),
  XTM_ONE_FLOW_CALLBACK_PATH: '/playbook/xtm-one-flow/callback',
  XTM_ONE_FLOW_ERROR_FIELD: 'x_opencti_xtm_one_flow_error',
}));

vi.mock('../../../../../src/config/conf', () => ({
  logApp: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import { PLAYBOOK_XTM_ONE_FLOW_COMPONENT } from '../../../../../src/modules/playbook/components/xtm-one-flow-component';
import { isXtmOneConfigured, resolveAgentJwtUser, resolveRunAsUserId } from '../../../../../src/modules/playbook/components/ai-agent-shared';
import { buildFlowIdOneOf, startXtmFlow } from '../../../../../src/modules/playbook/components/xtm-one-flow-shared';
import { claimFlowCallbackToken, mintFlowCallbackToken, resumeFlowStep, savePendingFlowRun } from '../../../../../src/modules/playbook/components/xtm-one-flow-callback';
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
    vi.mocked(mintFlowCallbackToken).mockResolvedValue({ token: 'one-time-token', tokenId: 'token-id' });
    vi.mocked(claimFlowCallbackToken).mockResolvedValue(true);
    vi.mocked(startXtmFlow).mockResolvedValue({ runId: 'run-1' });
    vi.mocked(resumeFlowStep).mockResolvedValue(true);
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
      const notification = await notify(buildParams({ flow_id: FLOW_ID, prompt: 'Keep the still malicious ones.' }));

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
      expect(resumeFlowStep).not.toHaveBeenCalled();
      // The trace shows the run it waits for.
      expect(notification).toEqual({ message: expect.stringContaining('run-1') });
    });

    it('keeps the bundle it sent and the run it waits for under the token', async () => {
      vi.mocked(resolveRunAsUserId).mockReturnValue('run-as-id');

      await notify(buildParams({ flow_id: FLOW_ID, run_as: { label: 'Analyst', value: 'run-as-id' } }));

      expect(savePendingFlowRun).toHaveBeenCalledWith('token-id', expect.objectContaining({
        run_id: 'run-1',
        flow_id: FLOW_ID,
        run_as_user_id: 'run-as-id',
        bundle: ORIGINAL_BUNDLE,
        context: expect.objectContaining({ execution_id: 'execution-id', step_id: 'node-id' }),
      }));
    });

    it('starts the flow as the run-as identity, which XTM One checks, without listing the flows', async () => {
      vi.mocked(resolveRunAsUserId).mockReturnValue('run-as-id');

      await notify(buildParams({ flow_id: FLOW_ID, run_as: { label: 'Analyst', value: 'run-as-id' } }));

      expect(resolveAgentJwtUser).toHaveBeenCalledWith('run-as-id');
      expect(buildFlowIdOneOf).not.toHaveBeenCalled();
    });

    it.each([
      ['no flow is configured', () => {}, { flow_id: '' }],
      ['XTM One is not configured', () => vi.mocked(isXtmOneConfigured).mockReturnValue(false), { flow_id: FLOW_ID }],
      ['no identity can be resolved', () => vi.mocked(resolveAgentJwtUser).mockResolvedValue(null), { flow_id: FLOW_ID }],
    ])('continues at once on `unmodified` when %s', async (_case, arrange, configuration) => {
      arrange();

      const notification = await notify(buildParams(configuration));

      expect(startXtmFlow).not.toHaveBeenCalled();
      expect(resumeFlowStep).toHaveBeenCalledTimes(1);
      const [context, previousBundle, bundle] = vi.mocked(resumeFlowStep).mock.calls[0];
      expect(context.step_id).toBe('node-id');
      expect(context.previous_step_id).toBe('previous-node-id');
      expect(previousBundle).toEqual(ORIGINAL_BUNDLE);
      expect((bundle as any)[ERROR_FIELD]).toEqual(expect.any(String));
      expect(notification).toBeUndefined();
    });

    it('continues on `unmodified` with the reason XTM One gave when the run does not start', async () => {
      vi.mocked(startXtmFlow).mockResolvedValue({ error: 'XTM One answered HTTP 404: Flow not found' });

      await notify(buildParams({ flow_id: FLOW_ID }));

      expect(claimFlowCallbackToken).toHaveBeenCalledWith('token-id');
      expect(savePendingFlowRun).not.toHaveBeenCalled();
      const [, , bundle] = vi.mocked(resumeFlowStep).mock.calls[0];
      expect((bundle as any)[ERROR_FIELD]).toBe('XTM One answered HTTP 404: Flow not found');
    });

    it('never resumes twice: the start call failed but the callback came first', async () => {
      vi.mocked(startXtmFlow).mockResolvedValue({ error: 'XTM One could not be reached: socket hang up' });
      // The callback already used the token: it resumed the execution.
      vi.mocked(claimFlowCallbackToken).mockResolvedValue(false);

      await notify(buildParams({ flow_id: FLOW_ID }));

      expect(resumeFlowStep).not.toHaveBeenCalled();
    });
  });

  describe('executor (on the callback)', () => {
    it('continues on `out` with the bundle the flow returned', async () => {
      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildParams({ flow_id: FLOW_ID }));

      expect(result).toEqual({ output_port: 'out', bundle: ORIGINAL_BUNDLE });
    });

    it('continues on `unmodified` with the bundle as given, the step failed with the reason', async () => {
      const marked = { ...ORIGINAL_BUNDLE, [ERROR_FIELD]: 'node failed' } as unknown as StixBundle;

      const result = await PLAYBOOK_XTM_ONE_FLOW_COMPONENT.executor(buildParams({ flow_id: FLOW_ID }, marked));

      expect(result).toEqual({ output_port: 'unmodified', bundle: ORIGINAL_BUNDLE, error: 'node failed' });
    });
  });
});
