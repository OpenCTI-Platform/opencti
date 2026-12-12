import { beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (declared before the SUT import) ──────────────────────────────

const claimed = new Set<string>();

vi.mock('../../../../../src/database/redis', () => ({
  redisClaimXtmOneFlowCallback: vi.fn(async (tokenId: string) => {
    if (claimed.has(tokenId)) return false;
    claimed.add(tokenId);
    return true;
  }),
}));

vi.mock('../../../../../src/utils/platformCrypto', () => ({
  getPlatformCrypto: vi.fn(async () => ({
    deriveSecret: vi.fn(async () => Buffer.alloc(32, 7).toString('base64')),
  })),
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

// The real parser is tested with the AI agent component; this one is enough here.
vi.mock('../../../../../src/modules/playbook/components/ai-agent-component', () => ({
  parseStixBundle: (raw: string) => {
    try {
      const parsed = JSON.parse(raw);
      return parsed?.type === 'bundle' && Array.isArray(parsed.objects) ? parsed : null;
    } catch {
      return null;
    }
  },
}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import { SignJWT } from 'jose';
import {
  flowCallbackBundles,
  handleFlowCallback,
  mintFlowCallbackToken,
  postXtmOneFlowCallback,
  XTM_ONE_FLOW_ERROR_FIELD,
} from '../../../../../src/modules/playbook/components/xtm-one-flow-callback';
import { resumePlaybookStep } from '../../../../../src/manager/playbookManager/playbookManager';
import type { StixBundle } from '../../../../../src/types/stix-2-1-common';

// ── Fixtures ────────────────────────────────────────────────────────────

const KEPT_INDICATOR_ID = 'indicator--22222222-2222-2222-2222-222222222222';

const GIVEN: StixBundle = {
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

const CONTEXT = {
  execution_id: 'execution-id',
  event_id: 'event-id',
  playbook_id: 'playbook-id',
  step_id: 'node-id',
  previous_step_id: 'previous-node-id',
  data_instance_id: 'data-instance-id',
  execution_start: '2026-12-11T10:00:00.000Z',
};

// ── Tests ───────────────────────────────────────────────────────────────

describe('XTM One flow callback', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    claimed.clear();
    vi.mocked(resumePlaybookStep).mockResolvedValue(true);
  });

  it('resumes the step the token was minted for, with the bundle the flow returned', async () => {
    const token = await mintFlowCallbackToken(CONTEXT);

    const status = await handleFlowCallback({ token, run_id: 'run-1', status: 'completed', output: FLOW_OUTPUT, document: GIVEN });

    expect(status).toBe(202);
    const [, , resume] = vi.mocked(resumePlaybookStep).mock.calls[0];
    expect(resume).toMatchObject(CONTEXT);
    expect(resume.bundle.id).toBe('bundle--original');
    expect(resume.bundle.objects.map((o) => o.id)).toEqual([KEPT_INDICATOR_ID]);
    expect(resume.previousBundle).toEqual(GIVEN);
  });

  it('accepts a token once', async () => {
    const token = await mintFlowCallbackToken(CONTEXT);
    const body = { token, status: 'completed', output: FLOW_OUTPUT, document: GIVEN };

    expect(await handleFlowCallback(body)).toBe(202);
    expect(await handleFlowCallback(body)).toBe(401);
    expect(resumePlaybookStep).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['no token', async () => undefined],
    ['a token that is not one', async () => 'not-a-jwt'],
    ['a token signed with another key', async () => new SignJWT({ ctx: CONTEXT })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer('opencti-playbook')
      .setAudience('xtm-one-flow-callback')
      .setJti('jti-1')
      .setExpirationTime('1h')
      .sign(Buffer.alloc(32, 9))],
    ['an expired token', async () => new SignJWT({ ctx: CONTEXT })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer('opencti-playbook')
      .setAudience('xtm-one-flow-callback')
      .setJti('jti-2')
      .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
      .sign(Buffer.alloc(32, 7))],
  ])('refuses %s', async (_case, token) => {
    const status = await handleFlowCallback({ token: await token(), status: 'completed', output: FLOW_OUTPUT, document: GIVEN });

    expect(status).toBe(401);
    expect(resumePlaybookStep).not.toHaveBeenCalled();
  });

  it.each([
    ['the run failed', { status: 'failed', output: null, error: 'node failed' }, 'node failed'],
    ['the run was stopped', { status: 'cancelled', output: null, error: null }, 'The flow run ended cancelled.'],
    ['the output is not a bundle', { status: 'completed', output: 'Done.', error: null }, 'The flow output is not a STIX bundle.'],
  ])('marks the bundle as given when %s', (_case, result, reason) => {
    const { bundle, previousBundle } = flowCallbackBundles({ ...result, document: GIVEN });

    expect(previousBundle).toEqual(GIVEN);
    expect(bundle).toEqual({ ...GIVEN, [XTM_ONE_FLOW_ERROR_FIELD]: reason });
  });

  it.each([
    ['a body that is not one', undefined, 400],
    ['a valid token', 'mint', 202],
  ])('answers the HTTP route with %s', async (_case, token, expected) => {
    const body = token === 'mint'
      ? { token: await mintFlowCallbackToken(CONTEXT), status: 'completed', output: FLOW_OUTPUT, document: GIVEN }
      : undefined;
    const end = vi.fn();
    const status = vi.fn(() => ({ end }));

    await postXtmOneFlowCallback({ body }, { status });

    expect(status).toHaveBeenCalledWith(expected);
    expect(end).toHaveBeenCalled();
  });

  it('logs and drops a result whose playbook is gone, or that fails to resume', async () => {
    vi.mocked(resumePlaybookStep).mockResolvedValueOnce(false);
    expect(await handleFlowCallback({ token: await mintFlowCallbackToken(CONTEXT), status: 'failed', document: GIVEN })).toBe(202);
    vi.mocked(resumePlaybookStep).mockRejectedValueOnce(new Error('boom'));
    expect(await handleFlowCallback({ token: await mintFlowCallbackToken(CONTEXT), status: 'failed', document: GIVEN })).toBe(202);
    await new Promise((resolve) => {
      setTimeout(resolve, 0);
    });
    expect(resumePlaybookStep).toHaveBeenCalledTimes(2);
  });
});
