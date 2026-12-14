import { beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (declared before the SUT import) ──────────────────────────────

const claimed = new Set<string>();
const pending = new Map<string, string>();
const schedule = new Map<string, number>();

vi.mock('../../../../../src/database/redis', () => ({
  redisClaimXtmOneFlowCallback: vi.fn(async (tokenId: string) => {
    if (claimed.has(tokenId)) return false;
    claimed.add(tokenId);
    return true;
  }),
  redisSetXtmOneFlowPending: vi.fn(async (tokenId: string, data: object, _ttl: number, nextCheck: number) => {
    pending.set(tokenId, JSON.stringify(data));
    schedule.set(tokenId, nextCheck);
  }),
  redisGetXtmOneFlowPending: vi.fn(async (tokenId: string) => {
    const data = pending.get(tokenId);
    return data ? JSON.parse(data) : null;
  }),
  redisDueXtmOneFlowPending: vi.fn(async (now: number) => [...schedule.entries()].filter(([, at]) => at <= now).map(([id]) => id)),
  redisRescheduleXtmOneFlowPending: vi.fn(async (tokenId: string, nextCheck: number) => {
    schedule.set(tokenId, nextCheck);
  }),
  redisDeleteXtmOneFlowPending: vi.fn(async (tokenId: string) => {
    pending.delete(tokenId);
    schedule.delete(tokenId);
  }),
}));

vi.mock('../../../../../src/modules/playbook/components/ai-agent-shared', () => ({
  resolveAgentJwtUser: vi.fn(async () => ({ id: 'jwt-user-id', user_email: 'jwt-user@org.test' })),
}));

vi.mock('../../../../../src/modules/playbook/components/xtm-one-flow-shared', () => ({
  getXtmFlowRun: vi.fn(),
  XTM_FLOW_RUN_ENDED: ['completed', 'failed', 'cancelled'],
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
  checkPendingXtmOneFlowRuns,
  claimFlowCallbackToken,
  flowCallbackBundles,
  handleFlowCallback,
  mintFlowCallbackToken as mintFlowCallbackTokenWithId,
  postXtmOneFlowCallback,
  savePendingFlowRun,
  XTM_ONE_FLOW_CALLBACK_TTL_SECONDS,
  XTM_ONE_FLOW_CHECK_INTERVAL_MS,
  XTM_ONE_FLOW_ERROR_FIELD,
} from '../../../../../src/modules/playbook/components/xtm-one-flow-callback';
import { resumePlaybookStep } from '../../../../../src/manager/playbookManager/playbookManager';
import { getXtmFlowRun } from '../../../../../src/modules/playbook/components/xtm-one-flow-shared';
import { logApp } from '../../../../../src/config/conf';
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

const mintFlowCallbackToken = async (context: typeof CONTEXT) => (await mintFlowCallbackTokenWithId(context)).token;

// The callback resumes in the background.
const flush = () => new Promise((resolve) => {
  setTimeout(resolve, 0);
});

const STARTED_AT = Date.parse('2026-12-11T10:00:00.000Z');

const waitFor = async (tokenId: string, startedAt = STARTED_AT) => savePendingFlowRun(tokenId, {
  context: CONTEXT,
  run_id: 'run-1',
  flow_id: 'flow-1',
  bundle: GIVEN,
  started_at: startedAt,
});

// ── Tests ───────────────────────────────────────────────────────────────

describe('XTM One flow callback', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    claimed.clear();
    pending.clear();
    schedule.clear();
    vi.mocked(resumePlaybookStep).mockResolvedValue(true);
  });

  it('resumes the step the token was minted for, with the bundle the flow returned', async () => {
    const token = await mintFlowCallbackToken(CONTEXT);

    const status = await handleFlowCallback({ token, run_id: 'run-1', status: 'completed', output: FLOW_OUTPUT, document: GIVEN });

    expect(status).toBe(202);
    await flush();
    const [, , resume] = vi.mocked(resumePlaybookStep).mock.calls[0];
    expect(resume).toMatchObject({ ...CONTEXT, onlyIfRunning: true });
    expect(resume.bundle.id).toBe('bundle--original');
    expect(resume.bundle.objects.map((o) => o.id)).toEqual([KEPT_INDICATOR_ID]);
    expect(resume.previousBundle).toEqual(GIVEN);
  });

  it('accepts a token once', async () => {
    const token = await mintFlowCallbackToken(CONTEXT);
    const body = { token, status: 'completed', output: FLOW_OUTPUT, document: GIVEN };

    expect(await handleFlowCallback(body)).toBe(202);
    expect(await handleFlowCallback(body)).toBe(401);
    await flush();
    expect(resumePlaybookStep).toHaveBeenCalledTimes(1);
    expect(logApp.warn).toHaveBeenCalledWith(expect.stringContaining('token is not valid'), expect.anything());
  });

  it('refuses the callback of a token the step already used when it gave up', async () => {
    const { token, tokenId } = await mintFlowCallbackTokenWithId(CONTEXT);

    expect(await claimFlowCallbackToken(tokenId)).toBe(true);

    expect(await handleFlowCallback({ token, status: 'completed', output: FLOW_OUTPUT, document: GIVEN })).toBe(401);
    await flush();
    expect(resumePlaybookStep).not.toHaveBeenCalled();
  });

  it('resumes with the bundle the step kept, whatever the callback sends back', async () => {
    const { token, tokenId } = await mintFlowCallbackTokenWithId(CONTEXT);
    await waitFor(tokenId);

    expect(await handleFlowCallback({ token, status: 'failed', error: 'node failed' })).toBe(202);
    await flush();

    const [, , resume] = vi.mocked(resumePlaybookStep).mock.calls[0];
    expect(resume.bundle).toEqual({ ...GIVEN, [XTM_ONE_FLOW_ERROR_FIELD]: 'node failed' });
    expect(pending.size).toBe(0);
    expect(schedule.size).toBe(0);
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
    await flush();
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
    await flush();
    expect(resumePlaybookStep).toHaveBeenCalledTimes(2);
  });

  describe('when the callback does not come', () => {
    it('leaves the run alone until it has had time to call back', async () => {
      const { tokenId } = await mintFlowCallbackTokenWithId(CONTEXT);
      await waitFor(tokenId);

      await checkPendingXtmOneFlowRuns(STARTED_AT + XTM_ONE_FLOW_CHECK_INTERVAL_MS - 1);

      expect(getXtmFlowRun).not.toHaveBeenCalled();
    });

    it('resumes from the status XTM One gives for a run that ended, and refuses its late callback', async () => {
      const { token, tokenId } = await mintFlowCallbackTokenWithId(CONTEXT);
      await waitFor(tokenId);
      vi.mocked(getXtmFlowRun).mockResolvedValue({ status: 'completed', output: FLOW_OUTPUT, error: null });

      await checkPendingXtmOneFlowRuns(STARTED_AT + XTM_ONE_FLOW_CHECK_INTERVAL_MS);

      expect(getXtmFlowRun).toHaveBeenCalledWith('run-1', expect.objectContaining({ id: 'jwt-user-id' }));
      const [, , resume] = vi.mocked(resumePlaybookStep).mock.calls[0];
      expect(resume.bundle.id).toBe('bundle--original');
      expect(resume.bundle.objects.map((o) => o.id)).toEqual([KEPT_INDICATOR_ID]);
      expect(schedule.size).toBe(0);
      expect(await handleFlowCallback({ token, status: 'completed', output: FLOW_OUTPUT })).toBe(401);
      await flush();
      expect(resumePlaybookStep).toHaveBeenCalledTimes(1);
    });

    it.each([
      ['still runs', { status: 'running', output: null, error: null }],
      ['cannot be read', null],
    ])('asks again later about a run that %s', async (_case, run) => {
      const { tokenId } = await mintFlowCallbackTokenWithId(CONTEXT);
      await waitFor(tokenId);
      vi.mocked(getXtmFlowRun).mockResolvedValue(run);
      const now = STARTED_AT + XTM_ONE_FLOW_CHECK_INTERVAL_MS;

      await checkPendingXtmOneFlowRuns(now);

      expect(resumePlaybookStep).not.toHaveBeenCalled();
      expect(schedule.get(tokenId)).toBe(now + XTM_ONE_FLOW_CHECK_INTERVAL_MS);
    });

    it('gives up on `unmodified` past the token life', async () => {
      const { tokenId } = await mintFlowCallbackTokenWithId(CONTEXT);
      await waitFor(tokenId);

      await checkPendingXtmOneFlowRuns(STARTED_AT + XTM_ONE_FLOW_CALLBACK_TTL_SECONDS * 1000);

      expect(getXtmFlowRun).not.toHaveBeenCalled();
      const [, , resume] = vi.mocked(resumePlaybookStep).mock.calls[0];
      expect((resume.bundle as any)[XTM_ONE_FLOW_ERROR_FIELD]).toEqual(expect.any(String));
      expect(pending.size).toBe(0);
    });

    it('forgets a scheduled run whose record expired', async () => {
      schedule.set('gone', 0);

      await checkPendingXtmOneFlowRuns(STARTED_AT);

      expect(schedule.size).toBe(0);
      expect(resumePlaybookStep).not.toHaveBeenCalled();
    });
  });
});
