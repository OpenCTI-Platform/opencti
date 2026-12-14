import { beforeEach, describe, expect, it, vi } from 'vitest';

// ── Mocks (declared before the SUT import) ──────────────────────────────

vi.mock('nconf', () => ({
  default: { get: vi.fn() },
}));

vi.mock('../../../../../src/domain/xtm-auth', () => ({
  issueXtmJwt: vi.fn(),
}));

vi.mock('../../../../../src/utils/http-client', () => ({
  getHttpClient: vi.fn(),
  getResponseError: vi.fn((e: any) => (e && typeof e === 'object' && 'response' in e ? e.response : null)),
}));

vi.mock('../../../../../src/config/conf', () => ({
  logApp: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  PLATFORM_VERSION: '6.0.0-test',
}));

vi.mock('../../../../../src/manager/telemetryManager', () => ({
  addPlaybookXtmOneFlowRunCount: vi.fn(),
}));

vi.mock('../../../../../src/modules/playbook/components/ai-agent-shared', () => ({}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import nconf from 'nconf';
import { issueXtmJwt } from '../../../../../src/domain/xtm-auth';
import { logApp } from '../../../../../src/config/conf';
import { getHttpClient } from '../../../../../src/utils/http-client';
import { addPlaybookXtmOneFlowRunCount } from '../../../../../src/manager/telemetryManager';
import { buildFlowIdOneOf, getXtmFlowRun, listXtmFlows, startXtmFlow } from '../../../../../src/modules/playbook/components/xtm-one-flow-shared';
import type { StixBundle } from '../../../../../src/types/stix-2-1-common';

// ── Fixtures ────────────────────────────────────────────────────────────

const XTM_ONE_URL = 'https://xtm-one.test';
const JWT_USER = { id: 'jwt-user-id', user_email: 'jwt-user@org.test' };
const BUNDLE = { id: 'bundle--1', type: 'bundle', spec_version: '2.1', objects: [] } as unknown as StixBundle;
const CALLBACK = { path: '/playbook/xtm-one-flow/callback', token: 'one-time-token' };

const client = { get: vi.fn(), post: vi.fn() };

// ── Tests ───────────────────────────────────────────────────────────────

describe('xtm-one-flow-shared', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(nconf.get).mockImplementation((key?: string) => (key === 'xtm:xtm_one_url' ? XTM_ONE_URL : undefined));
    vi.mocked(issueXtmJwt).mockResolvedValue('signed-jwt');
    vi.mocked(getHttpClient).mockReturnValue(client as any);
  });

  describe('listXtmFlows', () => {
    it('lists the flows as the identity, with its cross-platform JWT', async () => {
      client.get.mockResolvedValue({ data: { flows: [{ id: 'f1', name: 'Decay batch', description: '' }] } });

      const flows = await listXtmFlows(JWT_USER);

      expect(flows).toEqual([{ id: 'f1', name: 'Decay batch', description: '' }]);
      expect(issueXtmJwt).toHaveBeenCalledWith(JWT_USER, XTM_ONE_URL);
      expect(getHttpClient).toHaveBeenCalledWith(expect.objectContaining({
        baseURL: XTM_ONE_URL,
        headers: expect.objectContaining({ Authorization: 'Bearer signed-jwt', 'X-Platform-Product': 'opencti' }),
      }));
      expect(client.get).toHaveBeenCalledWith('/api/v1/platform/flows', expect.any(Object));
    });

    it('lists nothing without an identity or without XTM One', async () => {
      expect(await listXtmFlows(null)).toEqual([]);
      vi.mocked(nconf.get).mockReturnValue(undefined);
      expect(await listXtmFlows(JWT_USER)).toEqual([]);
      expect(client.get).not.toHaveBeenCalled();
    });

    it('lists nothing when XTM One cannot be reached', async () => {
      client.get.mockRejectedValue({ response: { status: 404 } });

      expect(await listXtmFlows(JWT_USER)).toEqual([]);
    });
  });

  it('builds the picker sorted by name', async () => {
    client.get.mockResolvedValue({ data: { flows: [{ id: 'b', name: 'beta' }, { id: 'a', name: 'Alpha' }] } });

    expect(await buildFlowIdOneOf(JWT_USER)).toEqual([{ const: 'a', title: 'Alpha' }, { const: 'b', title: 'beta' }]);
  });

  describe('startXtmFlow', () => {
    it('starts the run without waiting, with the callback, and answers its id', async () => {
      client.post.mockResolvedValue({ data: { run_id: 'run-1', status: 'queued' } });

      const started = await startXtmFlow('flow/1', BUNDLE, undefined, CALLBACK, JWT_USER);

      expect(started).toEqual({ runId: 'run-1' });
      expect(addPlaybookXtmOneFlowRunCount).toHaveBeenCalledTimes(1);
      expect(client.post).toHaveBeenCalledWith(
        '/api/v1/platform/flows/flow%2F1/runs',
        { document: BUNDLE, instructions: '', wait: false, callback: CALLBACK },
        expect.objectContaining({ timeout: expect.any(Number) }),
      );
    });

    it('answers why when XTM One refuses the run, and logs a warning with the error', async () => {
      const refusal = { response: { status: 422, data: { detail: 'no platform trigger' } } };
      client.post.mockRejectedValue(refusal);

      expect(await startXtmFlow('flow-1', BUNDLE, 'Re-check.', CALLBACK, JWT_USER))
        .toEqual({ error: 'XTM One answered HTTP 422: no platform trigger' });
      expect(logApp.warn).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ status: 422, cause: refusal }));
      expect(logApp.error).not.toHaveBeenCalled();
    });

    it('answers why when XTM One cannot be reached', async () => {
      client.post.mockRejectedValue(new Error('socket hang up'));

      expect(await startXtmFlow('flow-1', BUNDLE, 'Re-check.', CALLBACK, JWT_USER))
        .toEqual({ error: 'XTM One could not be reached: socket hang up' });
    });

    it('answers why when XTM One answers no run id', async () => {
      client.post.mockResolvedValue({ data: {} });

      expect(await startXtmFlow('flow-1', BUNDLE, 'Re-check.', CALLBACK, JWT_USER)).toEqual({ error: expect.any(String) });
    });
  });

  describe('getXtmFlowRun', () => {
    it('reads the run as the identity', async () => {
      client.get.mockResolvedValue({ data: { run_id: 'run/1', status: 'failed', output: null, error: 'node failed' } });

      expect(await getXtmFlowRun('run/1', JWT_USER)).toMatchObject({ status: 'failed', error: 'node failed' });
      expect(client.get).toHaveBeenCalledWith('/api/v1/platform/flows/runs/run%2F1', expect.any(Object));
    });

    it.each([
      ['XTM One cannot be reached', () => client.get.mockRejectedValue({ response: { status: 503 } })],
      ['XTM One answers no status', () => client.get.mockResolvedValue({ data: {} })],
    ])('answers null when %s', async (_case, arrange) => {
      arrange();

      expect(await getXtmFlowRun('run-1', JWT_USER)).toBeNull();
    });
  });
});
