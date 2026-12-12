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
  addPlaybookAiAgentRunCount: vi.fn(),
}));

vi.mock('../../../../../src/modules/playbook/components/ai-agent-shared', () => ({}));

// ── Imports (after mocks) ───────────────────────────────────────────────

import nconf from 'nconf';
import { issueXtmJwt } from '../../../../../src/domain/xtm-auth';
import { getHttpClient } from '../../../../../src/utils/http-client';
import { addPlaybookAiAgentRunCount } from '../../../../../src/manager/telemetryManager';
import { buildFlowIdOneOf, listXtmFlows, startXtmFlow } from '../../../../../src/modules/playbook/components/xtm-one-flow-shared';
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

      const runId = await startXtmFlow('flow/1', BUNDLE, undefined, CALLBACK, JWT_USER);

      expect(runId).toBe('run-1');
      expect(addPlaybookAiAgentRunCount).toHaveBeenCalledTimes(1);
      expect(client.post).toHaveBeenCalledWith(
        '/api/v1/platform/flows/flow%2F1/runs',
        { document: BUNDLE, instructions: '', wait: false, callback: CALLBACK },
        expect.objectContaining({ timeout: expect.any(Number) }),
      );
    });

    it('answers null when XTM One refuses the run', async () => {
      client.post.mockRejectedValue({ response: { status: 422, data: { detail: 'no platform trigger' } } });

      expect(await startXtmFlow('flow-1', BUNDLE, 'Re-check.', CALLBACK, JWT_USER)).toBeNull();
    });

    it('answers null when XTM One answers no run id', async () => {
      client.post.mockResolvedValue({ data: {} });

      expect(await startXtmFlow('flow-1', BUNDLE, 'Re-check.', CALLBACK, JWT_USER)).toBeNull();
    });
  });
});
