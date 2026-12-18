import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  addRequestAccessApprovedCount,
  addRequestAccessDeclinedCount,
  addWorkflowPublishCount,
  buildWorkflowEnabledItems,
  buildWorkflowPublishItems,
  addWorkflowRequestAccessMigrationCount,
  addWorkflowRequestAccessPublishCount,
} from '../../../src/manager/telemetryManager';
import { redisSetTelemetryAdd } from '../../../src/database/redis';
import { logApp } from '../../../src/config/conf';

vi.mock('../../../src/database/redis', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/database/redis')>();
  return { ...actual, redisSetTelemetryAdd: vi.fn() };
});

vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/config/conf')>();
  return { ...actual, logApp: { ...actual.logApp, warn: vi.fn() } };
});

const adders: Array<[string, () => void, string]> = [
  ['addWorkflowRequestAccessPublishCount', addWorkflowRequestAccessPublishCount, 'workflowRequestAccessPublishCount'],
  ['addWorkflowRequestAccessMigrationCount', addWorkflowRequestAccessMigrationCount, 'workflowRequestAccessMigrationCount'],
  ['addRequestAccessApprovedCount', addRequestAccessApprovedCount, 'requestAccessApprovedCount'],
  ['addRequestAccessDeclinedCount', addRequestAccessDeclinedCount, 'requestAccessDeclinedCount'],
];

describe('Request access telemetry counters', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe.each(adders)('%s', (_name, adder, gauge) => {
    it(`should increment ${gauge} by 1`, () => {
      vi.mocked(redisSetTelemetryAdd).mockResolvedValue(undefined as never);
      adder();
      expect(redisSetTelemetryAdd).toHaveBeenCalledWith(gauge, 1);
    });

    it('should not throw when redis fails', async () => {
      vi.mocked(redisSetTelemetryAdd).mockRejectedValue(new Error('redis down'));
      expect(() => adder()).not.toThrow();
      await vi.waitFor(() => expect(logApp.warn).toHaveBeenCalled());
    });
  });
});

describe('Workflow publish telemetry counter', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should increment the global and the per entity type counters', async () => {
    vi.mocked(redisSetTelemetryAdd).mockResolvedValue(undefined as never);
    addWorkflowPublishCount('Report');
    expect(redisSetTelemetryAdd).toHaveBeenCalledWith('workflowPublishCount', 1);
    expect(redisSetTelemetryAdd).toHaveBeenCalledWith('workflowPublishCount:report:global', 1);
  });

  it('should key the counter on the lowercased type and the scope', async () => {
    vi.mocked(redisSetTelemetryAdd).mockResolvedValue(undefined as never);
    addWorkflowPublishCount('Case-Rfi', 'request_access');
    expect(redisSetTelemetryAdd).toHaveBeenCalledWith('workflowPublishCount:case-rfi:request_access', 1);
  });

  it('should not throw when redis fails', async () => {
    vi.mocked(redisSetTelemetryAdd).mockRejectedValue(new Error('redis down'));
    expect(() => addWorkflowPublishCount('Report')).not.toThrow();
    await vi.waitFor(() => expect(logApp.warn).toHaveBeenCalled());
  });
});

describe('Workflow enabled telemetry', () => {
  it('should flag only entity types whose workflow is published, lowercased', () => {
    expect(buildWorkflowEnabledItems([
      { target_type: 'Report', workflow_id: 'wf-published' },
      { target_type: 'Case-Incident', workflow_id: 'wf-draft-only' },
      { target_type: 'Note', workflow_id: null },
      { target_type: 'Malware' },
    ], new Set(['wf-published']))).toEqual([
      { value: 1, attributes: { type: 'report' } },
      { value: 0, attributes: { type: 'case-incident' } },
      { value: 0, attributes: { type: 'note' } },
      { value: 0, attributes: { type: 'malware' } },
    ]);
  });

  it('should skip entity types that can never hold a workflow', () => {
    const items = buildWorkflowEnabledItems([
      { target_type: 'External-Reference', workflow_id: null },
      { target_type: 'IPv4-Addr', workflow_id: null },
      { target_type: 'Report', workflow_id: null },
    ], new Set());
    expect(items.map((item) => item.attributes.type)).toEqual(['report']);
  });
});

describe('Workflow publish telemetry items', () => {
  it('should always emit a zero datapoint per eligible type and scope', () => {
    const items = buildWorkflowPublishItems(['Report', 'Case-Rfi'], {});
    expect(items).toEqual([
      { value: 0, attributes: { type: 'report', scope: 'global' } },
      { value: 0, attributes: { type: 'case-rfi', scope: 'global' } },
      { value: 0, attributes: { type: 'case-rfi', scope: 'request_access' } },
    ]);
  });

  it('should fill the counts read from redis, split by scope', () => {
    const items = buildWorkflowPublishItems(['Report', 'Case-Rfi'], {
      'report:global': 2,
      'case-rfi:request_access': 1,
    });
    expect(items.find((i) => i.attributes.type === 'report')?.value).toBe(2);
    expect(items.find((i) => i.attributes.type === 'case-rfi' && i.attributes.scope === 'request_access')?.value).toBe(1);
    expect(items.find((i) => i.attributes.type === 'case-rfi' && i.attributes.scope === 'global')?.value).toBe(0);
  });
});
