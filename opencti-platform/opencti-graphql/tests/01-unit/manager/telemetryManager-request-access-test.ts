import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  addRequestAccessApprovedCount,
  addRequestAccessDeclinedCount,
  addWorkflowPublishCount,
  buildWorkflowEnabledItems,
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
    expect(redisSetTelemetryAdd).toHaveBeenCalledWith('workflowPublishCount:Report', 1);
  });

  it('should not throw when redis fails', async () => {
    vi.mocked(redisSetTelemetryAdd).mockRejectedValue(new Error('redis down'));
    expect(() => addWorkflowPublishCount('Report')).not.toThrow();
    await vi.waitFor(() => expect(logApp.warn).toHaveBeenCalled());
  });
});

describe('Workflow enabled telemetry', () => {
  it('should flag entity types with a workflow_id, lowercased', () => {
    expect(buildWorkflowEnabledItems([
      { target_type: 'Report', workflow_id: 'wf-1' },
      { target_type: 'Case-Incident', workflow_id: null },
      { target_type: 'Note' },
    ])).toEqual([
      { value: 1, attributes: { type: 'report' } },
      { value: 0, attributes: { type: 'case-incident' } },
      { value: 0, attributes: { type: 'note' } },
    ]);
  });
});
