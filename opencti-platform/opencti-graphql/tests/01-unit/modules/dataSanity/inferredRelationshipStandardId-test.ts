import { beforeEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../../../src/config/conf';
import { elGetTask, elListRunningTasks, elRawCount, elRawUpdateByQuery } from '../../../../src/database/engine';
import { INDEX_INFERRED_RELATIONSHIPS, READ_INDEX_INFERRED_RELATIONSHIPS } from '../../../../src/database/utils';
import {
  inferredRelationshipStandardId,
  inferredRelationshipStandardIdDryRun,
  resolveRequestsPerSecond,
  rewriteInferredStandardIds,
} from '../../../../src/modules/dataSanity/operations/inferredRelationshipStandardId';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../../src/schema/general';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../../src/schema/stixSightingRelationship';

vi.mock('../../../../src/database/engine', () => ({
  elGetTask: vi.fn(),
  elListRunningTasks: vi.fn(),
  elRawCount: vi.fn(),
  elRawUpdateByQuery: vi.fn(),
}));

vi.mock('../../../../src/database/utils', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/utils')>()),
  waitInSec: vi.fn().mockResolvedValue(undefined),
}));

const taskResponse = (response: Record<string, any>) => ({ completed: true, response: { failures: [], ...response } });

describe('Operation inferredRelationshipStandardId task handling', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (elListRunningTasks as any).mockResolvedValue([]);
    let taskNumber = 0;
    (elRawUpdateByQuery as any).mockImplementation(async () => {
      taskNumber += 1;
      return { task: `task-${taskNumber}` };
    });
  });

  it('should throttle the update-by-query on the relationships not rewritten yet', async () => {
    (elGetTask as any)
      .mockResolvedValueOnce({ completed: false })
      .mockResolvedValueOnce(taskResponse({ updated: 4, noops: 1, version_conflicts: 0 }));
    const updated = await rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250);
    expect(updated).toBe(4);
    expect(elGetTask).toHaveBeenCalledTimes(2);
    const query = (elRawUpdateByQuery as any).mock.calls[0][0];
    expect(query).toEqual(expect.objectContaining({ requests_per_second: 250, conflicts: 'proceed', wait_for_completion: false }));
    expect((elRawUpdateByQuery as any).mock.calls[0][1]).toEqual({ retry: false });
    // Only the inferred relationships index is written, never an entity index (indicators included)
    expect(query.index).toBe(READ_INDEX_INFERRED_RELATIONSHIPS);
    expect(JSON.stringify(query.body.query)).toContain(`{"term":{"parent_types.keyword":"${ABSTRACT_STIX_CORE_RELATIONSHIP}"}}`);
    expect(JSON.stringify(query.body.query)).toContain('"script"');
    expect(query.body.script.params).toEqual({ prefix: 'relationship' });
  });

  it('should log the progress of a long pass', async () => {
    const logAppInfoSpy = vi.spyOn(logApp, 'info');
    const running = { completed: false, task: { status: { total: 10, updated: 5 } } };
    // The first read and 12 polls (one minute) still see the task running
    for (let i = 0; i < 13; i += 1) {
      (elGetTask as any).mockResolvedValueOnce(running);
    }
    (elGetTask as any).mockResolvedValueOnce(taskResponse({ updated: 10, version_conflicts: 0 }));
    await rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250);
    expect(logAppInfoSpy).toHaveBeenCalledWith(expect.stringContaining('in progress'), { updated: 5, total: 10 });
  });

  it('should wait for its own task left running by a previous run before starting a pass', async () => {
    const previousDescription = `update-by-query [${INDEX_INFERRED_RELATIONSHIPS}-000001] updated with Script{type=inline, lang='painless', `
      + 'idOrCode=\'... ctx._source.standard_id = standardId; }\', options={}, params={prefix=relationship}}';
    (elListRunningTasks as any).mockResolvedValue([
      { id: 'previous-task', description: previousDescription },
      { id: 'other-task', description: `update-by-query [${INDEX_INFERRED_RELATIONSHIPS}-000001] updated with Script{params={id=x}}` },
      { id: 'sighting-task', description: previousDescription.replace('prefix=relationship', 'prefix=sighting') },
    ]);
    (elGetTask as any)
      .mockResolvedValueOnce(taskResponse({ updated: 7, version_conflicts: 0 }))
      .mockResolvedValueOnce(taskResponse({ updated: 0, version_conflicts: 0 }));
    const updated = await rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250);
    expect(updated).toBe(0);
    expect((elGetTask as any).mock.calls.map((call: any[]) => call[0])).toEqual(['previous-task', 'task-1']);
  });

  it('should fail when the task status cannot be read', async () => {
    (elGetTask as any).mockRejectedValue(new Error('task not found'));
    await expect(rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250)).rejects.toThrow('task not found');
  });

  it('should run a new pass while relationships were written during the previous one', async () => {
    (elGetTask as any)
      .mockResolvedValueOnce(taskResponse({ updated: 3, version_conflicts: 2 }))
      .mockResolvedValueOnce(taskResponse({ updated: 2, version_conflicts: 0 }));
    const updated = await rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250);
    expect(updated).toBe(5);
    expect(elRawUpdateByQuery).toHaveBeenCalledTimes(2);
  });

  it('should fail when version conflicts remain after the last pass', async () => {
    (elGetTask as any).mockResolvedValue(taskResponse({ updated: 0, version_conflicts: 1 }));
    await expect(rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250)).rejects.toThrow('still has version conflicts');
    expect(elRawUpdateByQuery).toHaveBeenCalledTimes(3);
  });

  it('should fail when documents could not be updated', async () => {
    (elGetTask as any).mockResolvedValue(taskResponse({ updated: 0, version_conflicts: 0, failures: [{ cause: 'mapping' }] }));
    await expect(rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250)).rejects.toThrow('Inferred standard_id rewrite failed');
  });

  it('should fail when the task itself failed', async () => {
    (elGetTask as any).mockResolvedValue({ completed: true, error: { type: 'search_phase_execution_exception' } });
    await expect(rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250)).rejects.toThrow('Inferred standard_id rewrite task failed');
  });

  it('should fail when the task completed without a response', async () => {
    (elGetTask as any).mockResolvedValue({ completed: true });
    await expect(rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250)).rejects.toThrow('Inferred standard_id rewrite task failed');
  });

  it('should fail when the task was cancelled', async () => {
    (elGetTask as any).mockResolvedValue(taskResponse({ updated: 2, version_conflicts: 0, canceled: 'by user request' }));
    await expect(rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250)).rejects.toThrow('was cancelled');
  });

  it('should fail when the task timed out before the end', async () => {
    (elGetTask as any).mockResolvedValue(taskResponse({ updated: 3, version_conflicts: 0, timed_out: true }));
    await expect(rewriteInferredStandardIds(ABSTRACT_STIX_CORE_RELATIONSHIP, 250)).rejects.toThrow('timed out, request a new run');
  });

  it('should still rewrite the sightings when the relationships fail, then fail', async () => {
    (elGetTask as any)
      .mockResolvedValueOnce(taskResponse({ updated: 0, version_conflicts: 0, failures: [{ cause: 'mapping' }] }))
      .mockResolvedValueOnce(taskResponse({ updated: 1, version_conflicts: 0 }));
    await expect(inferredRelationshipStandardId()).rejects.toThrow('Inferred standard_id rewrite failed, request a new run');
    expect(elRawUpdateByQuery).toHaveBeenCalledTimes(2);
    expect((elRawUpdateByQuery as any).mock.calls[1][0].body.script.params).toEqual({ prefix: 'sighting' });
  });

  it('should count only the relationships not rewritten yet in the dry run', async () => {
    (elRawCount as any).mockResolvedValueOnce(3).mockResolvedValueOnce(1);
    const result = await inferredRelationshipStandardIdDryRun();
    expect(result).toEqual({ impact: { total: 4, detail: { [ABSTRACT_STIX_CORE_RELATIONSHIP]: 3, [STIX_SIGHTING_RELATIONSHIP]: 1 } } });
    expect((elRawCount as any).mock.calls[0][0].index).toBe(READ_INDEX_INFERRED_RELATIONSHIPS);
    // A shard failure must fail the estimate instead of undercounting
    expect((elRawCount as any).mock.calls[0][1]).toEqual({ failOnShardFailures: true });
    expect(JSON.stringify((elRawCount as any).mock.calls[0][0].body.query)).toContain('"script"');
  });

  it('should resolve the throttle configuration', () => {
    expect(resolveRequestsPerSecond(undefined)).toBe(1000);
    expect(resolveRequestsPerSecond('500')).toBe(500);
    expect(resolveRequestsPerSecond('-1')).toBe(-1);
    expect(resolveRequestsPerSecond(-1)).toBe(-1);
    expect(resolveRequestsPerSecond('abc')).toBe(1000);
    expect(resolveRequestsPerSecond(0)).toBe(1000);
    expect(resolveRequestsPerSecond(-5)).toBe(1000);
  });
});
