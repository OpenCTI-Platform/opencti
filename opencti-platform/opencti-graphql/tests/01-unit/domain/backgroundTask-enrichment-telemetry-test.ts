import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ACTION_TYPE_ENRICHMENT, createDefaultTask, TASK_TYPE_LIST } from '../../../src/domain/backgroundTask-common';
import { addInvestigationEnrichmentTriggeredCount } from '../../../src/manager/telemetryManager';

vi.mock('../../../src/manager/telemetryManager', () => ({
  addInvestigationEnrichmentTriggeredCount: vi.fn(),
  addUserBackgroundTaskCount: vi.fn(),
}));

/**
 * The enrichment telemetry is counted when the task is created, which is where the rights are already checked.
 * An expected number of 0 keeps the task free of any work, so these cases need no database.
 */
describe('Enrichment telemetry of a background task', () => {
  const context = {} as any;
  const user = { id: 'user-1', internal_id: 'user-1' } as any;

  const enrichmentAction = (investigationId?: string) => ({
    type: ACTION_TYPE_ENRICHMENT,
    context: { values: ['connector-1'], options: investigationId ? { investigationId } : {} },
  });

  const createTask = (actions: any[]) => createDefaultTask(context, user, { actions }, TASK_TYPE_LIST, 0, 'KNOWLEDGE');

  beforeEach(() => {
    vi.mocked(addInvestigationEnrichmentTriggeredCount).mockReset();
  });

  it('should count one enrichment started from an investigation', async () => {
    await createTask([enrichmentAction('investigation-1')]);
    expect(addInvestigationEnrichmentTriggeredCount).toHaveBeenCalledOnce();
  });

  it('should count one enrichment per task, whatever the number of connectors it asks', async () => {
    const action = { type: ACTION_TYPE_ENRICHMENT, context: { values: ['connector-1', 'connector-2', 'connector-3'], options: { investigationId: 'investigation-1' } } };
    await createTask([action]);
    expect(addInvestigationEnrichmentTriggeredCount).toHaveBeenCalledOnce();
  });

  it('should count one enrichment per investigation, not per action', async () => {
    await createTask([enrichmentAction('investigation-1'), enrichmentAction('investigation-1'), enrichmentAction('investigation-2')]);
    expect(addInvestigationEnrichmentTriggeredCount).toHaveBeenCalledTimes(2);
  });

  it('should not count an enrichment started outside an investigation', async () => {
    await createTask([enrichmentAction()]);
    expect(addInvestigationEnrichmentTriggeredCount).not.toHaveBeenCalled();
  });

  it('should not count a task that is not an enrichment', async () => {
    await createTask([{ type: 'DELETE', context: { options: { investigationId: 'investigation-1' } } }]);
    expect(addInvestigationEnrichmentTriggeredCount).not.toHaveBeenCalled();
  });

  it('should not count a task without any action', async () => {
    await createDefaultTask(context, user, {}, TASK_TYPE_LIST, 0, 'KNOWLEDGE');
    expect(addInvestigationEnrichmentTriggeredCount).not.toHaveBeenCalled();
  });
});
