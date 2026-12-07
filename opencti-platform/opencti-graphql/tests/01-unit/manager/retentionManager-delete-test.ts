import { beforeEach, describe, expect, it, vi } from 'vitest';
import { deleteElement } from '../../../src/manager/retentionManager';
import * as engine from '../../../src/database/engine';
import * as middleware from '../../../src/database/middleware';

vi.mock('../../../src/database/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/database/engine')>();
  return {
    ...actual,
    elDeleteInstances: vi.fn(),
  };
});

vi.mock('../../../src/database/middleware', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/database/middleware')>();
  return {
    ...actual,
    deleteElementById: vi.fn(),
  };
});

describe('Retention manager deleteElement for old-format history/activity entries', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('deletes old-format lowercase history entries directly via elDeleteInstances', async () => {
    const legacyNode = {
      id: 'legacy-h-1',
      internal_id: 'legacy-h-1',
      entity_type: 'history',
      _index: 'opencti_history-000001',
    } as any;

    await deleteElement({} as any, 'history', 'legacy-h-1', { node: legacyNode });

    expect(engine.elDeleteInstances).toHaveBeenCalledTimes(1);
    expect(engine.elDeleteInstances).toHaveBeenCalledWith(expect.anything(), [legacyNode], { forceRefresh: false });
    expect(middleware.deleteElementById).not.toHaveBeenCalled();
  });

  it('uses deleteElementById for standard History entries', async () => {
    const currentNode = {
      id: 'h-1',
      internal_id: 'h-1',
      entity_type: 'History',
      _index: 'opencti_history-000001',
    } as any;

    await deleteElement({} as any, 'history', 'h-1', { node: currentNode });

    expect(middleware.deleteElementById).toHaveBeenCalledTimes(1);
    expect(engine.elDeleteInstances).not.toHaveBeenCalled();
  });
});
