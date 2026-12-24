import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getEntitiesListFromCache } from '../../../../src/database/cache';
import { findPlaybookName } from '../../../../src/modules/playbook/playbook-step-logs';

vi.mock('../../../../src/database/cache', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../src/database/cache')>(),
  getEntitiesListFromCache: vi.fn(),
}));

describe('findPlaybookName', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('gives the name of the playbook', async () => {
    vi.mocked(getEntitiesListFromCache).mockResolvedValue([{ id: 'playbook-id', name: 'My playbook' }] as never);

    await expect(findPlaybookName('playbook-id')).resolves.toBe('My playbook');
  });

  it('gives up after one second when the cache is still loading', async () => {
    vi.mocked(getEntitiesListFromCache).mockReturnValue(new Promise(() => {}));
    const found = vi.fn();

    void findPlaybookName('playbook-id').then(found);
    await vi.advanceTimersByTimeAsync(1000);

    expect(found).toHaveBeenCalledExactlyOnceWith(undefined);
  });

  it('gives no name when the cache cannot be read', async () => {
    vi.mocked(getEntitiesListFromCache).mockRejectedValue(new Error('cache failure'));

    await expect(findPlaybookName('playbook-id')).resolves.toBeUndefined();
  });
});
