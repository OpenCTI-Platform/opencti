import { describe, expect, it, vi } from 'vitest';
import { refreshLocalCacheForEntity } from '../../../src/database/cache';
import { notify } from '../../../src/database/redis';
import { isUnchangedResult, markSettledNoop, markUnchangedResult } from '../../../src/database/sequencer/sequencer-unchanged';
import { SEQUENCER_CONFIG } from '../../../src/database/sequencer/sequencer-config';
import type { AuthUser } from '../../../src/types/user';

vi.mock('../../../src/database/cache', () => ({ refreshLocalCacheForEntity: vi.fn() }));

vi.mock('../../../src/schema/schema-relationsRef', () => ({
  schemaRelationsRefDefinition: { getAllInputNames: vi.fn(() => ['createdBy', 'objectMarking', 'objectLabel']) },
}));

const user = { id: 'user' } as AuthUser;

describe('notify of the no-ops the sequencer settled from its memo (task 0050)', () => {
  it('should mark a result and its element, and nothing else', () => {
    const element = { internal_id: 'a' };
    const complete = { element };
    markUnchangedResult(complete);
    expect(isUnchangedResult(complete)).toBe(true);
    expect(isUnchangedResult(element)).toBe(true);
    // a copy is another result: it is notified
    expect(isUnchangedResult({ ...element })).toBe(false);
    markUnchangedResult(null);
    markUnchangedResult('a');
    expect(isUnchangedResult(null)).toBe(false);
  });

  it('should mark a result the sequencer settled only under noop_skip_notify', () => {
    const saved = SEQUENCER_CONFIG.noopSkipNotify;
    try {
      const off = { internal_id: 'e' };
      SEQUENCER_CONFIG.noopSkipNotify = false;
      markSettledNoop(off);
      expect(isUnchangedResult(off)).toBe(false);
      const on = { internal_id: 'f' };
      SEQUENCER_CONFIG.noopSkipNotify = true;
      markSettledNoop(on);
      expect(isUnchangedResult(on)).toBe(true);
    } finally {
      SEQUENCER_CONFIG.noopSkipNotify = saved;
    }
  });

  // the cache refresh and the publication sit in the same branch of notify: no refresh, no publication
  it('should send neither a cache refresh nor a live update for a marked result', async () => {
    vi.mocked(refreshLocalCacheForEntity).mockClear();
    const element = { internal_id: 'b', entity_type: 'Organization' };
    markUnchangedResult(element);
    await expect(notify('ORGANIZATION_ADDED_TOPIC', element, user)).resolves.toBe(element);
    expect(refreshLocalCacheForEntity).not.toHaveBeenCalled();
  });

  it('should still notify a marked result on another topic than a creation', async () => {
    vi.mocked(refreshLocalCacheForEntity).mockClear();
    const element = { internal_id: 'd', entity_type: 'Organization' };
    markUnchangedResult(element);
    await notify('ORGANIZATION_EDIT_TOPIC', element, user).catch(() => undefined);
    expect(refreshLocalCacheForEntity).toHaveBeenCalledTimes(1);
  });

  it('should still notify an unmarked result', async () => {
    vi.mocked(refreshLocalCacheForEntity).mockClear();
    const element = { internal_id: 'c', entity_type: 'Organization' };
    // no pubsub client in a unit test: the publication itself fails once the cache refresh ran
    await notify('ORGANIZATION_ADDED_TOPIC', element, user).catch(() => undefined);
    expect(refreshLocalCacheForEntity).toHaveBeenCalledTimes(1);
  });
});
