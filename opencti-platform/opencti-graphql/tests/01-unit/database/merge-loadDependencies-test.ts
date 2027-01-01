import { beforeEach, describe, expect, it, vi } from 'vitest';
import { loadSourcesAndTargetDependencies } from '../../../src/database/middleware';
import { fullRelationsList, internalFindByIds } from '../../../src/database/middleware-loader';
import { ES_MAX_PAGINATION } from '../../../src/database/engine-config';
import type { BasicStoreBase, StoreRelation } from '../../../src/types/store';
import { ADMIN_USER, testContext } from '../../utils/testQuery';

vi.mock('../../../src/database/middleware-loader', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../src/database/middleware-loader')>(),
  fullRelationsList: vi.fn(),
  internalFindByIds: vi.fn(),
}));

interface RelationQuery {
  fromId?: string | string[];
  toId?: string;
  callback: (elements: StoreRelation[]) => Promise<void>;
}

const relationsFrom = (fromIds: string[]) => fromIds.map((fromId) => ({ fromId, toId: 'source' }) as StoreRelation);

const mockRelationsTargetingSource = (fromIds: string[]) => {
  vi.mocked(fullRelationsList).mockImplementation(async (_context, _user, _type, args) => {
    const query = args as unknown as RelationQuery;
    if (query.toId === 'source') await query.callback(relationsFrom(fromIds));
    return [];
  });
  vi.mocked(internalFindByIds).mockImplementation(async (_context, _user, ids) => {
    const found: Record<string, BasicStoreBase> = Object.fromEntries(ids.map((id) => [id, { _index: 'index' } as BasicStoreBase]));
    return found as unknown as Awaited<ReturnType<typeof internalFindByIds>>;
  });
};

const relationQueries = () => vi.mocked(fullRelationsList).mock.calls.map((call) => call[3] as unknown as RelationQuery);

const targetIncomingQueries = () => relationQueries().filter((query) => query.toId === 'target');

const load = () => loadSourcesAndTargetDependencies(testContext, ADMIN_USER, { sourceIds: ['source'], targetId: 'target' });

describe('merge dependencies loading', () => {
  beforeEach(() => vi.resetAllMocks());

  it('should load the target incoming relations only from origins shared with the sources', async () => {
    mockRelationsTargetingSource(['a', 'b', 'a']);
    await load();
    expect(targetIncomingQueries().map((query) => query.fromId)).toEqual([['a', 'b']]);
  });

  it('should not load any target incoming relation when nothing targets the sources', async () => {
    mockRelationsTargetingSource([]);
    await load();
    expect(targetIncomingQueries()).toEqual([]);
  });

  it('should only restrict the target incoming relations', async () => {
    mockRelationsTargetingSource(['a']);
    await load();
    const unrestricted = relationQueries().filter((query) => query.toId !== 'target');
    expect(unrestricted.map((query) => query.fromId)).toEqual(['source', undefined, 'target']);
  });

  it('should split the origins so that each query stays bounded', async () => {
    mockRelationsTargetingSource(Array.from({ length: ES_MAX_PAGINATION + 1 }, (_, index) => `origin-${index}`));
    await load();
    expect(targetIncomingQueries().map((query) => query.fromId?.length)).toEqual([ES_MAX_PAGINATION, 1]);
  });
});
