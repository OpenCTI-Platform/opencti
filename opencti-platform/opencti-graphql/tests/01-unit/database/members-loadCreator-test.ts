import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getEntitiesMapFromCache, getEntityFromCache } from '../../../src/database/cache';
import { pageEntitiesConnection } from '../../../src/database/middleware-loader';
import { loadCreator, loadCreators } from '../../../src/database/members';
import { batchCreator, batchCreators } from '../../../src/modules/user/user-domain';

// Plain factories: with importOriginal, the circular import between middleware-loader and access gives access the real module
vi.mock('../../../src/database/cache', () => ({
  getEntitiesMapFromCache: vi.fn(),
  getEntityFromCache: vi.fn(),
}));
vi.mock('../../../src/database/middleware-loader', () => ({
  pageEntitiesConnection: vi.fn(),
}));

const viewer = { id: 'viewer-id', capabilities: [{ name: 'KNOWLEDGE' }] } as never;
const platformUsers = new Map([
  ['stranger-id', { id: 'stranger-id', entity_type: 'User', name: 'Stranger' }],
  ['connector-id', { id: 'connector-id', entity_type: 'User', name: 'Connector', user_service_account: true }],
]);

// The real creator loaders, without the batching
const context = {
  batch: {
    creatorBatchLoader: { load: async (id: string) => (await batchCreator({} as never, viewer, [id]))[0] },
    creatorsBatchLoader: { load: async (ids: string[]) => (await batchCreators({} as never, viewer, [ids]))[0] },
  },
} as never;

describe('creator loaders with organization restriction', () => {
  beforeEach(() => {
    vi.mocked(getEntitiesMapFromCache).mockResolvedValue(platformUsers as never);
    vi.mocked(getEntityFromCache).mockResolvedValue({ platform_organization: 'platform-organization' } as never);
    // The viewer and the two other users each belong to a different organization
    vi.mocked(pageEntitiesConnection).mockImplementation(async (_context, _user, _types, args) => {
      const isViewer = JSON.stringify(args?.filters).includes('"viewer-id"');
      return { edges: [{ node: { id: isViewer ? 'organization-a' : 'organization-b' } }] } as never;
    });
  });

  it('keeps the name of a service account from another organization', async () => {
    const creator = await loadCreator(context, viewer, 'connector-id');

    expect(creator.name).toEqual('Connector');
  });

  it('restricts the name of a user from another organization', async () => {
    const creator = await loadCreator(context, viewer, 'stranger-id');

    expect(creator.name).toEqual('Restricted');
  });

  it('applies the same visibility to a list of creators', async () => {
    const creators = await loadCreators(context, viewer, { creator_id: ['connector-id', 'stranger-id'] } as never);

    expect(creators.map((c) => c.name)).toEqual(['Connector', 'Restricted']);
  });
});
