import { beforeEach, describe, expect, it, vi } from 'vitest';
import { EXPANSION_MAX_ELEMENTS } from '../../../components/graph/utils/graphExpansion';
import { investigatedEntityIds, withLinksBetween } from './huntInvestigation';

const mocks = vi.hoisted(() => ({ fetchQuery: vi.fn() }));

vi.mock('../../../relay/environment', () => ({ fetchQuery: mocks.fetchQuery }));

const item = (outcome: string, ...ids: string[]) => ({ outcome, sources: ids.map((entity_id) => ({ entity_id })) });
const refs = (...ids: string[]) => ids.map((id) => ({ id }));

const mockPage = (ids: string[], endCursor: string | null = null) => mocks.fetchQuery.mockReturnValueOnce({
  toPromise: async () => ({
    stixRelationships: {
      pageInfo: { endCursor, hasNextPage: !!endCursor, globalCount: ids.length },
      edges: ids.map((id) => ({ node: { id } })),
    },
  }),
});

describe('investigatedEntityIds', () => {
  const items = [item('seen', 'seen-1', 'seen-2'), item('seen', 'seen-1'), item('not_seen', 'unseen')];

  it('should gather the hunt, its context and what was seen, once each', () => {
    const hunt = { id: 'hunt', huntStartsFrom: refs('report'), huntLooksFor: refs('technique'), huntScope: refs('platform') };
    expect(investigatedEntityIds({ hunt, items })).toEqual(['hunt', 'report', 'technique', 'platform', 'seen-1', 'seen-2']);
  });

  it('should leave out what was not seen, even when the hunt starts from it', () => {
    const hunt = { id: 'hunt', huntStartsFrom: refs('seen-1', 'unseen'), huntLooksFor: [], huntScope: [] };
    expect(investigatedEntityIds({ hunt, items })).toEqual(['hunt', 'seen-1', 'seen-2']);
  });

  it('should keep what was seen when the hunt itself is not visible', () => {
    expect(investigatedEntityIds({ hunt: null, items })).toEqual(['seen-1', 'seen-2']);
  });
});

describe('withLinksBetween', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should add every link that has both ends among the entities', async () => {
    mockPage(['link-1'], 'next');
    mockPage(['link-2']);
    expect(await withLinksBetween(['a', 'b'])).toEqual(['a', 'b', 'link-1', 'link-2']);
    expect(mocks.fetchQuery.mock.calls[0][1].filters.filters).toEqual([
      { key: ['fromId'], values: ['a', 'b'] },
      { key: ['toId'], values: ['a', 'b'] },
    ]);
  });

  it('should stop at the size a graph can draw', async () => {
    mockPage(Array.from({ length: EXPANSION_MAX_ELEMENTS }, (_, index) => `link-${index}`), 'next');
    expect(await withLinksBetween(['a', 'b'])).toHaveLength(EXPANSION_MAX_ELEMENTS);
    expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
  });
});
