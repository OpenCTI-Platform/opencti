import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useInvestigationEnrichmentExpand from './useInvestigationEnrichmentExpand';
import { InvestigationEnrichmentWork } from './investigation-enrichment.types';

const mocks = vi.hoisted(() => ({
  fetchQuery: vi.fn(),
  setLinearProgress: vi.fn(),
  onExpand: vi.fn(),
}));

vi.mock('../../../../../relay/environment', () => ({ fetchQuery: mocks.fetchQuery }));
vi.mock('../../../../../components/graph/GraphContext', () => ({
  useGraphContext: () => ({ rawObjects: [{ id: 'malware' }] }),
}));
vi.mock('../../../../../components/graph/utils/useGraphInteractions', () => ({
  default: () => ({ setLinearProgress: mocks.setLinearProgress }),
}));

const respondWith = (...data: unknown[]) => {
  data.forEach((d) => mocks.fetchQuery.mockReturnValueOnce({ toPromise: () => Promise.resolve(d) }));
};

const touched = {
  workspace: {
    enrichmentWorks: {
      edges: [{ node: { touchedElements: [{ id: 'ip-1', entity_type: 'IPv4-Addr' }] } }],
    },
  },
};

const relationshipsPage = (ids: string[], endCursor: string | null) => ({
  stixRelationships: {
    pageInfo: { endCursor, hasNextPage: endCursor !== null, globalCount: 2 },
    edges: ids.map((id) => ({ node: { id, from: { id: 'malware' }, to: { id: 'ip-1' } } })),
  },
});

const work = { id: 'work-1', eventSource: { id: 'malware' } } as unknown as InvestigationEnrichmentWork;

describe('useInvestigationEnrichmentExpand', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('adds the entities with every page of their relationships to the enriched entities', async () => {
    respondWith(touched, relationshipsPage(['uses-1'], 'cursor-1'), relationshipsPage(['uses-2'], null));
    const { result } = renderHook(() => useInvestigationEnrichmentExpand('investigation', mocks.onExpand));

    await act(() => result.current.expandWorks([work], { entityTypes: ['IPv4-Addr'] }));

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(3);
    expect(mocks.fetchQuery.mock.calls[2][1].after).toBe('cursor-1');
    expect(mocks.onExpand.mock.calls[0][0].map((o: { id: string }) => o.id)).toEqual(['ip-1', 'uses-1', 'uses-2']);
    expect(mocks.setLinearProgress.mock.calls).toEqual([[true], [false]]);
  });

  it('asks for no relationship when no entity is added', async () => {
    respondWith(touched);
    const { result } = renderHook(() => useInvestigationEnrichmentExpand('investigation', mocks.onExpand));

    await act(() => result.current.expandWorks([work], { entityTypes: ['Domain-Name'] }));

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
    expect(mocks.onExpand).toHaveBeenCalledWith([]);
  });

  it('finishes only once the graph took the elements, and fails with it', async () => {
    respondWith(touched, relationshipsPage([], null));
    mocks.onExpand.mockRejectedValueOnce(new Error('Forbidden'));
    const { result } = renderHook(() => useInvestigationEnrichmentExpand('investigation', mocks.onExpand));

    await act(() => expect(result.current.expandWorks([work], { entityTypes: ['IPv4-Addr'] })).rejects.toThrow('Forbidden'));

    expect(mocks.setLinearProgress.mock.calls).toEqual([[true], [false]]);
  });
});
