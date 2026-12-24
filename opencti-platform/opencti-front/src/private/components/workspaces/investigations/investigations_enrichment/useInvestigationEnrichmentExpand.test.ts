import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useInvestigationEnrichmentExpand from './useInvestigationEnrichmentExpand';
import { InvestigationEnrichmentWork } from './investigation-enrichment.types';

const mocks = vi.hoisted(() => ({
  fetchQuery: vi.fn(),
  setLinearProgress: vi.fn(),
  onExpand: vi.fn(),
  notifyWarning: vi.fn(),
}));

vi.mock('../../../../../relay/environment', () => ({ fetchQuery: mocks.fetchQuery, MESSAGING$: { notifyWarning: mocks.notifyWarning } }));
vi.mock('../../../../../components/i18n', () => ({
  useFormatter: () => ({
    t_i18n: (key: string, options?: { values: Record<string, unknown> }) => key.replace('{limit, number}', String(options?.values.limit)),
  }),
}));
// A small limit keeps the pages short.
vi.mock('../../../../../components/graph/utils/graphExpansion', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../components/graph/utils/graphExpansion')>()),
  EXPANSION_MAX_ELEMENTS: 2,
}));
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
    expect(mocks.onExpand.mock.calls[0][1]).toBeInstanceOf(AbortSignal);
    expect(mocks.setLinearProgress.mock.calls).toEqual([[true], [false]]);
    expect(mocks.notifyWarning).not.toHaveBeenCalled();
  });

  it('stops at the limit of the expand of the graph, and warns that relationships were left out', async () => {
    respondWith(touched, relationshipsPage(['uses-1', 'uses-2'], 'cursor-1'), relationshipsPage(['uses-3'], 'cursor-2'));
    const { result } = renderHook(() => useInvestigationEnrichmentExpand('investigation', mocks.onExpand));

    await act(() => result.current.expandWorks([work], { entityTypes: ['IPv4-Addr'] }));

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(3);
    expect(mocks.onExpand.mock.calls[0][0].map((o: { id: string }) => o.id)).toEqual(['ip-1', 'uses-1', 'uses-2']);
    expect(mocks.notifyWarning).toHaveBeenCalledWith('Neighbors added up to the limit of 2 elements: select fewer entities or types to see the others');
  });

  it('stops when the graph is left, and adds nothing', async () => {
    let pageFetched: (data: unknown) => void = () => {};
    respondWith(touched);
    mocks.fetchQuery.mockReturnValueOnce({
      toPromise: () => new Promise((resolve) => {
        pageFetched = resolve;
      }),
    });
    const { result, unmount } = renderHook(() => useInvestigationEnrichmentExpand('investigation', mocks.onExpand));

    let expansion: Promise<void> = Promise.resolve();
    await act(async () => {
      expansion = result.current.expandWorks([work], { entityTypes: ['IPv4-Addr'] });
    });
    unmount();
    pageFetched(relationshipsPage(['uses-1'], null));

    await expect(expansion).rejects.toThrow();
    expect(mocks.onExpand).not.toHaveBeenCalled();
    expect(mocks.setLinearProgress.mock.calls).toEqual([[true]]);
  });

  it('asks for no relationship when no entity is added', async () => {
    respondWith(touched);
    const { result } = renderHook(() => useInvestigationEnrichmentExpand('investigation', mocks.onExpand));

    await act(() => result.current.expandWorks([work], { entityTypes: ['Domain-Name'] }));

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
    expect(mocks.onExpand).toHaveBeenCalledWith([], expect.any(AbortSignal));
  });

  it('finishes only once the graph took the elements, and fails with it', async () => {
    respondWith(touched, relationshipsPage([], null));
    mocks.onExpand.mockRejectedValueOnce(new Error('Forbidden'));
    const { result } = renderHook(() => useInvestigationEnrichmentExpand('investigation', mocks.onExpand));

    await act(() => expect(result.current.expandWorks([work], { entityTypes: ['IPv4-Addr'] })).rejects.toThrow('Forbidden'));

    expect(mocks.setLinearProgress.mock.calls).toEqual([[true], [false]]);
  });
});
