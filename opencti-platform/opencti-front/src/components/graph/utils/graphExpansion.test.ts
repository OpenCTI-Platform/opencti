import { beforeEach, describe, expect, it, vi } from 'vitest';
import { EXPANSION_BATCH_SIZE, EXPANSION_MAX_ELEMENTS, EXPANSION_PAGE_SIZE, fetchNeighbors, fetchRelationshipPages, graphExpansionRelationshipsQuery } from './graphExpansion';

const mocks = vi.hoisted(() => ({ fetchQuery: vi.fn() }));

vi.mock('../../../relay/environment', () => ({ fetchQuery: mocks.fetchQuery }));

interface Relationship {
  id: string;
  from: { id: string };
  to: { id: string };
}

const relationship = (from: string, to: string): Relationship => ({ id: `${from}-${to}`, from: { id: from }, to: { id: to } });

const page = (relationships: Relationship[], endCursor: string | null = null, globalCount = 0) => ({
  stixRelationships: {
    pageInfo: { endCursor, hasNextPage: endCursor !== null, globalCount },
    edges: relationships.map((node) => ({ node })),
  },
});

const respondWith = (...pages: ReturnType<typeof page>[]) => {
  pages.forEach((data) => mocks.fetchQuery.mockReturnValueOnce({ toPromise: () => Promise.resolve(data) }));
};

const ids = (count: number) => Array.from({ length: count }, (_, i) => `entity-${i}`);

const variables = (call: number) => mocks.fetchQuery.mock.calls[call][1];

// The ids of one branch of the filter: the relationships from, or to, the elements.
const filteredIds = (call: number) => variables(call).filters.filterGroups[0].filters[0].values;

const expand = (sourceIds: string[], knownIds: string[] = sourceIds, onProgress = vi.fn(), signal?: AbortSignal) => fetchNeighbors({
  sourceIds,
  entityTypes: ['Attack-Pattern'],
  relationshipTypes: ['uses'],
  knownIds,
  onProgress,
  signal,
});

const percents = (onProgress: ReturnType<typeof vi.fn>) => onProgress.mock.calls.map(([percent]) => Math.round(percent));

describe('fetchNeighbors', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('asks for the relationships of a batch of elements in one request', async () => {
    respondWith(page([]), page([]), page([]));

    await expand(ids(120));

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(3);
    expect(filteredIds(0)).toEqual(ids(120).slice(0, EXPANSION_BATCH_SIZE));
    expect(filteredIds(2)).toEqual(ids(120).slice(2 * EXPANSION_BATCH_SIZE));
    expect(variables(0).filters.filterGroups).toEqual([
      expect.objectContaining({
        filters: [
          { key: ['fromId'], values: filteredIds(0) },
          { key: ['toTypes'], values: ['Attack-Pattern'] },
          { key: ['relationship_type'], values: ['uses'] },
        ],
      }),
      expect.objectContaining({
        filters: [
          { key: ['toId'], values: filteredIds(0) },
          { key: ['fromTypes'], values: ['Attack-Pattern'] },
          { key: ['relationship_type'], values: ['uses'] },
        ],
      }),
    ]);
  });

  it('follows every page, beyond the first 500 relationships', async () => {
    respondWith(
      page([relationship('apt28', 'phishing')], 'cursor-1'),
      page([relationship('apt28', 'spearphishing')], 'cursor-2'),
      page([relationship('apt28', 'scanning')]),
    );

    const { elements } = await expand(['apt28']);

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(3);
    expect(variables(0)).toEqual(expect.objectContaining({ first: EXPANSION_PAGE_SIZE, after: undefined }));
    expect(variables(1).after).toBe('cursor-1');
    expect(variables(2).after).toBe('cursor-2');
    expect(elements.map((e) => e.id)).toEqual([
      'apt28-phishing', 'phishing', 'apt28-spearphishing', 'spearphishing', 'apt28-scanning', 'scanning',
    ]);
  });

  it('adds the element at the other end, whichever side the expanded element is on', async () => {
    respondWith(page([relationship('apt28', 'phishing'), relationship('emotet', 'apt28')]));

    const { elements } = await expand(['apt28']);

    expect(elements.map((e) => e.id)).toEqual(['apt28-phishing', 'phishing', 'emotet-apt28', 'emotet']);
  });

  it('adds a neighbor shared by several elements once, and nothing already in the graph', async () => {
    respondWith(page([
      relationship('apt28', 'phishing'),
      relationship('apt29', 'phishing'),
      relationship('apt28', 'known-pattern'),
      relationship('apt28', 'apt29'),
    ]));

    const { elements, truncated } = await expand(['apt28', 'apt29'], ['apt28', 'apt29', 'known-pattern']);

    expect(elements.map((e) => e.id)).toEqual(['apt28-phishing', 'phishing', 'apt29-phishing', 'apt28-known-pattern', 'apt28-apt29']);
    expect(truncated).toBe(false);
  });

  it('starts each batch from its first page, after a batch that had several', async () => {
    respondWith(page([relationship('entity-0', 'phishing')], 'cursor-1'), page([]), page([]));

    await expand(ids(60));

    expect(variables(1).after).toBe('cursor-1');
    expect(filteredIds(2)).toEqual(ids(60).slice(EXPANSION_BATCH_SIZE));
    expect(variables(2).after).toBeUndefined();
  });

  it('stops at a page saying there is more but giving no cursor', async () => {
    mocks.fetchQuery.mockReturnValueOnce({ toPromise: () => Promise.resolve({ stixRelationships: { pageInfo: { endCursor: '', hasNextPage: true }, edges: [] } }) });

    await expand(['apt28']);

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
  });

  it('says how far along it is after each batch', async () => {
    respondWith(page([]), page([]), page([]));
    const onProgress = vi.fn();

    await expand(ids(120), [], onProgress);

    expect(percents(onProgress)).toEqual([33, 67, 100]);
  });

  it('says how far along it is after each page, from the count of relationships', async () => {
    respondWith(
      page([relationship('apt28', 'phishing')], 'cursor-1', 3),
      page([relationship('apt28', 'spearphishing')], 'cursor-2', 3),
      page([relationship('apt28', 'scanning')], null, 3),
    );
    const onProgress = vi.fn();

    await expand(['apt28'], ['apt28'], onProgress);

    expect(percents(onProgress)).toEqual([33, 67, 100]);
  });

  it('asks nothing more once stopped, and fails so that nothing is added', async () => {
    respondWith(page([relationship('apt28', 'phishing')], 'cursor-1'));
    const controller = new AbortController();

    const expansion = expand(['apt28'], ['apt28'], vi.fn(() => controller.abort()), controller.signal);

    await expect(expansion).rejects.toThrow();
    expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
  });

  it('asks nothing when stopped before it starts', async () => {
    const controller = new AbortController();
    controller.abort();

    await expect(expand(['apt28'], ['apt28'], vi.fn(), controller.signal)).rejects.toThrow();
    expect(mocks.fetchQuery).not.toHaveBeenCalled();
  });

  it('stops at the limit of elements, never leaving a relationship without its neighbor', async () => {
    const relationships = Array.from({ length: EXPANSION_MAX_ELEMENTS / 2 + 1 }, (_, i) => relationship('apt28', `pattern-${i}`));
    respondWith(page(relationships, 'cursor-1'));
    const onProgress = vi.fn();

    const { elements, truncated } = await expand(['apt28', 'apt29'], ['apt28', 'apt29'], onProgress);

    expect(truncated).toBe(true);
    expect(elements).toHaveLength(EXPANSION_MAX_ELEMENTS);
    expect(elements.at(-1)?.id).toBe(`pattern-${EXPANSION_MAX_ELEMENTS / 2 - 1}`);
    expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
    expect(onProgress).not.toHaveBeenCalled();
  });

  it('fails as soon as a request fails', async () => {
    mocks.fetchQuery.mockReturnValueOnce({ toPromise: () => Promise.reject(new Error('Network error')) });

    await expect(expand(ids(120))).rejects.toThrow('Network error');
    expect(mocks.fetchQuery).toHaveBeenCalledTimes(1);
  });

  it('skips what the platform does not return: no relationships, an empty edge, an end not visible', async () => {
    respondWith(
      { stixRelationships: null } as unknown as ReturnType<typeof page>,
      { stixRelationships: { pageInfo: { endCursor: null, hasNextPage: false }, edges: [null, { node: { id: 'hidden-apt28', from: null, to: { id: 'apt28' } } }] } } as unknown as ReturnType<typeof page>,
    );

    const { elements } = await expand(ids(60), ids(60).concat('apt28'));

    expect(elements.map((e) => e.id)).toEqual(['hidden-apt28']);
    expect(mocks.fetchQuery).toHaveBeenCalledTimes(2);
  });

  it('asks nothing when there is nothing to expand', async () => {
    const { elements } = await expand([]);

    expect(elements).toEqual([]);
    expect(mocks.fetchQuery).not.toHaveBeenCalled();
  });
});

describe('fetchRelationshipPages', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('gives every page in order, and stops when told to', async () => {
    respondWith(
      page([relationship('apt28', 'phishing')], 'cursor-1'),
      page([relationship('apt28', 'spearphishing')], 'cursor-2'),
    );
    const onPage = vi.fn().mockReturnValueOnce(true).mockReturnValueOnce(false);

    await fetchRelationshipPages({ mode: 'and', filters: [], filterGroups: [] }, onPage);

    expect(mocks.fetchQuery).toHaveBeenCalledTimes(2);
    expect(onPage.mock.calls.map(([relationships]) => relationships.map((r: Relationship) => r.id))).toEqual([['apt28-phishing'], ['apt28-spearphishing']]);
  });

  it('says nothing is done yet while it does not know how many there are', async () => {
    respondWith(page([relationship('apt28', 'phishing')], 'cursor-1'), page([]));
    const onPage = vi.fn<(relationships: unknown[], fractionDone: number) => boolean>(() => true);

    await fetchRelationshipPages({ mode: 'and', filters: [], filterGroups: [] }, onPage);

    expect(onPage.mock.calls.map(([, fractionDone]) => fractionDone)).toEqual([0, 1]);
  });
});

describe('the expansion query', () => {
  interface Selection {
    kind: string;
    name?: string;
    type?: string;
    selections?: readonly Selection[];
  }

  const linkedField = (selections: readonly Selection[] | undefined, name: string) => {
    return (selections ?? []).find((s) => s.kind === 'LinkedField' && s.name === name);
  };

  // The fields selected on an endpoint whatever its type: the ones of fragments on a single type are left out.
  const fieldsOfEveryType = (selections: readonly Selection[] | undefined): Selection[] => {
    return (selections ?? []).flatMap((s) => {
      if (s.kind !== 'InlineFragment') return [s];
      return ['StixObject', 'BasicObject'].includes(s.type ?? '') ? fieldsOfEveryType(s.selections) : [];
    });
  };

  // Read from the reader AST, which holds what the graph receives: a fragment spread without
  // `@relay(mask: false)` there is a masked reference, its fields only in the normalization AST.
  const endpoint = (side: 'from' | 'to') => {
    const { fragment } = graphExpansionRelationshipsQuery as unknown as { fragment: Selection };
    const node = ['stixRelationships', 'edges', 'node'].reduce<Selection | undefined>(
      (parent, name) => linkedField(parent?.selections, name),
      fragment,
    );
    return linkedField(node?.selections, side);
  };

  // An endpoint without its representative is drawn "Unknown", as the narratives reached
  // through the `to` side of a relationship were (#16992).
  it.each(['from', 'to'] as const)('fetches the representative of the %s endpoint whatever its type', (side) => {
    const representative = linkedField(fieldsOfEveryType(endpoint(side)?.selections), 'representative');

    expect(representative?.selections?.map((s) => s.name) ?? []).toContain('main');
  });
});
