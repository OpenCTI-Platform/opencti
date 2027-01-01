import React, { Suspense } from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { useLazyLoadQuery } from 'react-relay';
import { createMockEnvironment, MockPayloadGenerator } from 'relay-test-utils';
import type { OperationDescriptor } from 'relay-runtime';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createMockUserContext, ProvidersWrapper } from '../../../../utils/tests/test-render';
import InvestigationGraph, { investigationGraphQuery } from './InvestigationGraph';
import { InvestigationNeighborsRequestProvider } from './InvestigationNeighborsRequest';
import { InvestigationGraphQuery } from './__generated__/InvestigationGraphQuery.graphql';

const savedPositions = vi.hoisted(() => vi.fn());
const toolbarProps = vi.hoisted(() => vi.fn());
const fetchMetaObjectsCount = vi.hoisted(() => vi.fn(async (objects: unknown[]) => objects));
const updatedEntities = vi.hoisted(() => vi.fn());
const expandNeighbors = vi.hoisted(() => vi.fn(async () => true));
const loaded = vi.hoisted(() => ({ edges: [] as unknown[], hasMore: false }));

// The canvas, the toolbar and the header are tested on their own: the graph stands in to show what the investigation gives it.
vi.mock('../../../../components/graph/Graph', async () => {
  const { useGraphContext } = await import('../../../../components/graph/GraphContext');
  const { default: useGraphInteractions } = await import('../../../../components/graph/utils/useGraphInteractions');
  return {
    default: ({ onPositionsChanged, children }: { onPositionsChanged?: (positions: object) => void; children?: React.ReactNode }) => {
      const { readOnly, rawObjects } = useGraphContext();
      const { rebuildGraphData } = useGraphInteractions();
      return (
        <>
          <span>{readOnly ? 'read only' : 'editable'}</span>
          <span>{`objects: ${rawObjects.map((o) => o.id).join(', ')}`}</span>
          <button type="button" onClick={() => onPositionsChanged?.({ malware: { id: 'malware', x: 1, y: 2 } })}>Move an entity</button>
          <button type="button" onClick={() => rebuildGraphData([...rawObjects, { id: 'malware', entity_type: 'Malware', parent_types: ['Stix-Domain-Object'] } as typeof rawObjects[number]])}>Add an entity</button>
          {children}
        </>
      );
    },
  };
});
vi.mock('./useInvestigationGraphEdit', () => ({ default: () => [savedPositions] }));
vi.mock('./useInvestigationGraphUpdateEntities', () => ({ default: () => [updatedEntities] }));
vi.mock('../../../../components/graph/GraphToolbar', () => ({
  default: (props: Record<string, unknown>) => {
    toolbarProps(props);
    return null;
  },
}));
vi.mock('@components/workspaces/workspaceHeader/WorkspaceHeader', () => ({ default: () => null }));
vi.mock('@components/workspaces/investigations/utils/fetchMetaObjectsCount', () => ({ default: fetchMetaObjectsCount }));
// Only the neighbors chosen at the start use it here: the toolbar is mocked.
vi.mock('../../../../components/graph/utils/useGraphExpansion', () => ({ default: () => ({ expand: expandNeighbors }) }));
// The objects of the investigation load page by page through their own query: empty unless a test loads some.
vi.mock('../../../../utils/hooks/useQueryLoading', () => ({ default: () => ({}) }));
vi.mock('../../../../utils/hooks/usePreloadedPaginationFragment', () => ({
  default: () => ({
    data: { workspace: { objects: { edges: loaded.edges, pageInfo: { globalCount: loaded.edges.length } } } },
    hasMore: () => loaded.hasMore,
    loadMore: () => {},
    isLoadingMore: () => false,
  }),
}));

const InvestigationGraphOf = () => {
  const { workspace } = useLazyLoadQuery<InvestigationGraphQuery>(investigationGraphQuery, { id: 'investigation-1' });
  return workspace ? <InvestigationGraph id="investigation-1" data={workspace} /> : null;
};

const renderGraph = (currentUserAccessRight: string, capabilities = ['INVESTIGATION_INUPDATE']) => {
  const relayEnv = createMockEnvironment();
  const resolve = (operation: OperationDescriptor) => MockPayloadGenerator.generate(operation, {
    Workspace: () => ({ id: 'investigation-1', currentUserAccessRight, graph_data: null }),
  });
  relayEnv.mock.queueOperationResolver(resolve);
  const userContext = createMockUserContext({ me: { id: 'user-1', capabilities: capabilities.map((name) => ({ name })) } });
  const graph = () => (
    <ProvidersWrapper relayEnv={relayEnv} userContext={userContext}>
      <InvestigationNeighborsRequestProvider>
        <Suspense fallback="loading">
          <InvestigationGraphOf />
        </Suspense>
      </InvestigationNeighborsRequestProvider>
    </ProvidersWrapper>
  );
  const { rerender } = render(graph());
  return { rerender: () => rerender(graph()) };
};

describe('InvestigationGraph', () => {
  it('makes the graph read only for a view only member, and keeps the moves of the entities in the view', async () => {
    savedPositions.mockClear();
    renderGraph('view');
    expect(await screen.findByText('read only')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Move an entity' }));
    expect(savedPositions).not.toHaveBeenCalled();
  });

  it('leaves the graph editable for an editor, and saves the moves of the entities', async () => {
    savedPositions.mockClear();
    renderGraph('edit');
    expect(await screen.findByText('editable')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Move an entity' }));
    expect(savedPositions).toHaveBeenCalledWith(expect.objectContaining({ variables: expect.objectContaining({ id: 'investigation-1' }) }));
  });

  it('makes the graph read only for an editor without the capability to update investigations, and keeps the moves in the view', async () => {
    savedPositions.mockClear();
    renderGraph('edit', ['INVESTIGATION']);
    expect(await screen.findByText('read only')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Move an entity' }));
    expect(savedPositions).not.toHaveBeenCalled();
  });

  it('leaves the graph editable for an editor holding the dashboard update capability, which the server also accepts', async () => {
    renderGraph('admin', ['EXPLORE_EXUPDATE']);
    expect(await screen.findByText('editable')).toBeInTheDocument();
  });

  it('adds the neighbors chosen at the start only once the last page is loaded', async () => {
    const edge = (id: string) => ({ types: ['manual'], node: { id, entity_type: 'Malware', parent_types: ['Stix-Domain-Object'] } });
    window.history.replaceState({ usr: { expandNeighbors: { sourceIds: ['malware-1'], entityTypes: ['Indicator'], relationshipTypes: [] } } }, '');
    Object.assign(loaded, { edges: [edge('malware-1')], hasMore: true });
    try {
      const { rerender } = renderGraph('edit');
      expect(await screen.findByText('objects: malware-1')).toBeInTheDocument();
      expect(expandNeighbors).not.toHaveBeenCalled();

      Object.assign(loaded, { edges: [edge('malware-1'), edge('malware-2')], hasMore: false });
      rerender();
      await waitFor(() => expect(expandNeighbors).toHaveBeenCalledWith(['malware-1'], ['Indicator'], []));
      expect(expandNeighbors).toHaveBeenCalledTimes(1);
    } finally {
      Object.assign(loaded, { edges: [], hasMore: false });
    }
  });

  describe('expansion', () => {
    const neighbor = { id: 'phishing', entity_type: 'Attack-Pattern', parent_types: ['Stix-Domain-Object'] };
    const expandWith = (objects: unknown[], signal?: AbortSignal): Promise<void> => toolbarProps.mock.calls.at(-1)?.[0].onInvestigationExpand(objects, signal);
    const undoSteps = () => JSON.parse(sessionStorage.getItem('investigation-state-investigation-1') ?? '[]');

    beforeEach(async () => {
      vi.clearAllMocks();
      sessionStorage.clear();
      updatedEntities.mockImplementation(({ onCompleted }) => onCompleted?.());
      renderGraph('edit');
      expect(await screen.findByText('editable')).toBeInTheDocument();
      // The loaded objects are published with their counts: an expansion starts after that.
      await waitFor(() => expect(fetchMetaObjectsCount).toHaveBeenCalledTimes(1));
      await act(async () => {});
      fetchMetaObjectsCount.mockClear();
    });

    it('saves and draws the new neighbors once their counts are in, and lets the expansion wait for it', async () => {
      await act(() => expandWith([neighbor]));

      expect(fetchMetaObjectsCount).toHaveBeenCalledWith([neighbor]);
      expect(updatedEntities).toHaveBeenCalledWith(expect.objectContaining({
        variables: expect.objectContaining({ input: [expect.objectContaining({ operation: 'add', value: ['phishing'] })] }),
      }));
      expect(screen.getByText(/^objects:/).textContent).toBe('objects: phishing');
      expect(undoSteps()).toEqual([expect.objectContaining({ type: 'expand', objectsIds: ['phishing'] })]);
    });

    it('draws nothing and keeps no undo step when the investigation cannot be saved', async () => {
      updatedEntities.mockImplementationOnce(({ onError }) => onError?.(new Error('Forbidden')));

      await act(() => expect(expandWith([neighbor])).rejects.toThrow('Forbidden'));

      expect(screen.getByText('objects:')).toBeInTheDocument();
      expect(undoSteps()).toEqual([]);
    });

    it('saves nothing when the expansion stops while the counts load', async () => {
      let countsFetched: (objects: unknown[]) => void = () => {};
      fetchMetaObjectsCount.mockImplementationOnce(() => new Promise((resolve) => {
        countsFetched = resolve;
      }));
      const controller = new AbortController();
      let expansion: Promise<void> = Promise.resolve();
      act(() => {
        expansion = expandWith([neighbor], controller.signal);
      });

      controller.abort();
      countsFetched([neighbor]);
      await act(() => expect(expansion).rejects.toThrow());

      expect(updatedEntities).not.toHaveBeenCalled();
      expect(screen.getByText('objects:')).toBeInTheDocument();
      expect(undoSteps()).toEqual([]);
    });

    it('saves nothing when the counts of the new neighbors cannot be fetched', async () => {
      fetchMetaObjectsCount.mockRejectedValueOnce(new Error('Network error'));

      await act(() => expect(expandWith([neighbor])).rejects.toThrow('Network error'));

      expect(updatedEntities).not.toHaveBeenCalled();
      expect(screen.getByText('objects:')).toBeInTheDocument();
    });

    it('keeps what the graph gained while the expansion ran', async () => {
      let countsFetched: (objects: unknown[]) => void = () => {};
      fetchMetaObjectsCount.mockImplementationOnce(() => new Promise((resolve) => {
        countsFetched = resolve;
      }));
      let expansion: Promise<void> = Promise.resolve();
      act(() => {
        expansion = expandWith([neighbor]);
      });

      fireEvent.click(screen.getByRole('button', { name: 'Add an entity' }));
      await act(async () => {
        countsFetched([neighbor]);
        await expansion;
      });

      expect(screen.getByText(/^objects:/).textContent).toBe('objects: malware, phishing');
    });
  });
});
