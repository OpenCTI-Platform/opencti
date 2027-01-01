import { screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../utils/tests/test-render';
import GraphContainerCorrelation from './GraphContainerCorrelation';
import GraphContainerKnowledge from './GraphContainerKnowledge';

const page = vi.hoisted(() => ({ container: {} as object, hasMore: false }));

// The canvas cannot draw in jsdom: only the real loading alert is kept.
vi.mock('./Graph', async () => ({ default: (await import('./components/GraphLoadingAlert')).default }));
vi.mock('./GraphToolbar', () => ({ default: () => null }));
vi.mock('@components/common/containers/ContainerHeader', () => ({ default: () => null }));
vi.mock('react-relay', async (importOriginal) => ({
  ...await importOriginal<typeof import('react-relay')>(),
  useFragment: () => ({ id: 'report-1', currentUserAccessRight: 'edit', x_opencti_graph_data: null }),
}));
vi.mock('../../utils/hooks/usePreloadedPaginationFragment', () => ({
  default: () => ({
    data: { container: page.container },
    hasMore: () => page.hasMore,
    loadMore: () => {},
    isLoadingMore: () => false,
  }),
}));

const setPage = (loaded: number, globalCount: number, hasMore: boolean) => {
  const edges = Array.from({ length: loaded }, (_, i) => ({
    types: ['manual'],
    node: { id: `malware-${i}`, entity_type: 'Malware', name: `Malware ${i}`, parent_types: ['Stix-Domain-Object'] },
  }));
  page.container = { objects: { edges, pageInfo: { globalCount } } };
  page.hasMore = hasMore;
};

const LOADING = 'The graph is currently loading data.';

describe.each([
  ['GraphContainerKnowledge', GraphContainerKnowledge],
  ['GraphContainerCorrelation', GraphContainerCorrelation],
])('%s loading alert', (_, Component) => {
  const GraphOf = Component as unknown as React.ComponentType<object>;
  const graph = () => (
    <GraphOf {...{ containerId: 'report-1', containerType: 'report', pageSize: 2, onPositionsChanged: () => {}, containerHeaderProps: {} }} />
  );

  beforeEach(() => setPage(2, 4, true));

  it('closes once there is no more page, even with fewer objects than the global count', async () => {
    const { rerender } = testRender(graph());
    expect(await screen.findByText(LOADING)).toBeInTheDocument();
    expect(screen.getByText('2 / 4')).toBeInTheDocument();

    setPage(3, 4, false);
    rerender(graph());
    await waitFor(() => expect(screen.queryByText(LOADING)).not.toBeInTheDocument(), { timeout: 3000 });
  });
});
