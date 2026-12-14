import { renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import useOpenGraphExpand from './useOpenGraphExpand';

const mocks = vi.hoisted(() => ({
  hasGraphData: true,
  setSelectedNodes: vi.fn(),
  setSelectedLinks: vi.fn(),
  setIsExpandOpen: vi.fn(),
}));

const ip = { id: 'ip-1', parent_types: ['Stix-Cyber-Observable'] };
const other = { id: 'domain-1', parent_types: ['Stix-Cyber-Observable'] };
// Hidden through the legend, or folded into a group: still in the graph data, not drawn
const hidden = { id: 'hidden-1', parent_types: ['Stix-Cyber-Observable'] };
const link = { id: 'rel-1' };
// The end of another relationship: drawn as a node
const relationshipNode = { id: 'rel-2', parent_types: ['basic-relationship', 'stix-relationship', 'stix-core-relationship'] };

vi.mock('../../../../../components/graph/GraphContext', () => ({
  useGraphContext: () => ({ graphData: mocks.hasGraphData ? { nodes: [ip, other, hidden, relationshipNode], links: [link] } : undefined }),
}));

vi.mock('../../../../../components/graph/utils/useGraphInteractions', () => ({
  default: () => ({
    setSelectedNodes: mocks.setSelectedNodes,
    setSelectedLinks: mocks.setSelectedLinks,
    setIsExpandOpen: mocks.setIsExpandOpen,
    isNodeShown: (node: { id: string }) => node.id !== hidden.id,
  }),
}));

describe('useOpenGraphExpand', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.hasGraphData = true;
  });

  it('finds only the entities drawn on the graph', () => {
    const { result } = renderHook(() => useOpenGraphExpand());

    expect(result.current.isOnGraph(['ip-1'])).toBe(true);
    expect(result.current.isOnGraph(['rel-1'])).toBe(false);
    expect(result.current.isOnGraph(['hidden-1'])).toBe(false);
    expect(result.current.isOnGraph(['rel-2'])).toBe(false);
    expect(result.current.isOnGraph(['removed-1'])).toBe(false);
    expect(result.current.isOnGraph([])).toBe(false);
  });

  it('finds nothing on a graph whose data is not loaded yet', () => {
    mocks.hasGraphData = false;
    const { result } = renderHook(() => useOpenGraphExpand());

    expect(result.current.isOnGraph(['ip-1'])).toBe(false);
  });

  it('selects only the drawn entities among the given ids and no link, closes what is asked, and opens the expand', () => {
    const onOpen = vi.fn();
    const { result } = renderHook(() => useOpenGraphExpand());

    result.current.openGraphExpand(['ip-1', 'hidden-1', 'rel-1', 'rel-2'], onOpen);

    expect(mocks.setSelectedNodes).toHaveBeenCalledWith([ip]);
    expect(mocks.setSelectedLinks).toHaveBeenCalledWith([]);
    expect(onOpen).toHaveBeenCalledOnce();
    expect(mocks.setIsExpandOpen).toHaveBeenCalledWith(true);
  });
});
