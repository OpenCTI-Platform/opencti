import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useGraphExpansion from './useGraphExpansion';
import type { FetchNeighborsOptions, FetchNeighborsResult } from './graphExpansion';

const mocks = vi.hoisted(() => ({
  fetchNeighbors: vi.fn<(options: FetchNeighborsOptions) => Promise<FetchNeighborsResult>>(),
  setLinearProgress: vi.fn(),
  setExpandProgress: vi.fn(),
  notifySuccess: vi.fn(),
  notifyWarning: vi.fn(),
  notifyError: vi.fn(),
  onExpand: vi.fn(),
}));

vi.mock('./graphExpansion', () => ({ EXPANSION_MAX_ELEMENTS: 5000, fetchNeighbors: mocks.fetchNeighbors }));
vi.mock('../GraphContext', () => ({
  useGraphContext: () => ({ rawObjects: [{ id: 'apt28' }, { id: 'phishing' }], setExpandProgress: mocks.setExpandProgress }),
}));
vi.mock('./useGraphInteractions', () => ({ default: () => ({ setLinearProgress: mocks.setLinearProgress }) }));
vi.mock('../../../relay/environment', () => ({ MESSAGING$: { notifySuccess: mocks.notifySuccess, notifyWarning: mocks.notifyWarning, notifyError: mocks.notifyError } }));
vi.mock('../../i18n', () => ({
  useFormatter: () => ({
    t_i18n: (key: string, options?: { values: Record<string, unknown> }) => (
      Object.entries(options?.values ?? {}).reduce((text, [name, value]) => text.replace(new RegExp(`{${name}(, number)?}`), String(value)), key)
    ),
  }),
}));

const neighbors = [{ id: 'apt28-scanning' }, { id: 'scanning' }];

const renderExpansion = () => renderHook(() => useGraphExpansion(mocks.onExpand));

const expand = async () => {
  const { result } = renderExpansion();
  let expanded: boolean | undefined;
  await act(async () => {
    expanded = await result.current.expand(['apt28'], ['Attack-Pattern'], ['uses']);
  });
  return expanded;
};

describe('useGraphExpansion', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.fetchNeighbors.mockResolvedValue({ elements: neighbors, truncated: false } as unknown as FetchNeighborsResult);
    mocks.onExpand.mockResolvedValue(undefined);
  });

  it('adds the neighbors not in the graph yet and says that all of them were added', async () => {
    expect(await expand()).toBe(true);

    expect(mocks.fetchNeighbors).toHaveBeenCalledWith(expect.objectContaining({
      sourceIds: ['apt28'],
      entityTypes: ['Attack-Pattern'],
      relationshipTypes: ['uses'],
      knownIds: ['apt28', 'phishing'],
    }));
    expect(mocks.onExpand).toHaveBeenCalledWith(neighbors, expect.any(AbortSignal));
    expect(mocks.notifySuccess).toHaveBeenCalledWith('All neighbors have been added');
    expect(mocks.notifyError).not.toHaveBeenCalled();
  });

  it('says the neighbors were added only once the graph has them', async () => {
    let graphUpdated: () => void = () => {};
    mocks.onExpand.mockReturnValue(new Promise<void>((resolve) => {
      graphUpdated = resolve;
    }));
    const { result } = renderExpansion();

    let expansion: Promise<boolean> = Promise.resolve(false);
    await act(async () => {
      expansion = result.current.expand(['apt28'], ['Attack-Pattern'], ['uses']);
    });
    expect(mocks.notifySuccess).not.toHaveBeenCalled();

    await act(async () => {
      graphUpdated();
      await expansion;
    });
    expect(mocks.notifySuccess).toHaveBeenCalledWith('All neighbors have been added');
  });

  it('adds nothing and says so when no neighbor is new', async () => {
    mocks.fetchNeighbors.mockResolvedValue({ elements: [], truncated: false });

    expect(await expand()).toBe(true);

    expect(mocks.onExpand).not.toHaveBeenCalled();
    expect(mocks.notifySuccess).toHaveBeenCalledWith('No new neighbors to add');
  });

  it('shows how far along it is while it runs, in whole percents, then hides it', async () => {
    mocks.fetchNeighbors.mockImplementation(async ({ onProgress }) => {
      onProgress?.(100 / 3);
      return { elements: [], truncated: false };
    });

    await expand();

    expect(mocks.setExpandProgress.mock.calls).toEqual([[0], [33], [undefined]]);
    expect(mocks.setLinearProgress.mock.calls).toEqual([[true], [false]]);
  });

  it('warns when the limit left neighbors out', async () => {
    mocks.fetchNeighbors.mockResolvedValue({ elements: neighbors, truncated: true } as unknown as FetchNeighborsResult);

    await expand();

    expect(mocks.onExpand).toHaveBeenCalledWith(neighbors, expect.any(AbortSignal));
    expect(mocks.notifyWarning).toHaveBeenCalledWith('Neighbors added up to the limit of 5000 elements: select fewer entities or types to see the others');
    expect(mocks.notifySuccess).not.toHaveBeenCalled();
  });

  it('adds nothing and says so when it fails, then hides the progress', async () => {
    mocks.fetchNeighbors.mockRejectedValue(new Error('Network error'));

    expect(await expand()).toBe(false);

    expect(mocks.onExpand).not.toHaveBeenCalled();
    expect(mocks.notifySuccess).not.toHaveBeenCalled();
    expect(mocks.notifyError).toHaveBeenCalledWith('Adding neighbors failed');
    expect(mocks.setExpandProgress).toHaveBeenLastCalledWith(undefined);
    expect(mocks.setLinearProgress).toHaveBeenLastCalledWith(false);
  });

  it('gives the reason of the platform when it has one', async () => {
    mocks.fetchNeighbors.mockRejectedValue({ res: { errors: [{ message: 'Search is too complex' }] } });

    await expand();

    expect(mocks.notifyError).toHaveBeenCalledWith('Adding neighbors failed: Search is too complex');
  });

  it('prefers the reason written for the user over the technical message', async () => {
    mocks.fetchNeighbors.mockRejectedValue({ res: { errors: [{ message: 'Fail to execute engine pagination', data: { reason: 'Too many filters' } }] } });

    await expand();

    expect(mocks.notifyError).toHaveBeenCalledWith('Adding neighbors failed: Too many filters');
  });

  it('lets a new expansion replace the one still running, which then adds and says nothing', async () => {
    let firstFetched: (result: FetchNeighborsResult) => void = () => {};
    let firstSignal: AbortSignal | undefined;
    mocks.fetchNeighbors.mockImplementationOnce((options) => {
      firstSignal = options.signal;
      return new Promise((resolve) => {
        firstFetched = resolve;
      });
    });
    const { result } = renderExpansion();

    let first: Promise<boolean> = Promise.resolve(true);
    await act(async () => {
      first = result.current.expand(['apt28'], ['Attack-Pattern'], ['uses']);
    });
    let second: boolean | undefined;
    await act(async () => {
      second = await result.current.expand(['apt29'], ['Attack-Pattern'], ['uses']);
    });
    expect(firstSignal?.aborted).toBe(true);
    expect(second).toBe(true);

    firstFetched({ elements: [{ id: 'stale' }], truncated: false } as unknown as FetchNeighborsResult);
    expect(await first).toBe(false);
    expect(mocks.onExpand).toHaveBeenCalledTimes(1);
    expect(mocks.onExpand).toHaveBeenCalledWith(neighbors, expect.any(AbortSignal));
    expect(mocks.notifySuccess).toHaveBeenCalledTimes(1);
  });

  it('says it failed when the graph could not take the neighbors', async () => {
    mocks.onExpand.mockRejectedValue(new Error('Network error'));

    expect(await expand()).toBe(false);

    expect(mocks.notifySuccess).not.toHaveBeenCalled();
    expect(mocks.notifyError).toHaveBeenCalledWith('Adding neighbors failed');
  });

  it('stops when the graph is left, and then adds and says nothing', async () => {
    let fetched: (result: FetchNeighborsResult) => void = () => {};
    let signal: AbortSignal | undefined;
    mocks.fetchNeighbors.mockImplementation((options) => {
      signal = options.signal;
      return new Promise((resolve) => {
        fetched = resolve;
      });
    });
    const { result, unmount } = renderExpansion();

    let expansion: Promise<boolean> = Promise.resolve(true);
    await act(async () => {
      expansion = result.current.expand(['apt28'], ['Attack-Pattern'], ['uses']);
    });
    unmount();
    expect(signal?.aborted).toBe(true);

    fetched({ elements: neighbors, truncated: false } as unknown as FetchNeighborsResult);
    expect(await expansion).toBe(false);
    expect(mocks.onExpand).not.toHaveBeenCalled();
    expect(mocks.notifySuccess).not.toHaveBeenCalled();
    expect(mocks.notifyError).not.toHaveBeenCalled();
    expect(mocks.setExpandProgress).not.toHaveBeenCalledWith(undefined);
  });

  it('reports no failure when the graph is left while it asks for neighbors', async () => {
    let stopped: (error: Error) => void = () => {};
    mocks.fetchNeighbors.mockImplementation(() => new Promise((_, reject) => {
      stopped = reject;
    }));
    const { result, unmount } = renderExpansion();

    let expansion: Promise<boolean> = Promise.resolve(true);
    await act(async () => {
      expansion = result.current.expand(['apt28'], ['Attack-Pattern'], ['uses']);
    });
    unmount();
    stopped(new DOMException('The operation was aborted.', 'AbortError'));

    expect(await expansion).toBe(false);
    expect(mocks.notifyError).not.toHaveBeenCalled();
  });

  it('tells the graph to stop, and says nothing, when the graph is left while it takes the neighbors', async () => {
    const { result, unmount } = renderExpansion();
    let signal: AbortSignal | undefined;
    mocks.onExpand.mockImplementation(async (_, graphSignal: AbortSignal) => {
      signal = graphSignal;
      unmount();
    });

    let expanded: boolean | undefined;
    await act(async () => {
      expanded = await result.current.expand(['apt28'], ['Attack-Pattern'], ['uses']);
    });

    expect(signal?.aborted).toBe(true);
    expect(expanded).toBe(false);
    expect(mocks.notifySuccess).not.toHaveBeenCalled();
  });
});
