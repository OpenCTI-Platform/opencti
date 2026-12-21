import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useShowMore, { getNextBatch, getRefetchCount, getShowMoreState, SHOW_MORE_BATCHES, ShowMorePagination } from './useShowMore';

const fakePagination = (isLoadingNext = false): ShowMorePagination => ({
  hasNext: true,
  isLoadingNext,
  loadNext: vi.fn(),
  refetch: vi.fn(),
});

describe('useShowMore', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('should display the first 7 of 20 and count 13 hidden', () => {
    const { result } = renderHook(() => useShowMore({ batches: SHOW_MORE_BATCHES, pagination: fakePagination(), loadedCount: 7, globalCount: 20 }));
    expect(result.current.visibleCount).toBe(7);
    expect(result.current.hiddenCount).toBe(13);
    expect(result.current.expanded).toBe(false);
  });

  it('should load the 10 missing items on toggle', () => {
    const pagination = fakePagination();
    const { result } = renderHook(() => useShowMore({ batches: SHOW_MORE_BATCHES, pagination, loadedCount: 7, globalCount: 20 }));
    act(() => result.current.toggle());
    expect(pagination.loadNext).toHaveBeenCalledWith(10);
  });

  it('should not load while a load is running', () => {
    const pagination = fakePagination(true);
    const { result } = renderHook(() => useShowMore({ batches: SHOW_MORE_BATCHES, pagination, loadedCount: 7, globalCount: 20 }));
    act(() => result.current.toggle());
    expect(pagination.loadNext).not.toHaveBeenCalled();
  });

  it('should fold back to 7 without refetching once expanded', () => {
    const pagination = fakePagination();
    const { result, rerender } = renderHook(
      ({ loadedCount }) => useShowMore({ batches: SHOW_MORE_BATCHES, pagination, loadedCount, globalCount: 20 }),
      { initialProps: { loadedCount: 7 } },
    );
    // Show more twice: 17 then 20 items loaded
    act(() => result.current.toggle());
    rerender({ loadedCount: 17 });
    act(() => result.current.toggle());
    rerender({ loadedCount: 20 });
    expect(result.current.expanded).toBe(true);
    expect(result.current.visibleCount).toBe(20);
    vi.mocked(pagination.loadNext).mockClear();
    act(() => result.current.toggle());
    expect(result.current.visibleCount).toBe(7);
    expect(result.current.expanded).toBe(false);
    expect(pagination.loadNext).not.toHaveBeenCalled();
  });

  it('should go back to the first batch when the reset key changes', () => {
    const pagination = fakePagination();
    const { result, rerender } = renderHook(
      ({ loadedCount, resetKey }) => useShowMore({ batches: SHOW_MORE_BATCHES, pagination, loadedCount, globalCount: 40, resetKey }),
      { initialProps: { loadedCount: 7, resetKey: '' } },
    );
    // Expanded to 17, then a search loads 7 items: "Show more" asks 10 more, not what the old count would
    act(() => result.current.toggle());
    rerender({ loadedCount: 17, resetKey: '' });
    rerender({ loadedCount: 7, resetKey: 'phishing' });
    expect(result.current.visibleCount).toBe(7);
    vi.mocked(pagination.loadNext).mockClear();
    act(() => result.current.toggle());
    expect(pagination.loadNext).toHaveBeenCalledWith(10);
  });

  it('should refetch the loaded items when polling', () => {
    vi.useFakeTimers();
    const pagination = fakePagination();
    const { rerender, unmount } = renderHook(
      ({ loadedCount }) => useShowMore({ batches: SHOW_MORE_BATCHES, pagination, loadedCount, globalCount: 20, pollInterval: 5000 }),
      { initialProps: { loadedCount: 7 } },
    );
    rerender({ loadedCount: 17 });
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(pagination.refetch).toHaveBeenCalledTimes(1);
    expect(pagination.refetch).toHaveBeenCalledWith(17);
    unmount();
    act(() => {
      vi.advanceTimersByTime(10000);
    });
    expect(pagination.refetch).toHaveBeenCalledTimes(1);
  });

  it('should skip a polling tick while a "Show more" page is loading', () => {
    vi.useFakeTimers();
    const pagination = fakePagination(true);
    renderHook(() => useShowMore({ batches: SHOW_MORE_BATCHES, pagination, loadedCount: 7, globalCount: 20, pollInterval: 5000 }));
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(pagination.refetch).not.toHaveBeenCalled();
  });

  it('should not poll without interval', () => {
    vi.useFakeTimers();
    const pagination = fakePagination();
    renderHook(() => useShowMore({ batches: SHOW_MORE_BATCHES, pagination, loadedCount: 7, globalCount: 20 }));
    act(() => {
      vi.advanceTimersByTime(60000);
    });
    expect(pagination.refetch).not.toHaveBeenCalled();
  });
});

describe('getShowMoreState', () => {
  it('should display the first batch and count the items left', () => {
    expect(getShowMoreState(7, 7, 340, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 333 });
  });

  it('should offer nothing when every item fits in the first batch', () => {
    expect(getShowMoreState(7, 5, 5, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 5, expanded: false, hiddenCount: 0 });
    expect(getShowMoreState(7, 7, 7, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 0 });
  });

  it('should only display the items loaded while the next batch is loading', () => {
    expect(getShowMoreState(17, 7, 20, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 13 });
  });

  it('should be expanded once every item is displayed, and count the ones folded away', () => {
    expect(getShowMoreState(27, 20, 20, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 20, expanded: true, hiddenCount: 20 - SHOW_MORE_BATCHES.first });
  });

  it('should fold back to the first batch without losing the items loaded', () => {
    expect(getShowMoreState(7, 20, 20, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 7, expanded: false, hiddenCount: 13 });
  });

  it('should count an item added in this session before the total is refreshed', () => {
    expect(getShowMoreState(8, 8, 7, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 8, expanded: true, hiddenCount: 1 });
  });

  it('should handle a connection without total', () => {
    expect(getShowMoreState(7, 3, undefined, SHOW_MORE_BATCHES.first)).toEqual({ visibleCount: 3, expanded: false, hiddenCount: 0 });
  });
});

describe('getNextBatch', () => {
  it('should fetch the next 10 items when everything loaded is displayed', () => {
    expect(getNextBatch(7, 7, SHOW_MORE_BATCHES.next)).toEqual({ shownCount: 17, countToLoad: 10 });
  });

  it('should display the items already loaded again before fetching new ones', () => {
    expect(getNextBatch(7, 27, SHOW_MORE_BATCHES.next)).toEqual({ shownCount: 17, countToLoad: 0 });
    expect(getNextBatch(17, 20, SHOW_MORE_BATCHES.next)).toEqual({ shownCount: 27, countToLoad: 7 });
  });
});

describe('getRefetchCount', () => {
  it('should refetch the items loaded, at least the first batch', () => {
    expect(getRefetchCount(27, SHOW_MORE_BATCHES.first)).toEqual(27);
    expect(getRefetchCount(2, SHOW_MORE_BATCHES.first)).toEqual(SHOW_MORE_BATCHES.first);
  });
});
