import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useShowMore, { ShowMorePagination } from './useShowMore';

const BATCHES = { first: 7, next: 10 };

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
    const { result } = renderHook(() => useShowMore({ batches: BATCHES, pagination: fakePagination(), loadedCount: 7, globalCount: 20 }));
    expect(result.current.visibleCount).toBe(7);
    expect(result.current.hiddenCount).toBe(13);
    expect(result.current.expanded).toBe(false);
  });

  it('should load the 10 missing items on toggle', () => {
    const pagination = fakePagination();
    const { result } = renderHook(() => useShowMore({ batches: BATCHES, pagination, loadedCount: 7, globalCount: 20 }));
    act(() => result.current.toggle());
    expect(pagination.loadNext).toHaveBeenCalledWith(10);
  });

  it('should not load while a load is running', () => {
    const pagination = fakePagination(true);
    const { result } = renderHook(() => useShowMore({ batches: BATCHES, pagination, loadedCount: 7, globalCount: 20 }));
    act(() => result.current.toggle());
    expect(pagination.loadNext).not.toHaveBeenCalled();
  });

  it('should fold back to 7 without refetching once expanded', () => {
    const pagination = fakePagination();
    const { result, rerender } = renderHook(
      ({ loadedCount }) => useShowMore({ batches: BATCHES, pagination, loadedCount, globalCount: 20 }),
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

  it('should refetch the loaded items when polling', () => {
    vi.useFakeTimers();
    const pagination = fakePagination();
    const { rerender, unmount } = renderHook(
      ({ loadedCount }) => useShowMore({ batches: BATCHES, pagination, loadedCount, globalCount: 20, pollInterval: 5000 }),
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
    renderHook(() => useShowMore({ batches: BATCHES, pagination, loadedCount: 7, globalCount: 20, pollInterval: 5000 }));
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(pagination.refetch).not.toHaveBeenCalled();
  });

  it('should not poll without interval', () => {
    vi.useFakeTimers();
    const pagination = fakePagination();
    renderHook(() => useShowMore({ batches: BATCHES, pagination, loadedCount: 7, globalCount: 20 }));
    act(() => {
      vi.advanceTimersByTime(60000);
    });
    expect(pagination.refetch).not.toHaveBeenCalled();
  });
});
