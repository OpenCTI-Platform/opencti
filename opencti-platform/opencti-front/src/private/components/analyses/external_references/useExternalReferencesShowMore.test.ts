import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useExternalReferencesShowMore, { ShowMoreRelay } from './useExternalReferencesShowMore';

const fakeRelay = (isLoading = false): ShowMoreRelay => ({
  isLoading: vi.fn(() => isLoading),
  hasMore: vi.fn(() => true),
  loadMore: vi.fn(() => null),
  refetchConnection: vi.fn(() => null),
});

describe('useExternalReferencesShowMore', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('should display the first 7 of 20 and count 13 hidden', () => {
    const { result } = renderHook(() => useExternalReferencesShowMore({ relay: fakeRelay(), loadedCount: 7, globalCount: 20 }));
    expect(result.current.visibleCount).toBe(7);
    expect(result.current.hiddenCount).toBe(13);
    expect(result.current.expanded).toBe(false);
  });

  it('should load the 10 missing references on toggle', () => {
    const relay = fakeRelay();
    const { result } = renderHook(() => useExternalReferencesShowMore({ relay, loadedCount: 7, globalCount: 20 }));
    act(() => result.current.toggle());
    expect(relay.loadMore).toHaveBeenCalledWith(10);
  });

  it('should not load while a load is running', () => {
    const relay = fakeRelay(true);
    const { result } = renderHook(() => useExternalReferencesShowMore({ relay, loadedCount: 7, globalCount: 20 }));
    act(() => result.current.toggle());
    expect(relay.loadMore).not.toHaveBeenCalled();
  });

  it('should fold back to 7 without refetching once expanded', () => {
    const relay = fakeRelay();
    const { result, rerender } = renderHook(
      ({ loadedCount }) => useExternalReferencesShowMore({ relay, loadedCount, globalCount: 20 }),
      { initialProps: { loadedCount: 7 } },
    );
    // Show more twice: 17 then 20 references loaded
    act(() => result.current.toggle());
    rerender({ loadedCount: 17 });
    act(() => result.current.toggle());
    rerender({ loadedCount: 20 });
    expect(result.current.expanded).toBe(true);
    expect(result.current.visibleCount).toBe(20);
    vi.mocked(relay.loadMore).mockClear();
    act(() => result.current.toggle());
    expect(result.current.visibleCount).toBe(7);
    expect(result.current.expanded).toBe(false);
    expect(relay.loadMore).not.toHaveBeenCalled();
  });

  it('should refetch the loaded references when polling', () => {
    vi.useFakeTimers();
    const relay = fakeRelay();
    const { rerender, unmount } = renderHook(
      ({ loadedCount }) => useExternalReferencesShowMore({ relay, loadedCount, globalCount: 20, pollInterval: 5000 }),
      { initialProps: { loadedCount: 7 } },
    );
    rerender({ loadedCount: 17 });
    act(() => {
      vi.advanceTimersByTime(5000);
    });
    expect(relay.refetchConnection).toHaveBeenCalledTimes(1);
    expect(relay.refetchConnection).toHaveBeenCalledWith(17);
    unmount();
    act(() => {
      vi.advanceTimersByTime(10000);
    });
    expect(relay.refetchConnection).toHaveBeenCalledTimes(1);
  });

  it('should not poll without interval', () => {
    vi.useFakeTimers();
    const relay = fakeRelay();
    renderHook(() => useExternalReferencesShowMore({ relay, loadedCount: 7, globalCount: 20 }));
    act(() => {
      vi.advanceTimersByTime(60000);
    });
    expect(relay.refetchConnection).not.toHaveBeenCalled();
  });
});
