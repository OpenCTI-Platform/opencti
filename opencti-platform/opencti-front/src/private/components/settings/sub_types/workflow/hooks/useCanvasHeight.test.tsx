import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useCanvasHeight, { CANVAS_BOTTOM_GAP, CANVAS_MIN_HEIGHT } from './useCanvasHeight';

const elementAt = (top: number) => ({ getBoundingClientRect: () => ({ top }) }) as unknown as HTMLDivElement;
const low = elementAt(900);
const canvas = elementAt(200); // a stable element, like the mounted canvas: a new one each render would re-run the effect

describe('useCanvasHeight', () => {
  let observerCallback: () => void = () => {};
  const observe = vi.fn();
  const disconnect = vi.fn();

  beforeEach(() => {
    vi.stubGlobal('innerHeight', 1000);
    vi.stubGlobal('ResizeObserver', class {
      constructor(callback: () => void) {
        observerCallback = callback;
      }

      observe = observe;
      disconnect = disconnect;
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it('is null until the canvas element exists', () => {
    const { result } = renderHook(() => useCanvasHeight(null));
    expect(result.current).toBeNull();
    expect(observe).not.toHaveBeenCalled();
  });

  it('fills the window from where the canvas really starts', () => {
    const { result } = renderHook(() => useCanvasHeight(canvas));
    expect(result.current).toBe(1000 - 200 - CANVAS_BOTTOM_GAP);
  });

  it('does not depend on how far the page is scrolled', () => {
    vi.stubGlobal('scrollY', 300);
    const { result } = renderHook(() => useCanvasHeight(elementAt(100))); // viewport top 100 = page top 400
    expect(result.current).toBe(1000 - 400 - CANVAS_BOTTOM_GAP);
  });

  it('never goes under the minimum height', () => {
    const { result } = renderHook(() => useCanvasHeight(low));
    expect(result.current).toBe(CANVAS_MIN_HEIGHT);
  });

  it('measures again on window resize and when the page body changes size', () => {
    const { result } = renderHook(() => useCanvasHeight(canvas));
    vi.stubGlobal('innerHeight', 800);
    act(() => {
      window.dispatchEvent(new Event('resize'));
    });
    expect(result.current).toBe(800 - 200 - CANVAS_BOTTOM_GAP);
    vi.stubGlobal('innerHeight', 700);
    act(() => observerCallback());
    expect(result.current).toBe(700 - 200 - CANVAS_BOTTOM_GAP);
  });

  it('stops listening and observing on unmount', () => {
    const removeListener = vi.spyOn(window, 'removeEventListener');
    disconnect.mockClear(); // earlier tests' hooks are only unmounted by the automatic cleanup, after afterEach
    const { unmount } = renderHook(() => useCanvasHeight(canvas));
    expect(observe).toHaveBeenCalledWith(document.body);
    unmount();
    expect(removeListener).toHaveBeenCalledWith('resize', expect.any(Function));
    expect(disconnect).toHaveBeenCalledTimes(1);
  });
});
