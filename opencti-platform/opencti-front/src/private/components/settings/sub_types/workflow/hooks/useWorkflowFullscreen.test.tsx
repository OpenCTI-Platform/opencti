import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useWorkflowFullscreen, { fitViewOptions } from './useWorkflowFullscreen';

const mockFitView = vi.fn();
// A new fitView each render, like ReactFlow's once its zoom is ready: it must not count as a toggle
vi.mock('reactflow', () => ({ useReactFlow: () => ({ fitView: (...args: unknown[]) => mockFitView(...args) }) }));
vi.mock('@mui/material/styles', () => ({ useTheme: () => ({ palette: { background: { default: '#000' } } }) }));
vi.mock('../../../../../../components/graph/utils/useGraphFullscreen', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../../../components/graph/utils/useGraphFullscreen')>();
  return {
    ...actual,
    default: (_ref: unknown, isFullscreen: boolean, set: (value: boolean) => void) => ({
      toggle: () => set(!isFullscreen),
      exit: () => set(false),
    }),
  };
});

describe('useWorkflowFullscreen: refit once the container is resized', () => {
  let resizeCallback: () => void = () => {};
  const frames: FrameRequestCallback[] = [];
  const runFrame = () => {
    const next = frames.shift();
    act(() => next?.(0));
  };

  beforeEach(() => {
    vi.stubGlobal('ResizeObserver', class {
      constructor(callback: () => void) {
        resizeCallback = callback;
      }

      observe = vi.fn();
      disconnect = vi.fn();
    });
    vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => frames.push(callback));
    vi.stubGlobal('cancelAnimationFrame', () => {});
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    mockFitView.mockClear();
    frames.length = 0;
  });

  const setup = () => renderHook(() => useWorkflowFullscreen({ current: document.createElement('div') }, true));

  it('fits again, two frames after the container resized, following a toggle', () => {
    const { result } = setup();
    act(() => result.current.toggle());
    runFrame(); // first refit, straight after the toggle
    expect(mockFitView).toHaveBeenCalledTimes(1);

    act(() => resizeCallback());
    runFrame();
    expect(mockFitView).toHaveBeenCalledTimes(1); // one frame is not enough: the canvas has not measured itself yet
    runFrame();
    expect(mockFitView).toHaveBeenCalledTimes(2);
    expect(mockFitView).toHaveBeenLastCalledWith(fitViewOptions);
  });

  it('does nothing when the container resizes without a toggle pending', () => {
    const { rerender } = setup();
    rerender(); // fitView changes identity, nothing was toggled
    while (frames.length) runFrame();
    act(() => resizeCallback());
    while (frames.length) runFrame();
    expect(mockFitView).not.toHaveBeenCalled();
  });

  it('refits only once for one toggle, however many resizes follow', () => {
    const { result } = setup();
    act(() => result.current.toggle());
    runFrame();
    mockFitView.mockClear();
    act(() => resizeCallback());
    act(() => resizeCallback());
    while (frames.length) runFrame();
    expect(mockFitView).toHaveBeenCalledTimes(1);
  });
});
