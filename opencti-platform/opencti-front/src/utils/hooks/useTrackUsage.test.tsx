import { beforeEach, describe, expect, it, vi } from 'vitest';
import React, { StrictMode, ReactNode } from 'react';
import { renderHook } from '@testing-library/react';
import useTrackUsage, { useTrackUsageOnMount } from './useTrackUsage';

// Relay's commitMutation is the only side effect of the hook.
const mockCommitMutation = vi.fn();
vi.mock('react-relay', async () => {
  const actual = await vi.importActual('react-relay');
  return {
    ...actual,
    commitMutation: (...args: unknown[]) => mockCommitMutation(...args),
  };
});

// The environment pulls the whole app config in; the hook only passes it through.
vi.mock('../../relay/environment', () => ({ environment: {} }));

const strictWrapper = ({ children }: { children: ReactNode }) => <StrictMode>{children}</StrictMode>;

const commitedEvents = () => mockCommitMutation.mock.calls.map(([, config]) => (config as { variables: { event: string } }).variables.event);

describe('useTrackUsage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should send the event it is given', () => {
    const { result } = renderHook(() => useTrackUsage());
    result.current('INVESTIGATION_HEATMAP_ENABLED');

    expect(mockCommitMutation).toHaveBeenCalledTimes(1);
    expect(commitedEvents()).toEqual(['INVESTIGATION_HEATMAP_ENABLED']);
  });

  it('should send one event per call', () => {
    const { result } = renderHook(() => useTrackUsage());
    result.current('INVESTIGATION_HEATMAP_ENABLED');
    result.current('INVESTIGATION_HEATMAP_ENABLED');

    expect(mockCommitMutation).toHaveBeenCalledTimes(2);
  });

  it('should ignore errors instead of surfacing them', () => {
    const { result } = renderHook(() => useTrackUsage());
    result.current('INVESTIGATION_OPENED');

    const [, config] = mockCommitMutation.mock.calls[0] as [unknown, { onError: (error: Error) => void }];
    // A telemetry failure must never reach the user: onError swallows it.
    expect(() => config.onError(new Error('network down'))).not.toThrow();
  });
});

describe('useTrackUsageOnMount', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should send the event once on mount', () => {
    renderHook(() => useTrackUsageOnMount('INVESTIGATION_MATRIX_VIEWED'));

    expect(commitedEvents()).toEqual(['INVESTIGATION_MATRIX_VIEWED']);
  });

  it('should send the event once under StrictMode, whose effects run twice', () => {
    renderHook(() => useTrackUsageOnMount('INVESTIGATION_MATRIX_VIEWED'), { wrapper: strictWrapper });

    expect(commitedEvents()).toEqual(['INVESTIGATION_MATRIX_VIEWED']);
  });

  it('should not send the event again on a re-render', () => {
    const { rerender } = renderHook(() => useTrackUsageOnMount('INVESTIGATION_OPENED'));
    rerender();
    rerender();

    expect(mockCommitMutation).toHaveBeenCalledTimes(1);
  });

  it('should send the event again after a remount', () => {
    const { unmount } = renderHook(() => useTrackUsageOnMount('INVESTIGATION_OPENED'));
    unmount();
    renderHook(() => useTrackUsageOnMount('INVESTIGATION_OPENED'));

    expect(mockCommitMutation).toHaveBeenCalledTimes(2);
  });
});
