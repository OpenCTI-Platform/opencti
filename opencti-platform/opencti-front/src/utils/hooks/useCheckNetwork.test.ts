import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';
import useNetworkCheck from './useCheckNetwork';

describe('useNetworkCheck', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    fetchMock.mockReset();
    vi.unstubAllGlobals();
  });

  it.each([null, undefined, ''])('sends no request and reports unreachable when the url is %j', (url) => {
    const { result } = renderHook(() => useNetworkCheck(url));
    expect(fetchMock).not.toHaveBeenCalled();
    expect(result.current).toEqual({ isReachable: false, isLoading: false });
  });

  it('reports reachable when the request succeeds', async () => {
    fetchMock.mockResolvedValue(new Response());
    const { result } = renderHook(() => useNetworkCheck('https://hub.filigran.io/health'));
    expect(result.current.isLoading).toBe(true);
    await waitFor(() => expect(result.current).toEqual({ isReachable: true, isLoading: false }));
    expect(fetchMock).toHaveBeenCalledWith('https://hub.filigran.io/health', expect.objectContaining({ method: 'HEAD' }));
  });

  it('reports unreachable when the request fails', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    const { result } = renderHook(() => useNetworkCheck('https://hub.filigran.io/health'));
    await waitFor(() => expect(result.current).toEqual({ isReachable: false, isLoading: false }));
  });

  it('starts checking when the url goes from empty to set', async () => {
    fetchMock.mockResolvedValue(new Response());
    const { result, rerender } = renderHook(({ url }) => useNetworkCheck(url), {
      initialProps: { url: null as string | null },
    });
    expect(fetchMock).not.toHaveBeenCalled();
    rerender({ url: 'https://hub.filigran.io/health' });
    await waitFor(() => expect(result.current).toEqual({ isReachable: true, isLoading: false }));
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
