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

  // A reachable previous URL must not be reported while the new one is still being checked
  it.each([
    { label: 'another url', urls: ['https://hub.filigran.io/health', 'https://hub.example.com/health'] },
    { label: 'the same url after clearing it', urls: ['https://hub.filigran.io/health', null, 'https://hub.filigran.io/health'] },
  ])('reports a pending check, not the previous result, when the url changes to $label', async ({ urls }) => {
    const [firstUrl, ...nextUrls] = urls;
    const lastUrl = nextUrls[nextUrls.length - 1];
    let resolvePending: (response: Response) => void = () => {};
    fetchMock
      .mockResolvedValueOnce(new Response())
      .mockReturnValueOnce(new Promise<Response>((resolve) => {
        resolvePending = resolve;
      }));
    const { result, rerender } = renderHook(({ url }) => useNetworkCheck(url), {
      initialProps: { url: firstUrl as string | null },
    });
    await waitFor(() => expect(result.current).toEqual({ isReachable: true, isLoading: false }));

    nextUrls.forEach((url) => rerender({ url }));
    expect(result.current).toEqual({ isReachable: null, isLoading: true });
    expect(fetchMock).toHaveBeenLastCalledWith(lastUrl, expect.objectContaining({ method: 'HEAD' }));

    resolvePending(new Response());
    await waitFor(() => expect(result.current).toEqual({ isReachable: true, isLoading: false }));
  });
});
