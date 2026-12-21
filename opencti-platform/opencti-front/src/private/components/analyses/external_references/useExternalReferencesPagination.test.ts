import { describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import useExternalReferencesPagination from './useExternalReferencesPagination';

const relayPagination = () => ({
  hasNext: true,
  isLoadingNext: false,
  loadNext: vi.fn(),
  refetch: vi.fn(),
});

describe('Hook: useExternalReferencesPagination', () => {
  it('should refetch the first batch with the term when searching', () => {
    const relay = relayPagination();
    const { result } = renderHook(() => useExternalReferencesPagination(relay));
    act(() => result.current.onSearch('phishing'));
    expect(relay.refetch).toHaveBeenCalledWith({ count: 7, search: 'phishing' }, { fetchPolicy: 'store-and-network' });
  });

  it('should refetch without search when the term is cleared', () => {
    const relay = relayPagination();
    const { result } = renderHook(() => useExternalReferencesPagination(relay));
    act(() => result.current.onSearch('phishing'));
    act(() => result.current.onSearch(''));
    expect(relay.refetch).toHaveBeenLastCalledWith({ count: 7, search: null }, { fetchPolicy: 'store-and-network' });
  });

  it('should keep the term in the later refetches of the loaded references (polling, upload)', () => {
    const relay = relayPagination();
    const { result } = renderHook(() => useExternalReferencesPagination(relay));
    act(() => result.current.onSearch('phishing'));
    relay.refetch.mockClear();
    act(() => result.current.pagination.refetch(17));
    expect(relay.refetch).toHaveBeenCalledWith({ count: 17, search: 'phishing' }, { fetchPolicy: 'store-and-network' });
  });

  it('should refetch without search before any search', () => {
    const relay = relayPagination();
    const { result } = renderHook(() => useExternalReferencesPagination(relay));
    act(() => result.current.pagination.refetch(7));
    expect(relay.refetch).toHaveBeenCalledWith({ count: 7, search: null }, { fetchPolicy: 'store-and-network' });
  });

  it('should load the next references with the pagination of the connection', () => {
    const relay = relayPagination();
    const { result } = renderHook(() => useExternalReferencesPagination(relay));
    result.current.pagination.loadNext(10);
    expect(relay.loadNext).toHaveBeenCalledWith(10);
  });
});
