import { afterEach, describe, expect, it } from 'vitest';
import { renderHook } from '@testing-library/react';
import { OrderMode } from '../../components/list_lines';
import useLocalStorage, { localStorageToPaginationOptions } from './useLocalStorage';
import type { LocalStorage } from './useLocalStorageModel';

describe('localStorageToPaginationOptions', () => {
  it('should not set orderBy/orderMode when sortBy is undefined', () => {
    const result = localStorageToPaginationOptions({
      orderAsc: false,
      sortBy: undefined,
    });
    expect(result.orderBy).toBeUndefined();
    expect(result.orderMode).toBeUndefined();
  });

  it('should set orderBy and orderMode desc when sortBy is defined and orderAsc is false', () => {
    const result = localStorageToPaginationOptions({
      sortBy: 'name',
      orderAsc: false,
    });
    expect(result.orderBy).toBe('name');
    expect(result.orderMode).toBe(OrderMode.desc);
  });

  it('should set orderBy and orderMode asc when sortBy is defined and orderAsc is true', () => {
    const result = localStorageToPaginationOptions({
      sortBy: 'name',
      orderAsc: true,
    });
    expect(result.orderBy).toBe('name');
    expect(result.orderMode).toBe(OrderMode.asc);
  });
});

describe('useLocalStorage: the view of a list (dtview)', () => {
  const KEY = 'list-test';

  afterEach(() => {
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
  });

  it('does not bring back the view kept from the last visit, nor put it in the url', () => {
    window.localStorage.setItem(KEY, JSON.stringify({ sortBy: 'name', dtview: 'view-a' }));
    const { result } = renderHook(() => useLocalStorage<LocalStorage>(KEY, { sortBy: 'created_at' }));
    expect(result.current[0].dtview).toBeUndefined();
    expect(result.current[0].sortBy).toEqual('name');
    expect(new URLSearchParams(window.location.search).get('dtview')).toBeNull();
  });

  it('keeps the view of the url, which a link or a reload of the page gives', () => {
    window.localStorage.setItem(KEY, JSON.stringify({ dtview: 'view-a' }));
    window.history.replaceState(null, '', '/?dtview=view-b');
    const { result } = renderHook(() => useLocalStorage<LocalStorage>(KEY, { sortBy: 'created_at' }));
    expect(result.current[0].dtview).toEqual('view-b');
    expect(new URLSearchParams(window.location.search).get('dtview')).toEqual('view-b');
  });
});
