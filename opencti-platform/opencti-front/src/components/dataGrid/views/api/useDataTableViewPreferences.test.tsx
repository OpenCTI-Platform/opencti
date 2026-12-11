import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { UserContext } from '../../../../utils/hooks/useAuth';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useDataTableViewPreferences from './useDataTableViewPreferences';

vi.mock('../../../../utils/hooks/useApiMutation', () => ({ default: vi.fn() }));

describe('useDataTableViewPreferences', () => {
  const commit = vi.fn();
  const saved = JSON.stringify({ 'view-reports': { default: 'v1', pinned: ['default', 'v1'] }, 'view-malwares': { pinned: ['default'] } });
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <UserContext.Provider value={{ me: { id: 'user-id', datatable_view_preferences: saved } } as never}>{children}</UserContext.Provider>
  );

  beforeEach(() => {
    vi.resetAllMocks();
    (useApiMutation as Mock).mockReturnValue([commit]);
  });

  it('should read the preferences of the list from the profile', () => {
    const { result } = renderHook(() => useDataTableViewPreferences('view-reports'), { wrapper });
    expect(result.current.preferences).toEqual({ default: 'v1', pinned: ['default', 'v1'] });
    expect(renderHook(() => useDataTableViewPreferences('view-intrusion-sets'), { wrapper }).result.current.preferences).toBeUndefined();
  });

  it('should save the preferences of the list without touching the ones of the other lists', () => {
    const { result } = renderHook(() => useDataTableViewPreferences('view-reports'), { wrapper });
    act(() => result.current.savePreferences({ pinned: ['default'] }));
    const [{ variables }] = commit.mock.calls[0];
    expect(variables.input).toEqual([{
      key: 'datatable_view_preferences',
      value: [JSON.stringify({ 'view-reports': { pinned: ['default'] }, 'view-malwares': { pinned: ['default'] } })],
    }]);
  });

  it('should start a change from the last one sent while the profile is not refreshed yet', () => {
    const { result } = renderHook(() => useDataTableViewPreferences('view-reports'), { wrapper });
    act(() => result.current.savePreferences({ default: 'v2', pinned: ['default', 'v2'] }));
    act(() => result.current.savePreferences({ default: 'v2', pinned: ['default', 'v2', 'v3'] }));
    const [{ variables }] = commit.mock.calls[1];
    expect(JSON.parse(variables.input[0].value[0])['view-malwares']).toEqual({ pinned: ['default'] });
    expect(JSON.parse(variables.input[0].value[0])['view-reports'].pinned).toEqual(['default', 'v2', 'v3']);
  });

  it('should show a change at once, without waiting for the profile to be refreshed', () => {
    const { result } = renderHook(() => useDataTableViewPreferences('view-reports'), { wrapper });
    act(() => result.current.savePreferences({ default: 'v2', pinned: ['default', 'v1', 'v2'] }));
    expect(result.current.preferences).toEqual({ default: 'v2', pinned: ['default', 'v1', 'v2'] });
  });
});
