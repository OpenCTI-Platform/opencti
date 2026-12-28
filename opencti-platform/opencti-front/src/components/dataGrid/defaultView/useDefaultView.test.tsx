import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { RelayEnvironmentProvider } from 'react-relay';
import { createMockEnvironment } from 'relay-test-utils';
import type { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import { UserContext } from '../../../utils/hooks/useAuth';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import useDefaultView from './useDefaultView';

vi.mock('../../../utils/hooks/useApiMutation', () => ({ default: vi.fn() }));
vi.mock('../../i18n', () => ({
  useFormatter: () => ({
    t_i18n: (message: string, options?: { values?: Record<string, string> }) => Object.entries(options?.values ?? {})
      .reduce((text, [key, value]) => text.replace(`{${key}}`, value), message),
  }),
}));

const columns = [{ id: 'name', visible: true, percentWidth: 30 }, { id: 'first_seen', visible: true, percentWidth: 12 }];
const sort = { sortBy: 'first_seen', orderAsc: false };
const savedView = { id: 'v1', columns: JSON.stringify(columns), order_by: 'first_seen', order_mode: 'desc' };

describe('useDefaultView', () => {
  let environment: RelayMockEnvironment;
  const commits: Record<string, Mock> = {};
  let preferences: string | undefined;

  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <RelayEnvironmentProvider environment={environment}>
      <UserContext.Provider value={{ me: { id: 'user-id', datatable_view_preferences: preferences } } as never}>
        {children}
      </UserContext.Provider>
    </RelayEnvironmentProvider>
  );
  const render = (enabled = true) => renderHook(() => useDefaultView('view-malwares', { label: 'Malwares', enabled }), { wrapper });
  const loadView = async (view: unknown = savedView) => {
    await act(async () => {
      environment.mock.resolveMostRecentOperation({ data: { dataTableView: view } });
    });
  };

  beforeEach(() => {
    vi.resetAllMocks();
    environment = createMockEnvironment();
    preferences = undefined;
    ['Add', 'Patch', 'Delete', 'Preferences'].forEach((name) => {
      commits[name] = vi.fn();
    });
    // One mutation per call of the hook, found by the name of its operation
    (useApiMutation as Mock).mockImplementation((query: { params: { name: string } }) => {
      const name = Object.keys(commits).find((key) => query.params.name === `useDefaultView${key}Mutation`);
      return [commits[name as string]];
    });
  });

  it('has no columns and does not wait when the list has no view', () => {
    const { result } = render();
    expect(result.current.isLoading).toBe(false);
    expect(result.current.columns).toBeUndefined();
    expect(environment.mock.getAllOperations()).toHaveLength(0);
  });

  it('loads the view the profile points to, and gives its columns and sort', async () => {
    preferences = JSON.stringify({ 'view-malwares': { default: 'v1' }, 'view-reports': { default: 'v9' } });
    const { result } = render();
    expect(result.current.isLoading).toBe(true);
    expect(environment.mock.getMostRecentOperation().request.variables).toEqual({ id: 'v1' });
    await loadView();
    expect(result.current.isLoading).toBe(false);
    expect(result.current.columns).toEqual(columns);
    expect(result.current.sort).toEqual({ sortBy: 'first_seen', orderAsc: false });
  });

  it('shows the default columns when the view cannot be found any more', async () => {
    preferences = JSON.stringify({ 'view-malwares': { default: 'gone' } });
    const { result } = render();
    await loadView(null);
    expect(result.current.isLoading).toBe(false);
    expect(result.current.columns).toBeUndefined();
  });

  it('asks nothing when it is disabled', () => {
    preferences = JSON.stringify({ 'view-malwares': { default: 'v1' } });
    const { result } = render(false);
    expect(result.current.isLoading).toBe(false);
    expect(environment.mock.getAllOperations()).toHaveLength(0);
  });

  describe('save', () => {
    it('creates the view named after the list, then records it once in the preferences of the user', () => {
      preferences = JSON.stringify({ 'view-reports': { default: 'v9' } });
      const { result } = render();
      act(() => result.current.save(columns, sort));
      expect(commits.Add).toHaveBeenCalledTimes(1);
      const { variables, onCompleted } = commits.Add.mock.calls[0][0];
      expect(variables.input).toEqual({ name: 'My Malwares view', scope: 'view-malwares', columns: JSON.stringify(columns), order_by: 'first_seen', order_mode: 'desc' });
      expect(commits.Preferences).not.toHaveBeenCalled();

      act(() => onCompleted({ dataTableViewAdd: { ...savedView, id: 'new-view' } }));
      expect(commits.Preferences).toHaveBeenCalledTimes(1);
      expect(commits.Preferences.mock.calls[0][0].variables.input).toEqual([{
        key: 'datatable_view_preferences',
        value: [JSON.stringify({ 'view-reports': { default: 'v9' }, 'view-malwares': { default: 'new-view' } })],
      }]);
      expect(result.current.columns).toEqual(columns);
    });

    it('does not keep the sort by relevance of a search: the view keeps the sort it had', async () => {
      preferences = JSON.stringify({ 'view-malwares': { default: 'v1' } });
      const { result } = render();
      await loadView();
      const reordered = [columns[1], columns[0]];
      act(() => result.current.save(reordered, { sortBy: '_score', orderAsc: false }));
      expect(commits.Patch).toHaveBeenCalledTimes(1);
      expect(commits.Patch.mock.calls[0][0].variables.input).toEqual([
        { key: 'columns', value: [JSON.stringify(reordered)] },
        { key: 'order_by', value: ['first_seen'] },
        { key: 'order_mode', value: ['desc'] },
      ]);
    });

    it('creates a view without sort when the list was sorted by relevance', () => {
      const { result } = render();
      act(() => result.current.save(columns, { sortBy: '_score', orderAsc: false }));
      expect(commits.Add.mock.calls[0][0].variables.input).toEqual({ name: 'My Malwares view', scope: 'view-malwares', columns: JSON.stringify(columns) });
    });

    it('patches the view afterwards, and sends nothing when nothing changed', async () => {
      preferences = JSON.stringify({ 'view-malwares': { default: 'v1' } });
      const { result } = render();
      await loadView();
      act(() => result.current.save(columns, sort));
      expect(commits.Patch).not.toHaveBeenCalled();
      expect(commits.Add).not.toHaveBeenCalled();

      const reordered = [columns[1], columns[0]];
      act(() => result.current.save(reordered, { sortBy: 'name', orderAsc: true }));
      expect(commits.Patch).toHaveBeenCalledTimes(1);
      expect(commits.Patch.mock.calls[0][0].variables).toEqual({
        id: 'v1',
        input: [
          { key: 'columns', value: [JSON.stringify(reordered)] },
          { key: 'order_by', value: ['name'] },
          { key: 'order_mode', value: ['asc'] },
        ],
      });
      // The preference already points to the view: it is not written again
      expect(commits.Preferences).not.toHaveBeenCalled();
    });

    it('clears the sort of the view when the list has none', async () => {
      preferences = JSON.stringify({ 'view-malwares': { default: 'v1' } });
      const { result } = render();
      await loadView();
      act(() => result.current.save(columns, {}));
      expect(commits.Patch.mock.calls[0][0].variables.input).toEqual([
        { key: 'columns', value: [JSON.stringify(columns)] },
        { key: 'order_by', value: [] },
        { key: 'order_mode', value: [] },
      ]);
    });

    it('does not create two views when it is asked again while the first one is created, and saves the last change after', () => {
      const { result } = render();
      act(() => result.current.save(columns, sort));
      act(() => result.current.save([columns[0]], sort));
      expect(commits.Add).toHaveBeenCalledTimes(1);
      act(() => commits.Add.mock.calls[0][0].onCompleted({ dataTableViewAdd: { ...savedView, id: 'new-view' } }));
      expect(commits.Patch).toHaveBeenCalledTimes(1);
      expect(commits.Patch.mock.calls[0][0].variables.id).toBe('new-view');
    });

    it('links the view again in the preferences at the next save when the first write failed', () => {
      const { result } = render();
      act(() => result.current.save(columns, sort));
      act(() => commits.Add.mock.calls[0][0].onCompleted({ dataTableViewAdd: { ...savedView, id: 'new-view' } }));
      expect(commits.Preferences).toHaveBeenCalledTimes(1);
      act(() => commits.Preferences.mock.calls[0][0].onError());
      act(() => result.current.save([columns[0]], sort));
      expect(commits.Preferences).toHaveBeenCalledTimes(2);
      expect(commits.Patch).toHaveBeenCalledTimes(1);
    });

    it('can create the view again after a creation that failed', () => {
      const { result } = render();
      act(() => result.current.save(columns, sort));
      act(() => commits.Add.mock.calls[0][0].onError());
      act(() => result.current.save(columns, sort));
      expect(commits.Add).toHaveBeenCalledTimes(2);
    });
  });

  describe('reset', () => {
    it('deletes the view and clears the preference of the list only', async () => {
      preferences = JSON.stringify({ 'view-malwares': { default: 'v1' }, 'view-reports': { default: 'v9' } });
      const { result } = render();
      await loadView();
      act(() => result.current.reset());
      expect(commits.Delete.mock.calls[0][0].variables).toEqual({ id: 'v1' });
      expect(commits.Preferences).not.toHaveBeenCalled();

      act(() => commits.Delete.mock.calls[0][0].onCompleted());
      expect(commits.Preferences.mock.calls[0][0].variables.input[0].value).toEqual([JSON.stringify({ 'view-reports': { default: 'v9' } })]);
      expect(result.current.columns).toBeUndefined();
    });

    it('deletes the view that is being created, and keeps no preference of it', () => {
      const { result } = render();
      act(() => result.current.save(columns, sort));
      act(() => result.current.reset());
      expect(commits.Delete).not.toHaveBeenCalled();
      act(() => commits.Add.mock.calls[0][0].onCompleted({ dataTableViewAdd: { ...savedView, id: 'new-view' } }));
      expect(commits.Delete.mock.calls[0][0].variables).toEqual({ id: 'new-view' });
      expect(commits.Preferences).not.toHaveBeenCalled();
      expect(commits.Patch).not.toHaveBeenCalled();
    });

    it('does nothing when the list has no view', () => {
      const { result } = render();
      act(() => result.current.reset());
      expect(commits.Delete).not.toHaveBeenCalled();
      expect(commits.Preferences).not.toHaveBeenCalled();
    });
  });
});
