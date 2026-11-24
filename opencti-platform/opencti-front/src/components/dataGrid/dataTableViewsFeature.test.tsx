import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { renderHook } from '@testing-library/react';
import useHelper from '../../utils/hooks/useHelper';
import useAuth, { UserContext } from '../../utils/hooks/useAuth';
import useApiMutation from '../../utils/hooks/useApiMutation';
import useEntityListColumns from './useEntityListColumns';
import useListColumnsPreference from './useListColumnsPreference';
import type { DataTableProps } from './dataTableTypes';

vi.mock('../../utils/hooks/useHelper', () => ({ default: vi.fn() }));
vi.mock('../../utils/hooks/useApiMutation', () => ({ default: vi.fn() }));
vi.mock('../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../utils/hooks/useAuth')>()),
  default: vi.fn(),
}));

const enableFeature = (enabled: boolean) => {
  (useHelper as Mock).mockReturnValue({ isFeatureEnable: (flag: string) => enabled && flag === 'DATATABLE_VIEWS' });
};

describe('DATATABLE_VIEWS feature on the columns of the lists', () => {
  const commit = vi.fn();
  const savedColumns = JSON.stringify({ 'view-reports': [{ id: 'name', visible: true, percentWidth: 30 }] });
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <UserContext.Provider value={{ me: { id: 'user-id', list_columns: savedColumns } } as never}>{children}</UserContext.Provider>
  );

  beforeEach(() => {
    vi.resetAllMocks();
    (useApiMutation as Mock).mockReturnValue([commit]);
    (useAuth as Mock).mockReturnValue({
      schema: {
        filterKeysSchema: new Map([['Report', new Map([
          ['objectAssignee', { filterKey: 'objectAssignee', type: 'id', multiple: true, label: 'Assignees' }],
          ['x_opencti_cf_score', { filterKey: 'x_opencti_cf_score', type: 'integer', multiple: false, label: 'Score' }],
        ])]]),
      },
    });
  });

  describe('useEntityListColumns', () => {
    const defaultColumns: DataTableProps['dataColumns'] = { name: { percentWidth: 25, isSortable: true } };

    it('offers the attributes of the entity type, custom fields included, when the feature is enabled', () => {
      enableFeature(true);
      const { result } = renderHook(() => useEntityListColumns('Report', defaultColumns, ['name']));
      expect(Object.keys(result.current.availableColumns ?? {})).toEqual(['objectAssignee', 'x_opencti_cf_score']);
    });

    it('only keeps the default columns of the list when the feature is disabled', () => {
      enableFeature(false);
      const { result } = renderHook(() => useEntityListColumns('Report', defaultColumns, ['name']));
      expect(result.current.dataColumns).toBe(defaultColumns);
      expect(result.current.availableColumns).toBeUndefined();
    });
  });

  describe('useListColumnsPreference', () => {
    it('reads the columns saved in the profile when the feature is enabled', () => {
      enableFeature(true);
      const { result } = renderHook(() => useListColumnsPreference('view-reports', true), { wrapper });
      expect(result.current.isEnabled).toBe(true);
      expect(result.current.savedConfig).toEqual([{ id: 'name', visible: true, percentWidth: 30 }]);
    });

    it('neither reads nor saves the profile when the feature is disabled', () => {
      enableFeature(false);
      const { result } = renderHook(() => useListColumnsPreference('view-reports', true), { wrapper });
      expect(result.current.isEnabled).toBe(false);
      expect(result.current.savedConfig).toBeUndefined();
      result.current.saveConfig([{ id: 'name', visible: false, percentWidth: 30 }]);
      expect(commit).not.toHaveBeenCalled();
    });
  });
});
