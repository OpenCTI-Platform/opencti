import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { act, fireEvent, render, renderHook, screen } from '@testing-library/react';
import { RelayEnvironmentProvider } from 'react-relay';
import { createMockEnvironment } from 'relay-test-utils';
import type { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import { Menu, MenuContent, MenuTrigger } from '@filigran/design-system';
import DataTableSavedFiltersMenuItems, { type SavedFilterNode, useDataTableSavedFilters } from './DataTableSavedFiltersMenuItems';
import { useDataTableContext } from '../../components/DataTableContext';

vi.mock('../../components/DataTableContext', () => ({ useDataTableContext: vi.fn() }));
vi.mock('../../../i18n', () => ({ useFormatter: () => ({ t_i18n: (message: string) => message }) }));

const savedFilter = (id: string, name: string, filters = '{}') => ({ id, name, filters }) as SavedFilterNode;

describe('DataTableSavedFiltersMenuItems', () => {
  let environment: RelayMockEnvironment;
  const applySavedFilter = vi.fn();
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <RelayEnvironmentProvider environment={environment}>{children}</RelayEnvironmentProvider>
  );

  beforeEach(() => {
    vi.clearAllMocks();
    environment = createMockEnvironment();
    (useDataTableContext as Mock).mockReturnValue({ views: { applySavedFilter }, useDataTablePaginationLocalStorage: { localStorageKey: 'view-reports' } });
  });

  describe('useDataTableSavedFilters', () => {
    it('asks the saved filters of the list, and gives them by name', async () => {
      const { result } = renderHook(() => useDataTableSavedFilters(), { wrapper });
      const operation = environment.mock.getMostRecentOperation();
      expect(JSON.stringify(operation.request.variables)).toContain('view-reports');
      await act(async () => {
        environment.mock.resolve(operation, {
          data: {
            savedFilters: {
              edges: [
                { node: { id: 's2', name: 'Weekly review', filters: '{}' } },
                { node: { id: 's1', name: 'Alice test', filters: '{}' } },
              ],
            },
          },
        });
      });
      expect(result.current.map(({ name }) => name)).toEqual(['Alice test', 'Weekly review']);
    });

    it('has no saved filter when they cannot be loaded', async () => {
      const { result } = renderHook(() => useDataTableSavedFilters(), { wrapper });
      await act(async () => {
        environment.mock.rejectMostRecentOperation(new Error('network'));
      });
      expect(result.current).toEqual([]);
    });

    it('asks nothing when it is not enabled', () => {
      renderHook(() => useDataTableSavedFilters(false), { wrapper });
      expect(environment.mock.getAllOperations()).toHaveLength(0);
    });
  });

  describe('items', () => {
    const renderItems = (savedFilters: SavedFilterNode[]) => render(
      <Menu open>
        <MenuTrigger>open</MenuTrigger>
        <MenuContent><DataTableSavedFiltersMenuItems savedFilters={savedFilters} /></MenuContent>
      </Menu>,
    );

    it('lists the saved filters', () => {
      renderItems([savedFilter('s1', 'Alice test'), savedFilter('s2', 'Weekly review')]);
      expect(screen.getByText('Saved filters')).toBeInTheDocument();
      expect(screen.getAllByRole('menuitem').map((item) => item.textContent)).toEqual(['Alice test', 'Weekly review']);
    });

    it('shows the filters of a saved filter in the list when it is chosen', () => {
      renderItems([savedFilter('s1', 'Alice test', '{"mode":"and","filters":[],"filterGroups":[]}')]);
      fireEvent.click(screen.getByRole('menuitem', { name: 'Alice test' }));
      expect(applySavedFilter).toHaveBeenCalledWith(expect.objectContaining({ id: 's1', name: 'Alice test' }));
    });

    it('shows nothing without saved filters', () => {
      renderItems([]);
      expect(screen.queryByText('Saved filters')).not.toBeInTheDocument();
    });
  });
});
