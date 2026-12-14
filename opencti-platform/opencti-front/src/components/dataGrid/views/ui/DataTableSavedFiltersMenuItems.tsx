import React, { useEffect, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { MenuLabel, MenuItem } from '@filigran/design-system';
import { useFormatter } from '../../../i18n';
import getSavedFilterScopeFilter from '../../../saved_filters/getSavedFilterScopeFilter';
import { useDataTableContext } from '../../components/DataTableContext';
import type {
  DataTableSavedFiltersMenuItemsQuery,
  DataTableSavedFiltersMenuItemsQuery$data,
  DataTableSavedFiltersMenuItemsQuery$variables,
} from './__generated__/DataTableSavedFiltersMenuItemsQuery.graphql';

const savedFiltersQuery = graphql`
  query DataTableSavedFiltersMenuItemsQuery($filters: FilterGroup) {
    savedFilters(first: 100, filters: $filters) {
      edges {
        node {
          id
          name
          filters
        }
      }
    }
  }
`;

export type SavedFilterNode = NonNullable<NonNullable<NonNullable<DataTableSavedFiltersMenuItemsQuery$data['savedFilters']>['edges']>[number]>['node'];

/**
 * The saved filters of the list, by name. They are loaded with the views of the list, to know whether the menu of all the views has
 * something to show: they are no longer picked in the toolbar of a list that has views.
 */
export const useDataTableSavedFilters = (enabled = true) => {
  const environment = useRelayEnvironment();
  const { useDataTablePaginationLocalStorage: { localStorageKey } } = useDataTableContext();
  const [savedFilters, setSavedFilters] = useState<SavedFilterNode[]>([]);

  useEffect(() => {
    if (!enabled) return undefined;
    const variables = { filters: getSavedFilterScopeFilter(localStorageKey) } as unknown as DataTableSavedFiltersMenuItemsQuery$variables;
    const subscription = fetchQuery<DataTableSavedFiltersMenuItemsQuery>(environment, savedFiltersQuery, variables, { fetchPolicy: 'network-only' })
      .subscribe({
        next: (data) => setSavedFilters((data.savedFilters?.edges ?? []).map(({ node }) => node).sort((a, b) => a.name.localeCompare(b.name))),
        // Without the saved filters, the menu has the views only
        error: () => setSavedFilters([]),
      });
    return () => subscription.unsubscribe();
  }, [environment, localStorageKey, enabled]);

  return savedFilters;
};

/**
 * The saved filters of the list, in the menu of the views. Opening one shows its filters as changes not saved of the open view,
 * to keep in a view with the name of the saved filter.
 */
const DataTableSavedFiltersMenuItems = ({ savedFilters }: { savedFilters: SavedFilterNode[] }) => {
  const { t_i18n } = useFormatter();
  const { views } = useDataTableContext();
  if (!views || savedFilters.length === 0) return null;
  return (
    <>
      <MenuLabel>{t_i18n('Saved filters')}</MenuLabel>
      {savedFilters.map((savedFilter) => (
        <MenuItem key={savedFilter.id} onSelect={() => views.applySavedFilter(savedFilter)}>
          {savedFilter.name}
        </MenuItem>
      ))}
    </>
  );
};

export default DataTableSavedFiltersMenuItems;
