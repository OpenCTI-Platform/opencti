import { useCallback, useEffect, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import getSavedFilterScopeFilter from '../../saved_filters/getSavedFilterScopeFilter';
import type { useDataTableViewsListQuery, useDataTableViewsListQuery$variables } from './__generated__/useDataTableViewsListQuery.graphql';

const viewsQuery = graphql`
  query useDataTableViewsListQuery($filters: FilterGroup) {
    dataTableViews(first: 100, filters: $filters) {
      edges {
        node {
          id
          name
          scope
          columns
          filters
          page_size
          order_by
          order_mode
          redirection_mode
          creator_id
          currentUserAccessRight
          authorizedMembers {
            id
            name
            entity_type
            access_right
            member_id
            groups_restriction {
              id
              name
            }
          }
        }
      }
    }
  }
`;

export type DataTableViewNode = NonNullable<NonNullable<NonNullable<useDataTableViewsListQuery['response']['dataTableViews']>['edges']>[number]>['node'];

/**
 * The views of a list (the ones the user created and the ones shared with the user), loaded without making the list wait
 * unless it has to show one of them. They are kept up to date by the actions of the user (see the add, replace and remove).
 */
const useDataTableViewsList = (scope: string, enabled: boolean) => {
  const environment = useRelayEnvironment();
  const [loaded, setLoaded] = useState<{ scope: string; views: DataTableViewNode[] }>();

  useEffect(() => {
    if (!enabled) return undefined;
    const variables = { filters: getSavedFilterScopeFilter(scope) } as unknown as useDataTableViewsListQuery$variables;
    const subscription = fetchQuery<useDataTableViewsListQuery>(environment, viewsQuery, variables, { fetchPolicy: 'network-only' })
      .subscribe({
        next: (data) => setLoaded({ scope, views: (data.dataTableViews?.edges ?? []).map(({ node }) => node) }),
        // Without the views, the list shows the default view
        error: () => setLoaded({ scope, views: [] }),
      });
    return () => subscription.unsubscribe();
  }, [environment, scope, enabled]);

  const views = enabled && loaded?.scope === scope ? loaded.views : undefined;
  const update = useCallback((change: (current: DataTableViewNode[]) => DataTableViewNode[]) => {
    setLoaded((current) => (current ? { ...current, views: change(current.views) } : current));
  }, []);
  const addView = useCallback((view: DataTableViewNode) => update((current) => [...current.filter(({ id }) => id !== view.id), view]), [update]);
  const replaceView = useCallback((view: DataTableViewNode) => update((current) => current.map((v) => (v.id === view.id ? { ...v, ...view } : v))), [update]);
  const removeView = useCallback((id: string) => update((current) => current.filter((view) => view.id !== id)), [update]);

  return { views, isLoading: enabled && views === undefined, addView, replaceView, removeView };
};

export default useDataTableViewsList;
