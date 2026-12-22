import { APIRequestContext } from '@playwright/test';
import { graphqlRequest } from './graphql.data';

/** Storage key of the list of the reports: the scope of its view and its key in the view preferences of the profile. */
export const REPORTS_LIST_KEY = 'reports';

/**
 * Forgets what the user keeps of the columns of a list: the private view, and the preference of the profile that points to it.
 * They are saved in the platform, not in the browser, so they would stay for every other test (and the next run).
 * The preferences of the other lists are kept.
 */
export const resetListColumns = async (request: APIRequestContext, listKey = REPORTS_LIST_KEY) => {
  const data = await graphqlRequest<{ me: { datatable_view_preferences?: string | null } }>(
    request,
    'query { me { datatable_view_preferences } }',
    'Read the view preferences',
  );
  const preferences: Record<string, { default?: string }> = data.me.datatable_view_preferences ? JSON.parse(data.me.datatable_view_preferences) : {};
  if (!(listKey in preferences)) return;
  const viewId = preferences[listKey].default;
  // The preference can outlive its view (already deleted by the list's reset or an earlier cleanup), and deleting a
  // view that no longer exists is refused: delete only a view that is found, and reset the preference in every case.
  const view = viewId
    ? await graphqlRequest<{ dataTableView: { id: string } | null }>(request, `query { dataTableView(id: "${viewId}") { id } }`, `Read the table view ${viewId}`)
    : undefined;
  if (view?.dataTableView) {
    // The preference can outlive its view (already deleted by a previous attempt or run): the platform answers a missing
    // view with a permission error on delete, so the view is deleted only when it is still there.
    const view = await graphqlRequest<{ dataTableView: { id: string } | null }>(
      request,
      `query { dataTableView(id: "${viewId}") { id } }`,
      `Read the table view ${viewId}`,
    );
    if (view.dataTableView) {
      await graphqlRequest(request, `mutation { dataTableViewDelete(id: "${viewId}") }`, `Delete the table view ${viewId}`);
    }
  }
  delete preferences[listKey];
  // The preferences are a JSON string: a JSON string literal is also a valid GraphQL string literal.
  const value = JSON.stringify(JSON.stringify(preferences));
  await graphqlRequest(request, `mutation { meEdit(input: [{ key: "datatable_view_preferences", value: [${value}] }]) { id } }`, 'Reset the view preferences');
};

/** The columns saved for a list: the ids of the columns of its private view, in their order, or undefined without view. */
export const getSavedColumnIds = async (request: APIRequestContext, listKey = REPORTS_LIST_KEY): Promise<string[] | undefined> => {
  const data = await graphqlRequest<{ me: { datatable_view_preferences?: string | null } }>(
    request,
    'query { me { datatable_view_preferences } }',
    'Read the view preferences',
  );
  const preferences: Record<string, { default?: string }> = data.me.datatable_view_preferences ? JSON.parse(data.me.datatable_view_preferences) : {};
  const viewId = preferences[listKey]?.default;
  if (!viewId) return undefined;
  const view = await graphqlRequest<{ dataTableView: { columns: string } | null }>(
    request,
    `query { dataTableView(id: "${viewId}") { columns } }`,
    `Read the table view ${viewId}`,
  );
  return view.dataTableView ? (JSON.parse(view.dataTableView.columns) as { id: string; visible: boolean }[]).filter(({ visible }) => visible).map(({ id }) => id) : undefined;
};
