import type { useDataTableViewsListQuery } from '../api/__generated__/useDataTableViewsListQuery.graphql';

/** A view as the API gives it (the node of the views of a list). */
export type DataTableViewNode = NonNullable<NonNullable<NonNullable<useDataTableViewsListQuery['response']['dataTableViews']>['edges']>[number]>['node'];

// What the list needs of a view of its columns (DataTableView of the API).
export type DataTableViewLike = {
  id: string;
  name: string;
  columns: string;
  filters?: string | null;
  page_size?: number | null;
  order_by?: string | null;
  order_mode?: string | null;
  redirection_mode?: string | null;
  creator_id?: string | null;
};

/** What a user keeps of the views of a list: the view that opens first, and the views shown as tabs. */
export type ListViewPreferences = { default?: string; pinned?: string[] };

/** What the list gets from the views of its type: loaded once for the list, and kept up to date by the actions of the user. */
export type DataTableViewsSource = {
  /** The view the list opens: the one of the url, the one the user opens first, or the default view. */
  initialViewId: string;
  views?: DataTableViewNode[];
  preferences?: ListViewPreferences;
  savePreferences: (preferences: ListViewPreferences) => void;
  addView: (view: DataTableViewNode) => void;
  replaceView: (view: Partial<DataTableViewNode> & { id: string }) => void;
  removeView: (id: string) => void;
};
