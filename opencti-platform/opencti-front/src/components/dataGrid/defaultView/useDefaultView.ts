import { useContext, useEffect, useRef, useState } from 'react';
import { fetchQuery, graphql, useRelayEnvironment } from 'react-relay';
import { UserContext } from '../../../utils/hooks/useAuth';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import { useFormatter } from '../../i18n';
import type { ColumnsSort } from '../dataTableTypes';
import type { ListColumnConfig } from '../dataTableColumnsConfig';
import { DefaultViewContent, fromViewNode, isSameViewContent, parseViewPreferences, serializeViewPreferences, toViewAttributes, withListView } from './defaultViewModel';
import type { useDefaultViewQuery } from './__generated__/useDefaultViewQuery.graphql';
import { RELEVANCE_SORT_FIELD } from '../../../utils/hooks/useLocalStorage';
import type { useDefaultViewAddMutation } from './__generated__/useDefaultViewAddMutation.graphql';
import type { useDefaultViewPatchMutation } from './__generated__/useDefaultViewPatchMutation.graphql';
import type { useDefaultViewDeleteMutation } from './__generated__/useDefaultViewDeleteMutation.graphql';
import type { useDefaultViewPreferencesMutation } from './__generated__/useDefaultViewPreferencesMutation.graphql';

const viewQuery = graphql`
  query useDefaultViewQuery($id: ID!) {
    dataTableView(id: $id) {
      id
      columns
      order_by
      order_mode
    }
  }
`;

const addMutation = graphql`
  mutation useDefaultViewAddMutation($input: DataTableViewAddInput!) {
    dataTableViewAdd(input: $input) {
      id
      columns
      order_by
      order_mode
    }
  }
`;

const patchMutation = graphql`
  mutation useDefaultViewPatchMutation($id: ID!, $input: [EditInput!]) {
    dataTableViewFieldPatch(id: $id, input: $input) {
      id
      columns
      order_by
      order_mode
    }
  }
`;

const deleteMutation = graphql`
  mutation useDefaultViewDeleteMutation($id: ID!) {
    dataTableViewDelete(id: $id)
  }
`;

const preferencesMutation = graphql`
  mutation useDefaultViewPreferencesMutation($input: [EditInput]!) {
    meEdit(input: $input) {
      id
      datatable_view_preferences
    }
  }
`;

type SavedView = { id: string; content: DefaultViewContent };

/**
 * The private view that holds the columns and the sort of a list, one per user and list (the list is identified by its storage key).
 * It is created the first time the columns are saved, patched afterwards, and recorded in the preferences of the user
 * ({ [list]: { default: view id } }) only when they do not point to it yet. Resetting the list deletes the view and the preference.
 * A save that fails leaves the list as it is (the API error is shown), and nothing is sent when nothing changed.
 */
const useDefaultView = (listKey: string, { label = listKey, enabled = true }: { label?: string; enabled?: boolean } = {}) => {
  const environment = useRelayEnvironment();
  const { t_i18n } = useFormatter();
  const { me } = useContext(UserContext);
  const [commitAdd] = useApiMutation<useDefaultViewAddMutation>(addMutation);
  const [commitPatch] = useApiMutation<useDefaultViewPatchMutation>(patchMutation);
  const [commitDelete] = useApiMutation<useDefaultViewDeleteMutation>(deleteMutation);
  const [commitPreferences] = useApiMutation<useDefaultViewPreferencesMutation>(preferencesMutation);

  const profilePreferences = me?.datatable_view_preferences;
  const profileViewId = enabled ? parseViewPreferences(profilePreferences)[listKey]?.default : undefined;
  // The view the list holds follows the profile (another tab, another device) and what this list saved.
  const [viewId, setViewId] = useState(profileViewId);
  useEffect(() => setViewId(profileViewId), [profileViewId]);
  const [loaded, setLoaded] = useState<{ id?: string; view: SavedView | null }>();
  // The profile only comes back with the answer of the API: the next change starts from the last one sent.
  const latestPreferences = useRef<string | null | undefined>(undefined);
  const isCreating = useRef(false);
  // A reset asked while the view is being created: the view is deleted as soon as it exists
  const resetRequested = useRef(false);
  const pendingSave = useRef<DefaultViewContent | undefined>(undefined);

  useEffect(() => {
    if (!enabled || (loaded && loaded.id === viewId)) return undefined;
    if (!viewId) {
      setLoaded({ id: undefined, view: null });
      return undefined;
    }
    const subscription = fetchQuery<useDefaultViewQuery>(environment, viewQuery, { id: viewId }, { fetchPolicy: 'store-or-network' })
      .subscribe({
        next: ({ dataTableView }) => setLoaded({ id: viewId, view: dataTableView ? { id: dataTableView.id, content: fromViewNode(dataTableView) } : null }),
        // Without its view, the list shows its default columns
        error: () => setLoaded({ id: viewId, view: null }),
      });
    return () => subscription.unsubscribe();
  }, [environment, viewId, enabled]);

  const isLoading = enabled && !!viewId && loaded?.id !== viewId;
  const view = loaded && loaded.id === viewId ? loaded.view : null;

  const savePreferences = (id: string | undefined) => {
    const current = parseViewPreferences(latestPreferences.current ?? profilePreferences);
    // Written only when the preference does not say it already
    if (current[listKey]?.default === id) return;
    const value = serializeViewPreferences(withListView(current, listKey, id));
    latestPreferences.current = value;
    commitPreferences({
      variables: { input: [{ key: 'datatable_view_preferences', value: [value] }] },
      onError: () => {
        latestPreferences.current = undefined;
      },
    });
  };

  const patch = (current: SavedView, content: DefaultViewContent) => {
    if (isSameViewContent(current.content, content)) return;
    const { columns, order_by, order_mode } = toViewAttributes(content);
    commitPatch({
      variables: {
        id: current.id,
        input: [
          { key: 'columns', value: [columns] },
          { key: 'order_by', value: order_by ? [order_by] : [] },
          { key: 'order_mode', value: order_mode ? [order_mode] : [] },
        ],
      },
      onCompleted: (response) => {
        const patched = response.dataTableViewFieldPatch;
        if (patched) setLoaded({ id: patched.id, view: { id: patched.id, content: fromViewNode(patched) } });
      },
    });
  };

  const create = (content: DefaultViewContent) => {
    isCreating.current = true;
    commitAdd({
      variables: { input: { name: t_i18n('My {list} view', { values: { list: label } }), scope: listKey, ...toViewAttributes(content) } },
      onCompleted: (response) => {
        isCreating.current = false;
        const created = response.dataTableViewAdd;
        if (!created) return;
        if (resetRequested.current) {
          resetRequested.current = false;
          pendingSave.current = undefined;
          commitDelete({ variables: { id: created.id } });
          return;
        }
        const createdView = { id: created.id, content: fromViewNode(created) };
        setLoaded({ id: created.id, view: createdView });
        setViewId(created.id);
        savePreferences(created.id);
        // What changed while the view was being created is saved to it
        const pending = pendingSave.current;
        pendingSave.current = undefined;
        if (pending) patch(createdView, pending);
      },
      onError: () => {
        isCreating.current = false;
        resetRequested.current = false;
        pendingSave.current = undefined;
      },
    });
  };

  /** Keeps the columns and the sort of the list: creates the view the first time, patches it after. Nothing is sent when nothing changed. */
  const save = (columns: ListColumnConfig[], sort: ColumnsSort) => {
    // While a search is typed the list is sorted by relevance, which a view cannot hold (it would open a list without search sorted
    // by it): the view keeps the sort it had.
    const content = { columns, sort: sort.sortBy === RELEVANCE_SORT_FIELD ? (view?.content.sort ?? {}) : sort };
    if (isCreating.current) {
      pendingSave.current = content;
    } else if (view) {
      // The preference is written again when a failed write left it without the view (nothing is sent when it points to it)
      savePreferences(view.id);
      patch(view, content);
    } else {
      create(content);
    }
  };

  /** Forgets what the list kept: the view is deleted, and the preference with it. */
  const reset = () => {
    pendingSave.current = undefined;
    if (isCreating.current) resetRequested.current = true;
    if (!viewId) return;
    commitDelete({
      variables: { id: viewId },
      onCompleted: () => {
        setLoaded({ id: undefined, view: null });
        setViewId(undefined);
        savePreferences(undefined);
      },
    });
  };

  return { columns: view?.content.columns, sort: view?.content.sort, isLoading, save, reset };
};

export type DefaultView = ReturnType<typeof useDefaultView>;

export default useDefaultView;
