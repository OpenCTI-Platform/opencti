import { graphql } from 'react-relay';
import { insertNode, deleteNode } from '../../../utils/store';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import { useFormatter } from '../../i18n';
import getSavedFilterScopeFilter from '../../saved_filters/getSavedFilterScopeFilter';
import type { useDataTableViewActionsAddMutation, useDataTableViewActionsAddMutation$data } from './__generated__/useDataTableViewActionsAddMutation.graphql';
import type { useDataTableViewActionsPatchMutation } from './__generated__/useDataTableViewActionsPatchMutation.graphql';
import type { useDataTableViewActionsDeleteMutation } from './__generated__/useDataTableViewActionsDeleteMutation.graphql';

// The views of a list are in the connection of the query of the views section, keyed by the scope filter.
export const DATATABLE_VIEWS_CONNECTION_KEY = 'DataTableViews_dataTableViews';

const addMutation = graphql`
  mutation useDataTableViewActionsAddMutation($input: DataTableViewAddInput!) {
    dataTableViewAdd(input: $input) {
      id
      name
      scope
      columns
      order_by
      order_mode
      creator_id
      currentUserAccessRight
      authorizedMembers {
        id
        name
        entity_type
        access_right
        member_id
      }
    }
  }
`;

const patchMutation = graphql`
  mutation useDataTableViewActionsPatchMutation($id: ID!, $input: [EditInput!]) {
    dataTableViewFieldPatch(id: $id, input: $input) {
      id
      name
      scope
      columns
      order_by
      order_mode
      creator_id
      currentUserAccessRight
    }
  }
`;

const deleteMutation = graphql`
  mutation useDataTableViewActionsDeleteMutation($id: ID!) {
    dataTableViewDelete(id: $id)
  }
`;

export type DataTableViewContent = {
  /** JSON of the columns (id, visible, percentWidth). */
  columns: string;
  order_by?: string;
  order_mode?: string;
};

export type CreatedDataTableView = NonNullable<useDataTableViewActionsAddMutation$data['dataTableViewAdd']>;

/** Create, update and delete the views of the list identified by its scope (the storage key of the list). */
const useDataTableViewActions = (scope: string) => {
  const { t_i18n } = useFormatter();
  const [commitAdd, isAdding] = useApiMutation<useDataTableViewActionsAddMutation>(
    addMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully created') },
  );
  const [commitPatch, isUpdating] = useApiMutation<useDataTableViewActionsPatchMutation>(
    patchMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully updated') },
  );
  const [commitDelete, isDeleting] = useApiMutation<useDataTableViewActionsDeleteMutation>(
    deleteMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully removed') },
  );
  const filters = getSavedFilterScopeFilter(scope);

  const addView = (name: string, content: DataTableViewContent, onCompleted: (view: CreatedDataTableView) => void) => {
    commitAdd({
      variables: { input: { name, scope, ...content } },
      updater: (store) => insertNode(store, DATATABLE_VIEWS_CONNECTION_KEY, { filters }, 'dataTableViewAdd'),
      onCompleted: (response) => {
        if (response.dataTableViewAdd) onCompleted(response.dataTableViewAdd);
      },
    });
  };

  // The sort is part of the update: a view without sort is updated to one without sort.
  const updateView = (id: string, content: DataTableViewContent, onCompleted: () => void) => {
    commitPatch({
      variables: {
        id,
        input: [
          { key: 'columns', value: [content.columns] },
          { key: 'order_by', value: content.order_by ? [content.order_by] : [] },
          { key: 'order_mode', value: content.order_mode ? [content.order_mode] : [] },
        ],
      },
      onCompleted,
    });
  };

  const deleteView = (id: string, onCompleted: () => void, onError: () => void) => {
    commitDelete({
      variables: { id },
      updater: (store) => deleteNode(store, DATATABLE_VIEWS_CONNECTION_KEY, { filters }, id),
      onCompleted,
      onError,
    });
  };

  return { addView, updateView, deleteView, isSaving: isAdding || isUpdating, isDeleting };
};

export default useDataTableViewActions;
