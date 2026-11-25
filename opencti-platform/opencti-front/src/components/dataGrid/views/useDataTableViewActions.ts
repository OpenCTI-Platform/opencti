import { graphql } from 'react-relay';
import { insertNode, deleteNode } from '../../../utils/store';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import { useFormatter } from '../../i18n';
import getSavedFilterScopeFilter from '../../saved_filters/getSavedFilterScopeFilter';
import type { useDataTableViewActionsAddMutation, useDataTableViewActionsAddMutation$data } from './__generated__/useDataTableViewActionsAddMutation.graphql';
import type { useDataTableViewActionsPatchMutation } from './__generated__/useDataTableViewActionsPatchMutation.graphql';
import type { useDataTableViewActionsEditMembersMutation, MemberAccessInput } from './__generated__/useDataTableViewActionsEditMembersMutation.graphql';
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
        groups_restriction {
          id
          name
        }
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

const editMembersMutation = graphql`
  mutation useDataTableViewActionsEditMembersMutation($id: ID!, $input: [MemberAccessInput!]!) {
    dataTableViewEditAuthorizedMembers(id: $id, input: $input) {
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
        groups_restriction {
          id
          name
        }
      }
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
  // Renaming a view that is also shared must only show one confirmation: this one is quiet.
  const [commitRename, isRenaming] = useApiMutation<useDataTableViewActionsPatchMutation>(patchMutation);
  const [commitMembers, isSharing] = useApiMutation<useDataTableViewActionsEditMembersMutation>(
    editMembersMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully updated') },
  );
  const [commitDelete, isDeleting] = useApiMutation<useDataTableViewActionsDeleteMutation>(
    deleteMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully removed') },
  );
  const filters = getSavedFilterScopeFilter(scope);

  // The members are only given by a user who can share views: the back end ignores them otherwise.
  const addView = (
    name: string,
    content: DataTableViewContent,
    authorizedMembers: MemberAccessInput[] | undefined,
    onCompleted: (view: CreatedDataTableView) => void,
  ) => {
    commitAdd({
      variables: { input: { name, scope, ...content, authorized_members: authorizedMembers } },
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

  /** Rename a view and / or change who it is shared with: what is not given is not changed. */
  const editView = (
    id: string,
    changes: { name?: string; authorizedMembers?: MemberAccessInput[] },
    onCompleted: () => void,
  ) => {
    const { name, authorizedMembers } = changes;
    const shareView = () => {
      if (authorizedMembers) commitMembers({ variables: { id, input: authorizedMembers }, onCompleted });
      else onCompleted();
    };
    if (!name) {
      shareView();
      return;
    }
    const renameInput = [{ key: 'name', value: [name] }];
    // With members to save too, the confirmation is the one of the sharing.
    (authorizedMembers ? commitRename : commitPatch)({ variables: { id, input: renameInput }, onCompleted: shareView });
  };

  const deleteView = (id: string, onCompleted: () => void, onError: () => void) => {
    commitDelete({
      variables: { id },
      updater: (store) => deleteNode(store, DATATABLE_VIEWS_CONNECTION_KEY, { filters }, id),
      onCompleted,
      onError,
    });
  };

  return { addView, updateView, editView, deleteView, isSaving: isAdding || isUpdating || isRenaming || isSharing, isDeleting };
};

export default useDataTableViewActions;
