import { graphql } from 'react-relay';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { useFormatter } from '../../../i18n';
import type { DataTableViewNode } from '../model/dataTableViewTypes';
import type { ViewContent } from '../model/dataTableViewState';
import type { useDataTableViewMutationsAddMutation } from './__generated__/useDataTableViewMutationsAddMutation.graphql';
import type { useDataTableViewMutationsPatchMutation } from './__generated__/useDataTableViewMutationsPatchMutation.graphql';
import type { MemberAccessInput, useDataTableViewMutationsEditMembersMutation } from './__generated__/useDataTableViewMutationsEditMembersMutation.graphql';
import type { useDataTableViewMutationsDeleteMutation } from './__generated__/useDataTableViewMutationsDeleteMutation.graphql';

const addMutation = graphql`
  mutation useDataTableViewMutationsAddMutation($input: DataTableViewAddInput!) {
    dataTableViewAdd(input: $input) {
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
`;

const patchMutation = graphql`
  mutation useDataTableViewMutationsPatchMutation($id: ID!, $input: [EditInput!]) {
    dataTableViewFieldPatch(id: $id, input: $input) {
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
    }
  }
`;

const editMembersMutation = graphql`
  mutation useDataTableViewMutationsEditMembersMutation($id: ID!, $input: [MemberAccessInput!]!) {
    dataTableViewEditAuthorizedMembers(id: $id, input: $input) {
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
`;

const deleteMutation = graphql`
  mutation useDataTableViewMutationsDeleteMutation($id: ID!) {
    dataTableViewDelete(id: $id)
  }
`;

// A value not given clears the attribute of the view
const toInput = (key: string, value: string | number | undefined) => ({ key, value: value === undefined ? [] : [value] });

/**
 * Create, update, rename, share and delete the views of the list identified by its scope (the storage key of the list).
 * The views the list knows are updated by the callers from what the API gives back.
 */
const useDataTableViewMutations = (scope: string) => {
  const { t_i18n } = useFormatter();
  // The new tab is the confirmation of a creation
  const [commitAdd, isAdding] = useApiMutation<useDataTableViewMutationsAddMutation>(addMutation);
  const [commitPatch, isUpdating] = useApiMutation<useDataTableViewMutationsPatchMutation>(
    patchMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully updated') },
  );
  // Renaming a view that is also shared must only show one confirmation: this one is quiet.
  const [commitRename, isRenaming] = useApiMutation<useDataTableViewMutationsPatchMutation>(patchMutation);
  const [commitMembers, isSharing] = useApiMutation<useDataTableViewMutationsEditMembersMutation>(
    editMembersMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully updated') },
  );
  const [commitDelete, isDeleting] = useApiMutation<useDataTableViewMutationsDeleteMutation>(
    deleteMutation,
    undefined,
    { successMessage: t_i18n('Table view successfully removed') },
  );

  // The members are only given by a user who can share views: the back end ignores them otherwise.
  const addView = (
    name: string,
    content: ViewContent,
    authorizedMembers: MemberAccessInput[] | undefined,
    onCompleted: (view: DataTableViewNode) => void,
  ) => {
    commitAdd({
      variables: { input: { name, scope, ...content, authorized_members: authorizedMembers } },
      onCompleted: (response) => {
        if (response.dataTableViewAdd) onCompleted(response.dataTableViewAdd);
      },
    });
  };

  // Everything the view holds is part of the update: a view saved without sort is updated to one without sort.
  const updateView = (id: string, content: ViewContent, onCompleted: (view: Partial<DataTableViewNode>) => void) => {
    commitPatch({
      variables: {
        id,
        input: [
          toInput('columns', content.columns),
          toInput('filters', content.filters),
          toInput('page_size', content.page_size),
          toInput('order_by', content.order_by),
          toInput('order_mode', content.order_mode),
          toInput('redirection_mode', content.redirection_mode),
        ],
      },
      onCompleted: (response) => onCompleted(response.dataTableViewFieldPatch ?? {}),
    });
  };

  /** Rename a view and / or change who it is shared with: what is not given is not changed. */
  const editView = (
    id: string,
    changes: { name?: string; authorizedMembers?: MemberAccessInput[] },
    onCompleted: (view: Partial<DataTableViewNode>) => void,
    onError?: () => void,
  ) => {
    const { name, authorizedMembers } = changes;
    const shareView = (renamed: Partial<DataTableViewNode>) => {
      if (authorizedMembers) {
        commitMembers({
          variables: { id, input: authorizedMembers },
          onCompleted: (response) => onCompleted({ ...renamed, ...response.dataTableViewEditAuthorizedMembers }),
          onError,
        });
      } else {
        onCompleted(renamed);
      }
    };
    if (!name) {
      shareView({});
      return;
    }
    // With members to save too, the confirmation is the one of the sharing.
    (authorizedMembers ? commitRename : commitPatch)({
      variables: { id, input: [toInput('name', name)] },
      onCompleted: (response) => shareView(response.dataTableViewFieldPatch ?? {}),
      onError,
    });
  };

  const deleteView = (id: string, onCompleted: () => void, onError: () => void) => {
    commitDelete({ variables: { id }, onCompleted, onError });
  };

  return { addView, updateView, editView, deleteView, isSaving: isAdding || isUpdating || isRenaming || isSharing, isDeleting };
};

export default useDataTableViewMutations;
