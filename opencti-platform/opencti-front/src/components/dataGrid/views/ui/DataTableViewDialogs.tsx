import React from 'react';
import { useDataTableContext } from '../../components/DataTableContext';
import DataTableViewShareDialog from './DataTableViewShareDialog';
import DataTableViewDeleteDialog from './DataTableViewDeleteDialog';
import useAuth from '../../../../utils/hooks/useAuth';

/** The dialogs of the views of a list: share a view, delete a view. */
const DataTableViewDialogs = () => {
  const { me } = useAuth();
  const { views } = useDataTableContext();
  const dialog = views?.dialog;
  if (!views || !dialog) return null;
  const view = views.views?.find(({ id }) => id === dialog.viewId);
  if (!view) return null;

  if (dialog.type === 'share') {
    return (
      <DataTableViewShareDialog
        view={view}
        isSaving={views.isSaving}
        onClose={views.closeDialog}
        onSubmit={(authorizedMembers) => views.shareView(view.id, authorizedMembers, views.closeDialog)}
      />
    );
  }
  return (
    <DataTableViewDeleteDialog
      sharedMembersCount={(view.authorizedMembers ?? []).filter((member) => member.member_id !== me.id).length}
      isDeleting={views.isDeleting}
      onClose={views.closeDialog}
      onConfirm={() => views.deleteView(view.id, views.closeDialog, views.closeDialog)}
    />
  );
};

export default DataTableViewDialogs;
