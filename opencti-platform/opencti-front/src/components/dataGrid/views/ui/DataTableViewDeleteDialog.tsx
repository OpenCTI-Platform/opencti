import React from 'react';
import DeleteDialog from '../../../DeleteDialog';
import useDeletion from '../../../../utils/hooks/useDeletion';
import { useFormatter } from '../../../i18n';

type DataTableViewDeleteDialogProps = {
  /** The view to delete, with the number of members it is shared with (the creator excluded). */
  sharedMembersCount: number;
  isDeleting: boolean;
  onClose: () => void;
  onConfirm: () => void;
};

const DataTableViewDeleteDialog = ({ sharedMembersCount, isDeleting, onClose, onConfirm }: DataTableViewDeleteDialogProps) => {
  const { t_i18n } = useFormatter();
  const deletion = useDeletion({});
  const message = sharedMembersCount > 0
    ? t_i18n('This view is shared with other members. Are you sure you want to delete it?')
    : t_i18n('Do you want to delete this view?');

  return (
    <DeleteDialog
      deletion={{ ...deletion, deleting: isDeleting }}
      isOpen
      message={message}
      submitDelete={onConfirm}
      onClose={onClose}
    />
  );
};

export default DataTableViewDeleteDialog;
