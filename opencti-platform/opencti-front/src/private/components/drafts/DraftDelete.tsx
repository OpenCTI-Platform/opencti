import { UIEvent } from 'react';
import Button from '@common/button/Button';
import DeleteDialog from '../../../components/DeleteDialog';
import { useFormatter } from '../../../components/i18n';
import { useGetCurrentUserAccessRight } from '../../../utils/authorizedMembers';
import stopEvent from '../../../utils/domEvent';
import useDeletion from '../../../utils/hooks/useDeletion';
import useAuth from '../../../utils/hooks/useAuth';
import { isGrantedTo, KNOWLEDGE_KNUPDATE_KNDELETE } from '../../../utils/hooks/useGranted';
import useDeleteDraft from './useDeleteDraft';

interface DraftDeleteProps {
  draftId: string;
  currentUserAccessRight: string | null | undefined;
}

const DraftDelete = ({ draftId, currentUserAccessRight }: DraftDeleteProps) => {
  const { t_i18n } = useFormatter();
  const { canEdit } = useGetCurrentUserAccessRight(currentUserAccessRight);
  const { me } = useAuth();
  // The draft is exited before being deleted, so draft-only capabilities do not apply.
  const isGrantedDelete = isGrantedTo({ ...me, draftContext: null }, [KNOWLEDGE_KNUPDATE_KNDELETE]);
  const deleteDraft = useDeleteDraft();
  const deletion = useDeletion({});
  const { setDeleting, handleOpenDelete, handleCloseDelete } = deletion;

  if (!isGrantedDelete || !canEdit) return null;

  const submitDelete = (event: UIEvent) => {
    stopEvent(event);
    setDeleting(true);
    // useApiMutation already notifies success and errors.
    const done = () => {
      setDeleting(false);
      handleCloseDelete();
    };
    deleteDraft(draftId, { onCompleted: done, onError: done });
  };

  return (
    <>
      <Button intent="destructive" variant="secondary" onClick={handleOpenDelete}>
        {t_i18n('Delete')}
      </Button>
      <DeleteDialog
        deletion={deletion}
        submitDelete={submitDelete}
        message={t_i18n('Do you want to delete this draft?')}
      />
    </>
  );
};

export default DraftDelete;
