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
  entityId?: string | null;
  currentUserAccessRight: string | null | undefined;
}

const DraftDelete = ({ draftId, entityId, currentUserAccessRight }: DraftDeleteProps) => {
  const { t_i18n } = useFormatter();
  const { canEdit } = useGetCurrentUserAccessRight(currentUserAccessRight);
  const { me } = useAuth();
  // The draft is exited before being deleted, so draft-only capabilities do not apply.
  const isGrantedDelete = isGrantedTo({ ...me, draftContext: null }, [KNOWLEDGE_KNUPDATE_KNDELETE]);
  const currentDraftId = me.draftContext?.id;
  const isInThisDraft = currentDraftId === draftId;
  // A read-only draft is not entered, so the user may still be working in another draft.
  const isInOtherDraft = !!currentDraftId && !isInThisDraft;
  const deleteDraft = useDeleteDraft();
  const deletion = useDeletion({});
  const { setDeleting, handleOpenDelete, handleCloseDelete } = deletion;

  if (!isGrantedDelete || !canEdit) return null;

  const submitDelete = (event: UIEvent) => {
    stopEvent(event);
    const draft = { id: draftId, entityId };
    if (isInThisDraft) {
      // Exiting this draft replaces its pages with a loader, which unmounts this dialog:
      // close it now, the loader and the final notification give the feedback.
      handleCloseDelete();
      deleteDraft(draft);
      return;
    }
    setDeleting(true);
    // useApiMutation already notifies success and errors.
    const done = () => {
      setDeleting(false);
      handleCloseDelete();
    };
    deleteDraft(draft, { onCompleted: done, onError: done });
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
        warning={isInOtherDraft
          ? { message: t_i18n('You are working in another draft: it will be exited before this draft is deleted.') }
          : undefined}
      />
    </>
  );
};

export default DraftDelete;
