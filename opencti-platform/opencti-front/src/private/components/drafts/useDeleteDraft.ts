import { useCallback } from 'react';
import { graphql } from 'react-relay';
import { useNavigate } from 'react-router';
import { useDeleteDraftMutation } from '@components/drafts/__generated__/useDeleteDraftMutation.graphql';
import { useFormatter } from '../../../components/i18n';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import useDraftContext from '../../../utils/hooks/useDraftContext';
import useSwitchDraft from './useSwitchDraft';

const deleteDraftMutation = graphql`
  mutation useDeleteDraftMutation($id: ID!) {
    draftWorkspaceDelete(id: $id)
  }
`;

const DRAFT_LIST_PATH = '/dashboard/data/import/draft';

interface DeleteDraftArgs {
  onCompleted?: () => void;
  onError?: (error: Error) => void;
}

/**
 * Deletes a draft from its own pages, then goes back to the draft list.
 * The backend refuses draftWorkspaceDelete while the user has a draft context,
 * so when the user is in a draft it is exited first.
 */
const useDeleteDraft = () => {
  const { t_i18n } = useFormatter();
  const navigate = useNavigate();
  const draftContext = useDraftContext();
  const { exitDraft } = useSwitchDraft();
  const [commitDeletion] = useApiMutation<useDeleteDraftMutation>(
    deleteDraftMutation,
    undefined,
    {
      successMessage: t_i18n('{entity_type} successfully deleted', {
        values: { entity_type: t_i18n('entity_DraftWorkspace') },
      }),
    },
  );

  const isInDraft = !!draftContext?.id;

  return useCallback((draftId: string, { onCompleted, onError }: DeleteDraftArgs = {}) => {
    const deleteDraft = () => commitDeletion({
      variables: { id: draftId },
      onCompleted: () => {
        navigate(DRAFT_LIST_PATH);
        onCompleted?.();
      },
      onError: (error) => {
        // If the draft was exited, the current page no longer applies: go to the list so the user can retry there.
        if (isInDraft) navigate(DRAFT_LIST_PATH);
        onError?.(error);
      },
    });
    if (!isInDraft) {
      deleteDraft();
      return;
    }
    exitDraft({
      onCompleted: deleteDraft,
      onError: (error) => onError?.(error),
    });
  }, [isInDraft, exitDraft, commitDeletion, navigate]);
};

export default useDeleteDraft;
