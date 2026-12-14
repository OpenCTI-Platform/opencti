import { useCallback } from 'react';
import { graphql } from 'react-relay';
import { useNavigate } from 'react-router';
import { useDeleteDraftMutation } from '@components/drafts/__generated__/useDeleteDraftMutation.graphql';
import { useFormatter } from '../../../components/i18n';
import { MESSAGING$ } from '../../../relay/environment';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import useDraftContext from '../../../utils/hooks/useDraftContext';
import useSwitchDraft from './useSwitchDraft';

const deleteDraftMutation = graphql`
  mutation useDeleteDraftMutation($id: ID!) {
    draftWorkspaceDelete(id: $id)
  }
`;

const DRAFT_LIST_PATH = '/dashboard/data/import/draft';

export interface DraftToDelete {
  id: string;
  // Drafts created from an entity are listed on that entity, not in the global draft list.
  entityId?: string | null;
}

interface DeleteDraftArgs {
  onCompleted?: () => void;
  onError?: (error: Error) => void;
}

/**
 * Deletes a draft from its own pages, then leaves the draft pages, as DraftExit does.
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

  return useCallback(({ id, entityId }: DraftToDelete, { onCompleted, onError }: DeleteDraftArgs = {}) => {
    const exitPath = entityId ? `/dashboard/id/${entityId}` : DRAFT_LIST_PATH;
    const deleteDraft = () => commitDeletion({
      variables: { id },
      // Lists load store-and-network: drop the record so the deleted draft is not shown from the cache.
      updater: (store) => store.delete(id),
      onCompleted: () => {
        navigate(exitPath);
        onCompleted?.();
      },
      onError: (error) => {
        // If the draft was exited, the current page no longer applies: go where the draft is listed so the user can retry there.
        if (isInDraft) navigate(exitPath);
        onError?.(error);
      },
    });
    if (!isInDraft) {
      deleteDraft();
      return;
    }
    exitDraft({
      // Relay calls onCompleted even when meEdit returns errors: only delete once the exit is confirmed.
      onCompleted: (_response, errors) => {
        if (errors?.length) {
          const message = errors.map((e) => e.message).join(', ');
          MESSAGING$.notifyError(message);
          onError?.(new Error(message));
          return;
        }
        deleteDraft();
      },
      onError: (error) => onError?.(error),
    });
  }, [isInDraft, exitDraft, commitDeletion, navigate]);
};

export default useDeleteDraft;
