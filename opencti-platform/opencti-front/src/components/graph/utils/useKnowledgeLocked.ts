import useDraftContext from '../../../utils/hooks/useDraftContext';
import useGranted, { KNOWLEDGE_KNUPDATE } from '../../../utils/hooks/useGranted';
import { useGetCurrentUserAccessRight } from '../../../utils/authorizedMembers';

// The graph cannot create, edit or remove knowledge without Create / Update knowledge, in a draft or not,
// nor in a draft the user can only view. Every hook is always called: the rules of hooks forbid skipping one.
const useKnowledgeLocked = () => {
  const draftContext = useDraftContext();
  const canUpdateKnowledge = useGranted([KNOWLEDGE_KNUPDATE]);
  const draftAccessRight = useGetCurrentUserAccessRight(draftContext?.currentUserAccessRight);
  return !canUpdateKnowledge || (!!draftContext && !draftAccessRight.canEdit);
};

export default useKnowledgeLocked;
