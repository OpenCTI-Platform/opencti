import useDraftContext from '../../../utils/hooks/useDraftContext';
import useGranted, { KNOWLEDGE_KNUPDATE } from '../../../utils/hooks/useGranted';

// In a draft, without Create / Update knowledge, the graph cannot create, edit or remove knowledge.
// Both hooks are always called: the rules of hooks forbid skipping one when not in a draft.
const useKnowledgeLockedInDraft = () => {
  const draftContext = useDraftContext();
  const canUpdateKnowledge = useGranted([KNOWLEDGE_KNUPDATE]);
  return !!draftContext && !canUpdateKnowledge;
};

export default useKnowledgeLockedInDraft;
