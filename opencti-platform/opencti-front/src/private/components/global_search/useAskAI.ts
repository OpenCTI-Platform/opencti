import { useEffect, useState } from 'react';
import useAI from '../../../utils/hooks/useAI';
import useEnterpriseEdition from '../../../utils/hooks/useEnterpriseEdition';
import { AgentOption, fetchAgentsForIntent } from '../../../utils/ai/agentApi';
import { useChatbot } from '../chatbox/ChatbotContext';
import { NLQ_INTENT } from '../common/ai/AINLQ';

export interface AskAI {
  /** Why it cannot be used here, if so. */
  unavailable?: string;
  /** Agents that can answer, the default one first. Empty on a platform without agents. */
  agents: AgentOption[];
  ask: (question: string, agentSlug?: string) => void;
}

/** Search in natural language. Undefined when an administrator turned AI off: nothing to show then. */
const useAskAI = (onAskAI: (question: string, agentSlug?: string) => void, isOpen: boolean): AskAI | undefined => {
  const isEnterpriseEdition = useEnterpriseEdition();
  const { enabled, configured, fullyActive } = useAI();
  const withAgents = useChatbot().xtmOneConfigured === true;
  const [agents, setAgents] = useState<AgentOption[] | null>(null);
  const canUseAgents = isEnterpriseEdition && enabled && withAgents && fullyActive;

  useEffect(() => {
    if (!isOpen || !canUseAgents || agents) return;
    fetchAgentsForIntent(NLQ_INTENT).then(setAgents);
  }, [isOpen, canUseAgents]);

  if (!enabled) return undefined;
  let unavailable;
  if (!isEnterpriseEdition) unavailable = 'Enterprise Edition only';
  else if (!configured) unavailable = 'AI is not set up on this platform';
  else if (withAgents && !fullyActive) unavailable = 'Ask Ariane is not activated yet';
  else if (withAgents && agents?.length === 0) unavailable = 'No agent available';

  const ask = async (question: string, agentSlug?: string) => {
    const [first] = withAgents && !agentSlug ? agents ?? await fetchAgentsForIntent(NLQ_INTENT) : [];
    onAskAI(question, agentSlug ?? first?.slug);
  };
  return { unavailable, agents: agents ?? [], ask };
};

export default useAskAI;
