import { useNavigate } from 'react-router';
import { BuiltInIntegrationKind, builtInIntegrationDetailUrl } from '@components/integrations/available/builtInIntegrations';
import useGranted, { KNOWLEDGE_KNASKIMPORT, KNOWLEDGE_KNFORMINTAKE, KNOWLEDGE_KNUPDATE } from '../../../../utils/hooks/useGranted';

// Opens the page of a built-in feed once it is created from Integrations, where
// it can be started (as for a deployed connector). A form intake page has its own
// gate (see FeedDetail), which redirects to the dashboard: a user who cannot open
// it (e.g. an ingestion administrator only) stays where they are instead.
const useOpenCreatedIntegration = () => {
  const navigate = useNavigate();
  const canOpenForm = useGranted([KNOWLEDGE_KNUPDATE, KNOWLEDGE_KNFORMINTAKE], false, {
    capabilitiesInDraft: [KNOWLEDGE_KNASKIMPORT, KNOWLEDGE_KNFORMINTAKE],
  });
  return (kind: BuiltInIntegrationKind, id: string) => {
    if (kind === 'form' && !canOpenForm) return;
    navigate(builtInIntegrationDetailUrl(kind, id));
  };
};

export default useOpenCreatedIntegration;
