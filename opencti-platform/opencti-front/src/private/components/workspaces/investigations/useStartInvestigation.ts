import { graphql } from 'react-relay';
import { useNavigate } from 'react-router';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useGranted, { INVESTIGATION_INUPDATE } from '../../../../utils/hooks/useGranted';
import useDraftContext from '../../../../utils/hooks/useDraftContext';
import { MESSAGING$ } from '../../../../relay/environment';
import { useFormatter } from '../../../../components/i18n';
import type { useStartInvestigationMutation } from './__generated__/useStartInvestigationMutation.graphql';

const startInvestigationMutation = graphql`
  mutation useStartInvestigationMutation($input: WorkspaceAddInput!) {
    workspaceAdd(input: $input) {
      id
    }
  }
`;

/**
 * Starts an investigation seeded with entities and opens it, the way containers start one from their header.
 * `startInvestigation` is `null` when the user may not create investigations or works in a draft.
 */
const useStartInvestigation = (): {
  startInvestigation: ((name: string, entityIds: string[], description?: string) => void) | null;
  creating: boolean;
} => {
  const navigate = useNavigate();
  const { t_i18n } = useFormatter();
  const canInvestigate = useGranted([INVESTIGATION_INUPDATE]);
  const draftContext = useDraftContext();
  const [commit, creating] = useApiMutation<useStartInvestigationMutation>(startInvestigationMutation);
  if (!canInvestigate || draftContext) return { startInvestigation: null, creating };
  const startInvestigation = (name: string, entityIds: string[], description?: string) => {
    // The platform takes an investigation name of two characters at least: a shorter one is prefixed with the type.
    const trimmed = name.trim();
    const investigationName = trimmed.length >= 2 ? trimmed : `${t_i18n('entity_Investigation')} ${trimmed}`.trim();
    commit({
      variables: {
        input: {
          type: 'investigation',
          name: investigationName,
          investigated_entities_ids: entityIds,
          ...(description?.trim() ? { description } : {}),
        },
      },
      onCompleted: (response, errors) => {
        if (errors && errors.length > 0) {
          MESSAGING$.notifyError(errors[0].message);
          return;
        }
        const id = response.workspaceAdd?.id;
        if (id) navigate(`/dashboard/workspaces/investigations/${id}`);
      },
    });
  };
  return { startInvestigation, creating };
};

export default useStartInvestigation;
