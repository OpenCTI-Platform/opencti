import { graphql } from 'react-relay';
import { useNavigate } from 'react-router';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useGranted, { INVESTIGATION_INUPDATE } from '../../../../utils/hooks/useGranted';
import useDraftContext from '../../../../utils/hooks/useDraftContext';
import { MESSAGING$ } from '../../../../relay/environment';
import type { RelayError } from '../../../../relay/relayTypes';
import { useFormatter } from '../../../../components/i18n';
import { investigationNameLength } from './investigationFromSelection';
import type { useStartInvestigationMutation } from './__generated__/useStartInvestigationMutation.graphql';
import type { InvestigationExpandNeighbors, InvestigationLocationState } from './InvestigationNeighborsRequest';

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
 * `onError` gets the reason of a failed creation, which is also notified.
 * `expandNeighbors` is passed to the investigation, which adds these neighbors once opened.
 */
const useStartInvestigation = (): {
  startInvestigation: ((
    name: string,
    entityIds: string[],
    description?: string,
    onError?: (reason: string) => void,
    expandNeighbors?: InvestigationExpandNeighbors,
  ) => void) | null;
  creating: boolean;
} => {
  const navigate = useNavigate();
  const { t_i18n } = useFormatter();
  const canInvestigate = useGranted([INVESTIGATION_INUPDATE]);
  const draftContext = useDraftContext();
  const [commit, creating] = useApiMutation<useStartInvestigationMutation>(startInvestigationMutation);
  if (!canInvestigate || draftContext) return { startInvestigation: null, creating };
  const startInvestigation = (
    name: string,
    entityIds: string[],
    description?: string,
    onError?: (reason: string) => void,
    expandNeighbors?: InvestigationExpandNeighbors,
  ) => {
    // The platform takes an investigation name of two characters at least: a shorter one is prefixed with the type.
    const trimmed = name.trim();
    const investigationName = investigationNameLength(trimmed) >= 2 ? trimmed : `${t_i18n('entity_Investigation')} ${trimmed}`.trim();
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
          onError?.(t_i18n(errors[0].message));
          return;
        }
        const id = response.workspaceAdd?.id;
        if (!id) return;
        const url = `/dashboard/workspaces/investigations/${id}`;
        if (expandNeighbors) {
          const state: InvestigationLocationState = { expandNeighbors };
          navigate(url, { state });
        } else {
          navigate(url);
        }
      },
      // Only when asked for: the graph keeps the default error handling of useApiMutation
      ...(onError ? {
        onError: (error: Error) => {
          const reason = (error as unknown as RelayError).res?.errors?.[0]?.message ?? error.message;
          onError(t_i18n(reason));
        },
      } : {}),
    });
  };
  return { startInvestigation, creating };
};

export default useStartInvestigation;
