import { useTheme } from '@mui/material/styles';
import { useMemo } from 'react';
import { Edge, MarkerType, Node } from 'reactflow';
import type { Theme } from '../../../../../../components/Theme';
import { authorizedMembersToOptions } from '../../../../../../utils/authorizedMembers';
import { Connection, getNodes } from '../../../../../../utils/connection';
import { SubTypeWorkflowQuery$data } from '../../__generated__/SubTypeWorkflowQuery.graphql';
import { SubTypeWorkflowDependenciesQuery$data } from '../../__generated__/SubTypeWorkflowDependenciesQuery.graphql';
import { Action, CommentMode, CommentModeType, REQUEST_ACCESS_AUTHOR_KEY, WorkflowNodeType } from '../utils';

type ReadOnlyAction = NonNullable<NonNullable<SubTypeWorkflowQuery$data['workflowDefinition']>['states'][0]['onEnter']>[0]
  | NonNullable<NonNullable<SubTypeWorkflowQuery$data['workflowDefinition']>['states'][0]['onExit']>[0]
  | NonNullable<NonNullable<SubTypeWorkflowQuery$data['workflowDefinition']>['transitions'][0]['asyncActions']>[0];

type StatusTemplate = { [key: string]: { color: string; id: string; name: string } };

export const convertEdgesToObject = <T extends { id: string }>(
  connection: Connection<T | null | undefined>,
): Record<string, T> => {
  if (!connection) return {};
  return Object.fromEntries(
    getNodes(connection).map((node) => [node.id, node as T]),
  );
};

export const useWorkflowInitialElements = (
  workflowDefinition: SubTypeWorkflowQuery$data['workflowDefinition'],
  statusTemplatesEdges: SubTypeWorkflowQuery$data['statusTemplates'],
  membersEdges: SubTypeWorkflowDependenciesQuery$data['members'],
) => {
  const theme = useTheme<Theme>();

  return useMemo(() => {
    if (!workflowDefinition) return { initialNodes: [], initialEdges: [] };

    const statusTemplates: StatusTemplate = convertEdgesToObject(statusTemplatesEdges);
    // Members contains both users, groups and organizations
    const members: Record<string, { id: string; name: string; entity_type: string }> = {
      ...convertEdgesToObject(membersEdges),
      AUTHOR: { id: 'AUTHOR', name: 'Draft author (org)', entity_type: 'Dynamic from draft' },
      CREATORS: { id: 'CREATORS', name: 'Creators', entity_type: 'Dynamic from draft' },
      ASSIGNEES: { id: 'ASSIGNEES', name: 'Assignees', entity_type: 'Dynamic from draft' },
      PARTICIPANTS: { id: 'PARTICIPANTS', name: 'Participants', entity_type: 'Dynamic from draft' },
    };

    // Populate authorized members
    const parseActions = (actions?: ReadonlyArray<ReadOnlyAction> | null): Action[] => {
      if (!actions) {
        return [];
      }

      return actions.map((action) => {
        if (action.type === 'updateAuthorizedMembers') {
          const rawMembers = (action?.params as { authorized_members?: { id: string; access_right: string; groups_restriction_ids?: string[] }[] })?.authorized_members ?? [];
          return {
            ...action,
            params: {
              authorized_members: authorizedMembersToOptions(
                rawMembers.map((am) => ({
                  ...members[am.id],
                  id: am.id,
                  member_id: am.id,
                  access_right: am.access_right,
                  groups_restriction: (am.groups_restriction_ids ?? []).map((gid) => ({
                    id: gid,
                    name: members[gid]?.name ?? gid,
                  })),
                })),
              ),
            },
          };
        }
        if (action.type === 'asyncBulkAction') {
          // Reverse-map backend asyncBulkAction → frontend shareWithOrganizations / unshareFromOrganizations
          const innerType = (action?.params as { actions?: { type?: string; context?: { values?: string[] } }[] })?.actions?.[0]?.type;
          const orgIds: string[] = (action?.params as { actions?: { type?: string; context?: { values?: string[] } }[] })?.actions?.[0]?.context?.values ?? [];
          const frontendType = innerType === 'UNSHARE' ? 'unshareFromOrganizations' : 'shareWithOrganizations';
          return {
            type: frontendType,
            params: { organizations: orgIds.map((id) => ({ value: id, label: members[id]?.name ?? id })) },
          } as Action;
        }
        if (action.type === 'shareRequestedEntities') {
          const orgIds = (action?.params as { organizations?: string[] })?.organizations ?? [];
          return {
            type: action.type,
            params: { organizations: orgIds.map((id) => ({ value: id, label: id === REQUEST_ACCESS_AUTHOR_KEY ? id : members[id]?.name ?? id })) },
          } as Action;
        }
        return { ...action } as Action;
      });
    };

    // 1. Map states to nodes
    // A draft can reference an id that matches no status template (STATE_NOT_FOUND). Its node shows the raw id,
    // so it stays visible and is kept by autosave, which saves only the nodes drawn
    const unknownTemplate = (statusId: string) => ({ id: statusId, name: statusId, color: '' });
    const stateNodes: Node[] = workflowDefinition.states
      .map(({ statusId, onEnter = [], onExit = [], requestAccessOutcome }) => ({
        id: statusId,
        type: WorkflowNodeType.status,
        data: {
          onEnter: parseActions(onEnter),
          onExit: parseActions(onExit),
          statusTemplate: statusTemplates[statusId] ?? unknownTemplate(statusId),
          ...(requestAccessOutcome ? { requestAccessOutcome } : {}) },
        position: { x: 0, y: 0 },
      }));

    // 2. Map transitions to transition nodes
    const transitionNodes: Node[] = workflowDefinition.transitions
      .map(({ from, to, event, conditions: rawConditions, comment, closingReason, asyncActions = [], syncActions = [] }) => {
        // Migrated transitions come back with `conditions: null`, which a destructuring default would keep:
        // the form only renders the conditions editor for a truthy value.
        const conditions = rawConditions ?? {};
        const fromIds = (Array.isArray(from) ? from : [from]).join(',');
        return {
          id: `${WorkflowNodeType.transition}-${fromIds}-${event}-${to ?? '_unlinked'}`,
          type: WorkflowNodeType.transition,
          data: {
            event,
            conditions,
            comment: (comment ?? CommentMode.disabled) as CommentModeType,
            closingReason: (closingReason ?? CommentMode.disabled) as CommentModeType,
            asyncActions: parseActions((asyncActions ?? []) as ReadonlyArray<ReadOnlyAction>),
            syncActions: parseActions((syncActions ?? []) as ReadonlyArray<ReadOnlyAction>),
          },
          position: { x: 0, y: 0 },
        };
      });

    // 3. Map transitions to edges
    const transitionEdges: Edge[] = workflowDefinition.transitions.flatMap((transition) => {
      const fromArray: string[] = Array.isArray(transition.from) ? [...transition.from] : [transition.from];
      const fromIds = fromArray.join(',');
      const transitionId = `${WorkflowNodeType.transition}-${fromIds}-${transition.event}-${transition.to ?? '_unlinked'}`;
      return [
        ...fromArray.map((fromState) => ({
          id: `e-${fromState}->${transitionId}`,
          type: WorkflowNodeType.transition,
          source: fromState,
          target: transitionId,
        })),
        ...(transition.to != null ? [{
          id: `e-${transitionId}->${transition.to}`,
          type: WorkflowNodeType.transition,
          source: transitionId,
          target: transition.to,
          markerEnd: { type: MarkerType.ArrowClosed, color: theme.palette.chip?.main },
        }] : []),
      ];
    });

    return {
      initialNodes: [...stateNodes, ...transitionNodes],
      initialEdges: [...transitionEdges],
    };
  }, [workflowDefinition, statusTemplatesEdges, membersEdges]);
};
