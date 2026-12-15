import type { Node, Edge } from 'reactflow';
import { AuthorizedMemberOption } from '../../../../../utils/authorizedMembers';
import type { FilterGroup } from '../../../../../utils/filters/filtersHelpers-types';

export type Condition = { field: string; operator: string; value: string }
  | { type: string };

export type Action = {
  type: string;
  params?: unknown;
};

export type RequestAccessOutcome = 'APPROVED' | 'DECLINED';

export type Status = {
  statusTemplate: { id: string; name: string; color: string };
  color?: string;
  onEnter?: Action[];
  onExit?: Action[];
  requestAccessOutcome?: RequestAccessOutcome | null;
};

export enum CommentMode {
  disabled = 'disabled',
  allowed = 'allowed',
  required = 'required',
}
export type CommentModeType = `${CommentMode}`;

export type Transition = {
  event: string;
  asyncActions?: Action[];
  syncActions?: Action[];
  conditions?: { filters: FilterGroup };
  comment?: CommentModeType;
  closingReason?: CommentModeType;
};

export const FEATURE_NAME = 'Workflow';

export const NEW_EVENT_NAME = 'NEW_EVENT';

export const NEW_STATUS_NAME = 'NEW_STATUS';

// Request access exists for Case-Rfi only; the backend rejects the REQUEST_ACCESS scope for any other type.
export const REQUEST_ACCESS_ENTITY_TYPE = 'Case-Rfi';

// Entity types whose legacy statuses never become a workflow (the API refuses to migrate them)
export const NON_MIGRATABLE_ENTITY_TYPES = ['DraftWorkspace', 'stix-core-relationship', 'stix-sighting-relationship'];

// Dynamic organization of a shareRequestedEntities action: the organization of the RFI author, i.e. the requesting one.
export const REQUEST_ACCESS_AUTHOR_KEY = 'AUTHOR';

export enum WorkflowNodeType {
  status = 'status',
  transition = 'transition',
  placeholder = 'placeholder',
}

export enum WorkflowDataType {
  // Actions
  syncActions = 'syncActions',
  onEnter = 'onEnter',
  onExit = 'onExit',
  // Conditions
  conditions = 'conditions',
}

export enum WorkflowActionType {
  updateAuthorizedMembers = 'updateAuthorizedMembers',
  resetAuthorizedMembers = 'resetAuthorizedMembers',
  validateDraft = 'validateDraft',
  shareWithOrganizations = 'shareWithOrganizations',
  unshareFromOrganizations = 'unshareFromOrganizations',
  shareRequestedEntities = 'shareRequestedEntities',
}

// Only the Approved state may share the requested entities: any other state loses the action.
export const withoutShareRequestedEntities = (actions: Action[] = []) => actions.filter((a) => a.type !== WorkflowActionType.shareRequestedEntities);

// The share action must stay the last onEnter action of the Approved state (publish refuses any other order).
export const withShareRequestedEntitiesLast = (actions: Action[] = []) => [
  ...withoutShareRequestedEntities(actions),
  ...actions.filter((a) => a.type === WorkflowActionType.shareRequestedEntities),
];

// Update and reset of authorized members contradict each other on the same transition or status side
export const AUTHORIZED_MEMBERS_EXCLUSIVE_ACTIONS: Partial<Record<WorkflowActionType, WorkflowActionType>> = {
  [WorkflowActionType.updateAuthorizedMembers]: WorkflowActionType.resetAuthorizedMembers,
  [WorkflowActionType.resetAuthorizedMembers]: WorkflowActionType.updateAuthorizedMembers,
};

export const NODE_SIZE = { width: 160, height: 50 };

// Label weight for nodes lit by a hover. A text shadow, not font-weight: a bolder label could
// widen a status chip, and React Flow would then re-measure the node and re-run the layout.
export const HIGHLIGHT_LABEL_SHADOW = '0 0 0.6px currentColor';

const formatActions = (actions: Action[] = []) => {
  return actions.map(({ type, params }) => {
    if (type === 'updateAuthorizedMembers') {
      return {
        type,
        params: { authorized_members: (params as { authorized_members: AuthorizedMemberOption[] }).authorized_members
          .map(({ value, accessRight, groupsRestriction }) => ({
            id: value,
            access_right: accessRight,
            groups_restriction_ids: groupsRestriction?.map((g) => g.value) ?? [],
          })) },
      };
    }
    if (type === 'validateDraft' || type === 'resetAuthorizedMembers') {
      return {
        type,
      };
    }
    if (type === 'shareWithOrganizations') {
      const orgIds = ((params as { organizations?: (string | { value: string })[] })?.organizations ?? []).map((o) => (typeof o === 'string' ? o : o.value));
      return {
        type: 'asyncBulkAction',
        params: {
          scope: 'KNOWLEDGE',
          actions: [{ type: 'SHARE', context: { values: orgIds } }],
          failOnAnyError: true,
        },
      };
    }
    if (type === 'shareRequestedEntities') {
      const orgIds = ((params as { organizations?: (string | { value: string })[] })?.organizations ?? []).map((o) => (typeof o === 'string' ? o : o.value));
      return { type, params: { organizations: orgIds } };
    }
    if (type === 'unshareFromOrganizations') {
      const orgIds = ((params as { organizations?: (string | { value: string })[] })?.organizations ?? []).map((o) => (typeof o === 'string' ? o : o.value));
      return {
        type: 'asyncBulkAction',
        params: {
          scope: 'KNOWLEDGE',
          actions: [{ type: 'UNSHARE', context: { values: orgIds } }],
          failOnAnyError: true,
        },
      };
    }
    return undefined;
  }).filter(Boolean);
};

// When the graph holds no status node (empty draft / reset), do NOT fall back to the
// server's initialState: that would carry a stale value into an otherwise empty schema.
// Use the wildcard '*' instead — the backend treats it as a neutral initial state and
// skips state-existence checks for it. This also keeps this function's output aligned
// between handleReset and the autosave effect, preventing a spurious follow-up mutation.
// The backend requires the initial state to be the only status without an incoming edge
// (ROOT_STATE_MISMATCH), so that status is the initial one when it leads to the saved initial state
// (a status connected in front of the flow). A root that does not lead there, such as a status just
// added and not connected yet, does not take over: the saved initial state stays, so validation
// names that status instead of every status of the flow. The saved initial state is also kept where
// the backend does not decide: no root (every status is reached by a loop), or several roots
// (MULTIPLE_ROOT_STATES) when it is one of them. Otherwise the first root takes over.
const leadsTo = (from: string, to: string, edges: Edge[]) => {
  const seen = new Set([from]);
  const queue = [from];
  while (queue.length) {
    const current = queue.shift() as string;
    if (current === to) return true;
    edges.filter((e) => e.source === current && !seen.has(e.target)).forEach((e) => {
      seen.add(e.target);
      queue.push(e.target);
    });
  }
  return false;
};
const getInitialState = (nodes: Node[], edges: Edge[], savedInitialState: string | null | undefined) => {
  const statusNodes = nodes.filter((node) => node.type === WorkflowNodeType.status);
  if (statusNodes.length === 0) return '*';
  const roots: string[] = statusNodes.filter(({ id }) => !edges.some((e) => e.target === id)).map((n) => n.data.statusTemplate.id);
  const savedNode = savedInitialState ? statusNodes.find((n) => n.data.statusTemplate?.id === savedInitialState) : undefined;
  if (roots.length === 1) {
    const rootNode = statusNodes.find((n) => n.data.statusTemplate?.id === roots[0]);
    const keepSaved = savedNode && rootNode && savedNode !== rootNode && !leadsTo(rootNode.id, savedNode.id, edges);
    return keepSaved ? savedInitialState as string : roots[0];
  }
  const candidates = roots.length ? roots : statusNodes.map((n) => n.data.statusTemplate?.id);
  if (savedInitialState && candidates.includes(savedInitialState)) return savedInitialState;
  return roots[0] || savedInitialState;
};

const transformToWorkflowDefinition = (
  nodes: Node[],
  edges: Edge[],
  workflowDefinition: { readonly id?: string; readonly name?: string; readonly initialState?: string | null } | null | undefined,
) => {
  // 1. Extract States
  const states = nodes.flatMap(({ type, data: { onEnter = [], onExit = [], statusTemplate, requestAccessOutcome } }) => {
    if (type === WorkflowNodeType.status) {
      return [{
        statusId: statusTemplate.id,
        onEnter: formatActions(onEnter),
        onExit: formatActions(onExit),
        ...(requestAccessOutcome ? { requestAccessOutcome: requestAccessOutcome as RequestAccessOutcome } : {}),
      }];
    }
    return [];
  });

  // 2. Extract transitions
  const transitions = nodes.flatMap((node) => {
    if (node.type === WorkflowNodeType.transition) {
      const { event, conditions = {}, comment, closingReason, asyncActions = [], syncActions = [] } = node.data;
      // Find ALL incoming edges (From Status -> This Transition)
      const incomingEdges = edges.filter((e) => e.target === node.id);
      // Find ALL outgoing edges (This Transition -> To Status)
      const outgoingEdges = edges.filter((e) => e.source === node.id);

      // Collect all source state IDs
      const fromStates = incomingEdges
        .map((inEdge) => nodes.find((n) => n.id === inEdge.source)?.data.statusTemplate.id)
        .filter(Boolean) as string[];

      const actionPayload = {
        event,
        conditions: conditions ?? {},
        asyncActions: formatActions(asyncActions),
        syncActions: formatActions(syncActions),
        comment,
        closingReason,
      };

      // Fan out: one SerializedTransition per (from, to) pair.
      // SerializedTransition.from is always a single string — never an array —
      // so the backend's getTransitions(currentState) strict-equality check works correctly.
      const toStates = outgoingEdges.length > 0
        ? outgoingEdges.map((outEdge) => nodes.find((n) => n.id === outEdge.target)?.data.statusTemplate.id || null)
        : [null as string | null];

      return fromStates.flatMap((from) =>
        toStates.map((to) => ({ ...actionPayload, from, to })),
      );
    }
    return [];
  });

  // 3. Identify Initial State
  const initialState = getInitialState(nodes, edges, workflowDefinition?.initialState);

  return {
    id: workflowDefinition?.id,
    name: workflowDefinition?.name,
    initialState,
    states,
    transitions,
  };
};

const isElementStatus = (selectedElement: Node) => (selectedElement?.type === WorkflowNodeType.status || selectedElement?.type === WorkflowNodeType.placeholder);
const isNewElementStatus = (selectedElement: Node) => (selectedElement?.type === WorkflowNodeType.placeholder);

export type TargetStatusExits = { status: string; events: string[] };

// The transitions leaving a status a transition leads to. A closing reason is only allowed into a final status, left by none:
// a transition leading to several statuses is checked against each of them, like the backend does.
const findTargetStatusExits = (transitionId: string, nodes: Node[], edges: Edge[]): TargetStatusExits | undefined => {
  const targets = nodes.filter((node) => node.type === WorkflowNodeType.status
    && edges.some((edge) => edge.source === transitionId && edge.target === node.id));
  for (const target of targets) {
    const events = edges
      .filter((edge) => edge.source === target.id)
      .map((edge) => nodes.find((node) => node.id === edge.target && node.type === WorkflowNodeType.transition)?.data.event)
      .filter((event): event is string => !!event);
    if (events.length > 0) return { status: target.data.statusTemplate?.name ?? target.id, events };
  }
  return undefined;
};

export {
  getInitialState,
  transformToWorkflowDefinition,
  isElementStatus,
  isNewElementStatus,
  findTargetStatusExits,
};
