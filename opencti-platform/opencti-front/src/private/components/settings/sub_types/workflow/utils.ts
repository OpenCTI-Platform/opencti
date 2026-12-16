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

// Whether a path of edges leads from the node `from` to the node `to`.
const hasPathTo = (from: string, to: string, edges: Edge[]) => {
  const targets = new Map<string, string[]>();
  edges.forEach((e) => targets.set(e.source, [...(targets.get(e.source) ?? []), e.target]));
  const seen = new Set([from]);
  const queue = [from];
  for (let i = 0; i < queue.length; i += 1) {
    if (queue[i] === to) return true;
    (targets.get(queue[i]) ?? []).filter((id) => !seen.has(id)).forEach((id) => {
      seen.add(id);
      queue.push(id);
    });
  }
  return false;
};

// When the graph holds no status node (empty draft / reset), do NOT fall back to the
// server's initialState: that would carry a stale value into an otherwise empty schema.
// Use the wildcard '*' instead — the backend treats it as a neutral initial state and
// skips state-existence checks for it. This also keeps this function's output aligned
// between handleReset and the autosave effect, preventing a spurious follow-up mutation.
// The backend requires the initial state to be the only status without an incoming edge
// (ROOT_STATE_MISMATCH), so a root that leads to the saved initial state takes over (a status
// connected in front of the flow). The saved initial state stays when it is one of the roots, and
// when no root leads to it: statuses just added and not connected yet do not take over, so validation
// names them instead of every status of the flow. It also stays where the backend does not decide:
// no root (every status is reached by a loop). Otherwise the first root leading to it takes over.
const getInitialState = (nodes: Node[], edges: Edge[], savedInitialState: string | null | undefined) => {
  const statusNodes = nodes.filter((node) => node.type === WorkflowNodeType.status);
  if (statusNodes.length === 0) return '*';
  const statusId = (node: Node) => node.data.statusTemplate?.id;
  const roots = statusNodes.filter(({ id }) => !edges.some((e) => e.target === id));
  if (roots.length === 0) return savedInitialState;
  const savedNode = savedInitialState ? statusNodes.find((n) => statusId(n) === savedInitialState) : undefined;
  if (!savedNode) return statusId(roots[0]);
  if (roots.includes(savedNode)) return statusId(savedNode);
  const leadingRoot = roots.find((root) => hasPathTo(root.id, savedNode.id, edges));
  return statusId(leadingRoot ?? savedNode);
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

/**
 * Status templates that cannot be added again. A node id is the id of the template it was
 * created with and survives a template swap, so both the node id and the current template id
 * are reserved (a new node would reuse the template id as its own id).
 * `ignoreNodeId` is the node being edited: its own template stays selectable.
 */
export const getUsedStatusTemplateIds = (nodes: Node[], ignoreNodeId?: string): string[] => {
  const ids = nodes
    .filter((node) => node.type === WorkflowNodeType.status && node.id !== ignoreNodeId)
    .flatMap((node) => [node.id, node.data.statusTemplate?.id])
    .filter((id): id is string => !!id);
  return [...new Set(ids)];
};
