import { renderHook } from '@testing-library/react';
import { MarkerType, Node } from 'reactflow';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SubTypeWorkflowQuery$data } from '../../__generated__/SubTypeWorkflowQuery.graphql';
import { SubTypeWorkflowDependenciesQuery$data } from '../../__generated__/SubTypeWorkflowDependenciesQuery.graphql';
import { transformToWorkflowDefinition, WorkflowNodeType } from '../utils';
import { useWorkflowInitialElements } from './useWorkflowInitialElements';

vi.mock('@mui/material/styles', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mui/material/styles')>()),
  useTheme: () => ({
    palette: {
      chip: { main: '#00bcd4' },
    },
  }),
}));

vi.mock('../../../../../../utils/authorizedMembers', () => ({
  authorizedMembersToOptions: vi.fn((members: unknown) => members),
}));

vi.mock('../../../../../../utils/connection', () => ({
  getNodes: <T>(connection: { edges?: ReadonlyArray<{ node: T } | null> | null }): T[] => {
    return (connection?.edges ?? [])
      .map((edge) => edge?.node)
      .filter((node): node is T => node !== null && node !== undefined);
  },
}));

describe('useWorkflowInitialElements', () => {
  // 1. Strictly Typed Mock Data
  const mockStatusTemplates: SubTypeWorkflowQuery$data['statusTemplates'] = {
    edges: [
      { node: { id: 'status-open', name: 'Open', color: 'blue' } },
      { node: { id: 'status-closed', name: 'Closed', color: 'red' } },
    ],
  };

  const mockMembers: SubTypeWorkflowDependenciesQuery$data['members'] = {
    edges: [
      { node: { id: 'user-1', name: 'John Doe', entity_type: 'User' } },
      { node: { id: 'group-1', name: 'Analysts', entity_type: 'Group' } },
    ],
  };

  const mockWorkflowDefinition: SubTypeWorkflowQuery$data['workflowDefinition'] = {
    id: 'workflow-1',
    name: 'Sample Workflow',
    published: false,
    hasPublishedVersion: false,
    errors: [],
    initialState: 'status-open',
    states: [
      {
        statusId: 'status-open',
        workflowStatusId: null,
        order: 0,
        requestAccessOutcome: null,
        onEnter: [
          {
            type: 'updateAuthorizedMembers',
            params: {
              authorized_members: [
                { id: 'user-1', name: 'John Doe', entity_type: 'User', access_right: 'admin' },
              ],
            },
          },
        ],
        onExit: [],
      },
    ],
    transitions: [
      {
        from: ['status-open'],
        to: 'status-closed',
        event: 'close_event',
        conditions: {},
        comment: null,
        closingReason: null,
        asyncActions: [],
        syncActions: [],
      },
    ],
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should return empty arrays if workflowDefinition is null', () => {
    const { result } = renderHook(() =>
      useWorkflowInitialElements(null, null, null),
    );

    expect(result.current.initialNodes).toEqual([]);
    expect(result.current.initialEdges).toEqual([]);
  });

  it('should transform states into status nodes', () => {
    const { result } = renderHook(() =>
      useWorkflowInitialElements(mockWorkflowDefinition, mockStatusTemplates, mockMembers),
    );

    const statusNodes = result.current.initialNodes.filter(
      (n: Node): n is Node => n.type === WorkflowNodeType.status,
    );

    expect(statusNodes).toHaveLength(1);
    expect(statusNodes[0]).toMatchObject({
      id: 'status-open',
      type: WorkflowNodeType.status,
    });

    expect(statusNodes[0].data.statusTemplate).toEqual({
      id: 'status-open',
      name: 'Open',
      color: 'blue',
    });
  });

  it('should keep a state whose status template does not exist, so autosave does not drop it', () => {
    // A draft can be saved with an id that matches no status template (STATE_NOT_FOUND)
    const defWithUnknownState: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      states: [...mockWorkflowDefinition!.states, { statusId: 'not-a-template', workflowStatusId: null, order: null, requestAccessOutcome: null, onEnter: null, onExit: null }],
    };

    const { result } = renderHook(() =>
      useWorkflowInitialElements(defWithUnknownState, mockStatusTemplates, mockMembers),
    );

    const unknownNode = result.current.initialNodes.find((n: Node) => n.id === 'not-a-template');
    expect(unknownNode?.data.statusTemplate).toEqual({ id: 'not-a-template', name: 'not-a-template', color: '' });
    const saved = transformToWorkflowDefinition(result.current.initialNodes, result.current.initialEdges, defWithUnknownState);
    expect(saved.states.map((state) => state.statusId)).toContain('not-a-template');
  });

  it('should transform transitions into one node and two edges', () => {
    const { result } = renderHook(() =>
      useWorkflowInitialElements(mockWorkflowDefinition, mockStatusTemplates, mockMembers),
    );

    const transitionNodes = result.current.initialNodes.filter(
      (n: Node): n is Node => n.type === WorkflowNodeType.transition,
    );
    const transitionEdges = result.current.initialEdges;

    expect(transitionNodes).toHaveLength(1);
    expect(transitionNodes[0].id).toBe(`${WorkflowNodeType.transition}-status-open-close_event-status-closed`);

    expect(transitionEdges).toHaveLength(2);
    expect(transitionEdges[0].source).toBe('status-open');
    expect(transitionEdges[1].markerEnd).toEqual({
      type: MarkerType.ArrowClosed,
      color: '#00bcd4',
    });
  });

  it('should default conditions to an empty object when the API returns null (migrated transitions)', () => {
    const migratedDefinition: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      transitions: [{ ...mockWorkflowDefinition!.transitions[0], conditions: null }],
    };
    const { result } = renderHook(() =>
      useWorkflowInitialElements(migratedDefinition, mockStatusTemplates, mockMembers),
    );

    const transitionNode = result.current.initialNodes.find((n: Node) => n.type === WorkflowNodeType.transition);
    expect(transitionNode?.data.conditions).toEqual({});
  });

  it('should enrich authorized members actions with member data', () => {
    const { result } = renderHook(() =>
      useWorkflowInitialElements(mockWorkflowDefinition, mockStatusTemplates, mockMembers),
    );

    const node = result.current.initialNodes.find((n: Node) => n.id === 'status-open');
    const action = node?.data.onEnter[0];

    expect(action.type).toBe('updateAuthorizedMembers');
    expect(action.params.authorized_members[0]).toMatchObject({
      id: 'user-1',
      name: 'John Doe',
      access_right: 'admin',
    });
  });

  it('should map groups_restriction_ids to groups_restriction using groups lookup', () => {
    const defWithGroupRestriction: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      states: [
        {
          statusId: 'status-open',
          workflowStatusId: null,
          order: 0,
          requestAccessOutcome: null,
          onEnter: [
            {
              type: 'updateAuthorizedMembers',
              params: {
                authorized_members: [
                  { id: 'user-1', access_right: 'view', groups_restriction_ids: ['group-1'] },
                ],
              },
            },
          ],
          onExit: [],
        },
      ],
    };

    const { result } = renderHook(() =>
      useWorkflowInitialElements(defWithGroupRestriction, mockStatusTemplates, mockMembers),
    );

    const node = result.current.initialNodes.find((n: Node) => n.id === 'status-open');
    const action = node?.data.onEnter[0];

    expect(action.type).toBe('updateAuthorizedMembers');
    expect(action.params.authorized_members[0]).toMatchObject({
      id: 'user-1',
      access_right: 'view',
      groups_restriction: [{ id: 'group-1', name: 'Analysts' }],
    });
  });

  describe('request access', () => {
    const requestAccessDefinition: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      states: [
        { statusId: 'status-open', workflowStatusId: null, order: 0, onEnter: [], onExit: [], requestAccessOutcome: null },
        {
          statusId: 'status-closed',
          workflowStatusId: null,
          order: 1,
          onEnter: [{ type: 'shareRequestedEntities', params: { organizations: ['AUTHOR', 'org-1'] } }],
          onExit: [],
          requestAccessOutcome: 'APPROVED',
        },
      ],
      transitions: [],
    };
    const membersWithOrg: SubTypeWorkflowDependenciesQuery$data['members'] = {
      edges: [...mockMembers!.edges, { node: { id: 'org-1', name: 'Org One', entity_type: 'Organization' } }],
    };

    it('carries requestAccessOutcome onto the status node data', () => {
      const { result } = renderHook(() => useWorkflowInitialElements(requestAccessDefinition, mockStatusTemplates, membersWithOrg));
      expect(result.current.initialNodes.find((n: Node) => n.id === 'status-closed')?.data.requestAccessOutcome).toBe('APPROVED');
      expect(result.current.initialNodes.find((n: Node) => n.id === 'status-open')?.data.requestAccessOutcome).toBeUndefined();
    });

    it('turns the organization ids of a shareRequestedEntities action into options', () => {
      const { result } = renderHook(() => useWorkflowInitialElements(requestAccessDefinition, mockStatusTemplates, membersWithOrg));
      const action = result.current.initialNodes.find((n: Node) => n.id === 'status-closed')?.data.onEnter[0];
      expect(action.type).toBe('shareRequestedEntities');
      expect(action.params.organizations).toEqual([
        { value: 'AUTHOR', label: 'AUTHOR' },
        { value: 'org-1', label: 'Org One' },
      ]);
    });

    it('utils round-trips requestAccessOutcome', () => {
      const { result } = renderHook(() => useWorkflowInitialElements(requestAccessDefinition, mockStatusTemplates, membersWithOrg));
      const { states } = transformToWorkflowDefinition(result.current.initialNodes, result.current.initialEdges, requestAccessDefinition);
      expect(states).toEqual([
        { statusId: 'status-open', onEnter: [], onExit: [] },
        {
          statusId: 'status-closed',
          onEnter: [{ type: 'shareRequestedEntities', params: { organizations: ['AUTHOR', 'org-1'] } }],
          onExit: [],
          requestAccessOutcome: 'APPROVED',
        },
      ]);
    });
  });

  it('should recompute only when workflowDefinition changes', () => {
    interface HookProps {
      def: SubTypeWorkflowQuery$data['workflowDefinition'];
    }

    const { result, rerender } = renderHook(
      ({ def }: HookProps) =>
        useWorkflowInitialElements(def, mockStatusTemplates, mockMembers),
      { initialProps: { def: mockWorkflowDefinition } },
    );

    const firstResult = result.current;

    rerender({ def: mockWorkflowDefinition });
    expect(result.current).toBe(firstResult);

    const newDef: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      states: [],
      errors: [],
      published: false,
    };
    rerender({ def: newDef });
    expect(result.current).not.toBe(firstResult);
  });

  it('should reverse-map asyncBulkAction SHARE to shareWithOrganizations action', () => {
    const orgId = 'org-a';
    const defWithShare: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      transitions: [
        {
          from: ['status-open'],
          to: 'status-closed',
          event: 'share_event',
          conditions: {},
          comment: null,
          closingReason: null,
          asyncActions: [
            {
              type: 'asyncBulkAction',
              params: {
                scope: 'KNOWLEDGE',
                actions: [{ type: 'SHARE', context: { values: [orgId] } }],
              },
            },
          ],
          syncActions: [],
        },
      ],
    };

    const membersWithOrg: SubTypeWorkflowDependenciesQuery$data['members'] = {
      edges: [
        ...mockMembers.edges ?? [],
        { node: { id: orgId, name: 'Org Alpha', entity_type: 'Organization' } },
      ],
    };

    const { result } = renderHook(() =>
      useWorkflowInitialElements(defWithShare, mockStatusTemplates, membersWithOrg),
    );

    const transitionNode = result.current.initialNodes.find((n: Node) => n.type === WorkflowNodeType.transition);
    const action = transitionNode?.data.asyncActions[0];
    expect(action.type).toBe('shareWithOrganizations');
    expect(action.params.organizations[0]).toMatchObject({ value: orgId, label: 'Org Alpha' });
  });

  it('should reverse-map asyncBulkAction UNSHARE to unshareFromOrganizations action', () => {
    const orgId = 'org-b';
    const defWithUnshare: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      transitions: [
        {
          from: ['status-open'],
          to: 'status-closed',
          event: 'unshare_event',
          conditions: {},
          comment: null,
          closingReason: null,
          asyncActions: [
            {
              type: 'asyncBulkAction',
              params: {
                scope: 'KNOWLEDGE',
                actions: [{ type: 'UNSHARE', context: { values: [orgId] } }],
              },
            },
          ],
          syncActions: [],
        },
      ],
    };

    const { result } = renderHook(() =>
      useWorkflowInitialElements(defWithUnshare, mockStatusTemplates, mockMembers),
    );

    const transitionNode = result.current.initialNodes.find((n: Node) => n.type === WorkflowNodeType.transition);
    const action = transitionNode?.data.asyncActions[0];
    expect(action.type).toBe('unshareFromOrganizations');
  });

  it('should return empty arrays when workflowDefinition is undefined', () => {
    const { result } = renderHook(() =>
      useWorkflowInitialElements(undefined as never, mockStatusTemplates, mockMembers),
    );
    expect(result.current.initialNodes).toEqual([]);
    expect(result.current.initialEdges).toEqual([]);
  });

  it('should not create an outgoing edge when transition.to is null', () => {
    const defWithNullTo: SubTypeWorkflowQuery$data['workflowDefinition'] = {
      ...mockWorkflowDefinition!,
      transitions: [{
        from: ['status-open'],
        to: null,
        event: 'draft_event',
        conditions: {},
        comment: null,
        closingReason: null,
        asyncActions: [],
        syncActions: [],
      }],
    };

    const { result } = renderHook(() =>
      useWorkflowInitialElements(defWithNullTo, mockStatusTemplates, mockMembers),
    );

    const transitionEdges = result.current.initialEdges;
    // Only the incoming edge (from status-open → transition node), no outgoing edge
    expect(transitionEdges).toHaveLength(1);
    expect(transitionEdges[0].source).toBe('status-open');
    expect(transitionEdges[0].target).toContain('_unlinked');
  });
});
