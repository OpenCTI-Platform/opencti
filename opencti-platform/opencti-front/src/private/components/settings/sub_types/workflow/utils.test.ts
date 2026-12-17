import { describe, it, expect } from 'vitest';
import {
  transformToWorkflowDefinition,
  isElementStatus,
  isNewElementStatus,
  WorkflowNodeType,
  WorkflowActionType,
  findTargetStatusExits,
  withShareRequestedEntitiesLast,
  getUsedStatusTemplateIds,
} from './utils';
import type { Node, Edge } from 'reactflow';
import { SubTypeWorkflowQuery$data } from '../__generated__/SubTypeWorkflowQuery.graphql';

describe('Workflow utils', () => {
  const mockWorkflowDefinition = {
    id: '1234',
    name: 'Test Workflow',
    initialState: 'state-1',
  } as SubTypeWorkflowQuery$data['workflowDefinition'];

  it('should transform an empty graph without inheriting the server initialState', () => {
    const nodes: Node[] = [];
    const edges: Edge[] = [];
    const result = transformToWorkflowDefinition(nodes, edges, mockWorkflowDefinition);
    expect(result).toEqual({
      id: '1234',
      name: 'Test Workflow',
      initialState: '*',
      states: [],
      transitions: [],
    });
  });

  it('should identify an initial state', () => {
    const nodes: Node[] = [
      { id: 'state-1', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-1', name: 'State 1', color: '#ffffff' } }, position: { x: 0, y: 0 } },
      { id: 'state-2', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-2', name: 'State 2', color: '#ffffff' } }, position: { x: 0, y: 0 } },
    ];
    const edges: Edge[] = [
      { id: 'e1-2', source: 'state-1', target: 'state-2', type: 'smoothstep' },
    ];
    const result = transformToWorkflowDefinition(nodes, edges, mockWorkflowDefinition);
    expect(result.initialState).toBe('state-1');
  });

  describe('initial state after an edit', () => {
    const status = (id: string): Node => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' } }, position: { x: 0, y: 0 } });
    const transition = (id: string): Node => ({ id, type: WorkflowNodeType.transition, data: { event: id }, position: { x: 0, y: 0 } });
    const link = (source: string, target: string): Edge => ({ id: `e-${source}->${target}`, source, target, type: WorkflowNodeType.transition });
    const definition = { ...mockWorkflowDefinition, initialState: 'NEW' } as SubTypeWorkflowQuery$data['workflowDefinition'];
    // NEW -submit-> IN_REVIEW, IN_REVIEW -reject-> NEW, IN_REVIEW -approve-> ANALYZED: every status has an incoming edge.
    const nodes = [status('NEW'), status('IN_REVIEW'), status('ANALYZED'), transition('submit'), transition('reject'), transition('approve')];
    const edges = [link('NEW', 'submit'), link('submit', 'IN_REVIEW'), link('IN_REVIEW', 'reject'), link('reject', 'NEW'), link('IN_REVIEW', 'approve'), link('approve', 'ANALYZED')];

    it('keeps the saved initial state while no status is a root', () => {
      expect(transformToWorkflowDefinition(nodes, edges, definition).initialState).toBe('NEW');
    });

    it('keeps the saved initial state when the only root does not lead to it', () => {
      // approve -> ANALYZED deleted: ANALYZED is the only status without an incoming edge, but it reaches nothing.
      expect(transformToWorkflowDefinition(nodes, edges.filter((e) => e.target !== 'ANALYZED'), definition).initialState).toBe('NEW');
      // A new status added, not connected yet, to a workflow whose statuses all sit in a loop.
      expect(transformToWorkflowDefinition([...nodes, status('ADDED')], edges, definition).initialState).toBe('NEW');
    });

    it('keeps the saved initial state when several new statuses are added, not connected yet', () => {
      expect(transformToWorkflowDefinition([...nodes, status('ADDED'), status('ADDED_TOO')], edges, definition).initialState).toBe('NEW');
    });

    it('takes the only root when it leads to the saved initial state, as the backend requires (ROOT_STATE_MISMATCH)', () => {
      // DRAFT connected in front of NEW in a looped graph.
      expect(transformToWorkflowDefinition([...nodes, status('DRAFT'), transition('start')], [...edges, link('DRAFT', 'start'), link('start', 'NEW')], definition).initialState).toBe('DRAFT');
      // DRAFT connected in front of NEW in a graph where NEW was the root.
      const front = [status('DRAFT'), transition('start'), status('NEW'), transition('analyze'), status('ANALYZED')];
      const frontEdges = [link('DRAFT', 'start'), link('start', 'NEW'), link('NEW', 'analyze'), link('analyze', 'ANALYZED')];
      expect(transformToWorkflowDefinition(front, frontEdges, definition).initialState).toBe('DRAFT');
    });

    it('takes the root that leads to the saved initial state over an unconnected one added before it', () => {
      const withAdded = [...nodes, status('ADDED'), status('DRAFT'), transition('start')];
      expect(transformToWorkflowDefinition(withAdded, [...edges, link('DRAFT', 'start'), link('start', 'NEW')], definition).initialState).toBe('DRAFT');
    });

    it('keeps the saved initial state when it is one of several roots', () => {
      const twoRoots = [status('DRAFT'), status('NEW'), transition('analyze'), status('ANALYZED')];
      expect(transformToWorkflowDefinition(twoRoots, [link('NEW', 'analyze'), link('analyze', 'ANALYZED')], definition).initialState).toBe('NEW');
    });

    it('falls back to the first status without an incoming edge once the saved one is gone', () => {
      const withoutNew = nodes.filter((n) => n.id !== 'NEW');
      const result = transformToWorkflowDefinition(withoutNew, edges.filter((e) => e.source !== 'NEW' && e.target !== 'NEW' && e.target !== 'ANALYZED'), definition);
      // IN_REVIEW still has an incoming edge (from submit); ANALYZED is the first status without one.
      expect(result.initialState).toBe('ANALYZED');
    });
  });

  it('should transform a simple graph with states and transitions', () => {
    const nodes: Node[] = [
      { id: 'state-1', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-1', name: 'State 1', color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } },
      { id: 'trans-1', type: WorkflowNodeType.transition, data: { event: 'start' }, position: { x: 0, y: 0 } },
      { id: 'state-2', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-2', name: 'State 2', color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } },
    ];
    const edges: Edge[] = [
      { id: 'e1', source: 'state-1', target: 'trans-1', type: 'smoothstep' },
      { id: 'e2', source: 'trans-1', target: 'state-2', type: 'smoothstep' },
    ];
    const result = transformToWorkflowDefinition(nodes, edges, mockWorkflowDefinition);
    expect(result.states.length).toBe(2);
    expect(result.transitions.length).toBe(1);
    expect(result.transitions[0]).toEqual({
      from: 'state-1',
      to: 'state-2',
      event: 'start',
      comment: undefined,
      conditions: {},
      asyncActions: [],
      syncActions: [],
    });
  });

  it('should handle transitions with no target', () => {
    const nodes: Node[] = [
      { id: 'state-1', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-1', name: 'State 1', color: '#ffffff' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } },
      { id: 'trans-1', type: WorkflowNodeType.transition, data: { event: 'end' }, position: { x: 0, y: 0 } },
    ];
    const edges: Edge[] = [
      { id: 'e1', source: 'state-1', target: 'trans-1', type: 'smoothstep' },
    ];
    const result = transformToWorkflowDefinition(nodes, edges, mockWorkflowDefinition);
    expect(result.transitions.length).toBe(1);
    expect(result.transitions[0]).toEqual({
      from: 'state-1',
      to: null,
      event: 'end',
      comment: undefined,
      conditions: {},
      asyncActions: [],
      syncActions: [],
    });
  });

  it('should format actions correctly', () => {
    const nodes: Node[] = [
      {
        id: 'state-1',
        type: WorkflowNodeType.status,
        data: {
          statusTemplate: { id: 'state-1', name: 'State 1', color: '#ffffff' },
          onEnter: [
            {
              type: WorkflowActionType.updateAuthorizedMembers,
              params: { authorized_members: [{ value: 'user-1', accessRight: 'edit', groupsRestriction: [{ value: 'group-1' }] }] },
            },
          ],
          onExit: [{ type: WorkflowActionType.validateDraft }, { type: WorkflowActionType.resetAuthorizedMembers, params: { ignored: true } }],
        },
        position: { x: 0, y: 0 },
      },
    ];
    const result = transformToWorkflowDefinition(nodes, [], mockWorkflowDefinition);
    expect(result.states[0].onEnter).toEqual([
      {
        type: 'updateAuthorizedMembers',
        params: { authorized_members: [{ id: 'user-1', access_right: 'edit', groups_restriction_ids: ['group-1'] }] },
      },
    ]);
    expect(result.states[0].onExit).toEqual([{ type: 'validateDraft' }, { type: 'resetAuthorizedMembers' }]);
  });

  it('should fan out multiple-source transitions into one entry per source state', () => {
    const nodes: Node[] = [
      { id: 'state-1', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-1' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } },
      { id: 'state-2', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-2' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } },
      { id: 'state-reject', type: WorkflowNodeType.status, data: { statusTemplate: { id: 'state-reject' }, onEnter: [], onExit: [] }, position: { x: 0, y: 0 } },
      { id: 'trans-reject', type: WorkflowNodeType.transition, data: { event: 'reject', conditions: {}, actions: [], asyncActions: [], syncActions: [] }, position: { x: 0, y: 0 } },
    ];
    const edges: Edge[] = [
      // Both state-1 and state-2 feed into the same "reject" transition node
      { id: 'e1', source: 'state-1', target: 'trans-reject', type: 'smoothstep' },
      { id: 'e2', source: 'state-2', target: 'trans-reject', type: 'smoothstep' },
      { id: 'e3', source: 'trans-reject', target: 'state-reject', type: 'smoothstep' },
    ];
    const result = transformToWorkflowDefinition(nodes, edges, mockWorkflowDefinition);
    // Must produce two separate transitions rather than one with from: ['state-1', 'state-2']
    expect(result.transitions).toHaveLength(2);
    expect(result.transitions).toEqual(expect.arrayContaining([
      expect.objectContaining({ from: 'state-1', to: 'state-reject', event: 'reject' }),
      expect.objectContaining({ from: 'state-2', to: 'state-reject', event: 'reject' }),
    ]));
  });

  it('should correctly identify element types', () => {
    const statusNode: Node = { id: '1', type: WorkflowNodeType.status, data: {}, position: { x: 0, y: 0 } };
    const placeholderNode: Node = { id: '2', type: WorkflowNodeType.placeholder, data: {}, position: { x: 0, y: 0 } };
    const transitionNode: Node = { id: '3', type: WorkflowNodeType.transition, data: {}, position: { x: 0, y: 0 } };

    expect(isElementStatus(statusNode)).toBe(true);
    expect(isElementStatus(placeholderNode)).toBe(true);
    expect(isElementStatus(transitionNode)).toBe(false);

    expect(isNewElementStatus(statusNode)).toBe(false);
    expect(isNewElementStatus(placeholderNode)).toBe(true);
    expect(isNewElementStatus(transitionNode)).toBe(false);
  });

  describe('request access', () => {
    const status = (id: string, data: Record<string, unknown> = {}): Node => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name: id, color: '#ffffff' }, ...data }, position: { x: 0, y: 0 } });

    it('serializes requestAccessOutcome only on marked states', () => {
      const nodes = [status('NEW'), status('APPROVED_ID', { requestAccessOutcome: 'APPROVED' }), status('DECLINED_ID', { requestAccessOutcome: 'DECLINED' })];
      const { states } = transformToWorkflowDefinition(nodes, [], mockWorkflowDefinition);
      expect(states.find((s) => s.statusId === 'NEW')).not.toHaveProperty('requestAccessOutcome');
      expect(states.find((s) => s.statusId === 'APPROVED_ID')?.requestAccessOutcome).toBe('APPROVED');
      expect(states.find((s) => s.statusId === 'DECLINED_ID')?.requestAccessOutcome).toBe('DECLINED');
    });

    it('serializes a shareRequestedEntities action to organization ids', () => {
      const nodes = [status('APPROVED_ID', {
        requestAccessOutcome: 'APPROVED',
        onEnter: [{ type: WorkflowActionType.shareRequestedEntities, params: { organizations: [{ value: 'AUTHOR', label: 'Author' }, 'org-2'] } }],
      })];
      const { states } = transformToWorkflowDefinition(nodes, [], mockWorkflowDefinition);
      expect(states[0].onEnter).toEqual([{ type: 'shareRequestedEntities', params: { organizations: ['AUTHOR', 'org-2'] } }]);
    });
  });
});

describe('findTargetStatusExits', () => {
  const status = (id: string, name: string) => ({ id, type: WorkflowNodeType.status, data: { statusTemplate: { id, name, color: '' } }, position: { x: 0, y: 0 } }) as Node;
  const transition = (id: string, event: string) => ({ id, type: WorkflowNodeType.transition, data: { event }, position: { x: 0, y: 0 } }) as Node;
  const edge = (source: string, target: string) => ({ id: `${source}->${target}`, source, target }) as Edge;
  const nodes = [status('open', 'Open'), status('closed', 'Closed'), transition('t-close', 'close'), transition('t-reopen', 'reopen'),
    { id: 'placeholder-open', type: WorkflowNodeType.placeholder, data: {}, position: { x: 0, y: 0 } } as Node];

  it('returns nothing for a transition into a final status', () => {
    const edges = [edge('open', 't-close'), edge('t-close', 'closed'), edge('closed', 'placeholder-closed')];
    expect(findTargetStatusExits('t-close', nodes, edges)).toBeUndefined();
  });

  it('names the target status and the transitions that leave it', () => {
    const edges = [edge('open', 't-close'), edge('t-close', 'closed'), edge('closed', 't-reopen'), edge('t-reopen', 'open')];
    expect(findTargetStatusExits('t-close', nodes, edges)).toEqual({ status: 'Closed', events: ['reopen'] });
  });

  it('checks every status a transition leads to', () => {
    const fanOut = [...nodes, status('review', 'Review')];
    const edges = [edge('open', 't-close'), edge('t-close', 'closed'), edge('t-close', 'review'), edge('review', 't-reopen'), edge('t-reopen', 'open')];
    expect(findTargetStatusExits('t-close', fanOut, edges)).toEqual({ status: 'Review', events: ['reopen'] });
  });

  it('returns nothing for a transition without a target status', () => {
    expect(findTargetStatusExits('t-close', nodes, [edge('open', 't-close')])).toBeUndefined();
  });
});

describe('withShareRequestedEntitiesLast', () => {
  const share = { type: WorkflowActionType.shareRequestedEntities, params: {} } as never;
  const members = { type: WorkflowActionType.updateAuthorizedMembers, params: {} } as never;

  it('moves the share action after the other actions', () => {
    expect(withShareRequestedEntitiesLast([share, members])).toEqual([members, share]);
  });

  it('keeps a list without share unchanged', () => {
    expect(withShareRequestedEntitiesLast([members])).toEqual([members]);
    expect(withShareRequestedEntitiesLast(undefined)).toEqual([]);
  });
});

describe('getUsedStatusTemplateIds', () => {
  const statusNode = (id: string): Node => ({ id, type: WorkflowNodeType.status, position: { x: 0, y: 0 }, data: { statusTemplate: { id } } });
  const placeholder: Node = { id: 'new', type: WorkflowNodeType.placeholder, position: { x: 0, y: 0 }, data: {} };

  it('lists the status templates already in the workflow, ignoring placeholders', () => {
    expect(getUsedStatusTemplateIds([statusNode('a'), statusNode('b'), placeholder])).toEqual(['a', 'b']);
  });

  it('leaves out the node being edited so its own template stays selectable', () => {
    expect(getUsedStatusTemplateIds([statusNode('a'), statusNode('b')], 'a')).toEqual(['b']);
  });

  it('also reserves the node id of a status whose template was swapped, since a new node would reuse it', () => {
    const swapped: Node = { id: 'a', type: WorkflowNodeType.status, position: { x: 0, y: 0 }, data: { statusTemplate: { id: 'c' } } };
    expect(getUsedStatusTemplateIds([swapped, statusNode('b')])).toEqual(['a', 'c', 'b']);
  });
});
