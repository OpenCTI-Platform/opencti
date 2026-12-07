import { describe, expect, it } from 'vitest';
import '../../../src/modules/index';
import { collectWorkflowReferences, mapWorkflowReferences } from '../../../src/modules/workflow/workflow-references';
import type { WorkflowDefinitionData } from '../../../src/modules/workflow/types/workflow-types';
import { workflowImportSchema } from '../../../src/modules/workflow/workflow-import-schema';

const NEW = '11111111-1111-4111-8111-111111111111';
const DONE = '22222222-2222-4222-8222-222222222222';
const USER = '33333333-3333-4333-8333-333333333333';
const GROUP = '44444444-4444-4444-8444-444444444444';
const ORGANIZATION = '55555555-5555-4555-8555-555555555555';
const LABEL = '66666666-6666-4666-8666-666666666666';
const FILTER_ID = '77777777-7777-4777-8777-777777777777';

const STANDARD_IDS: Record<string, string> = {
  [NEW]: 'status-template--a1111111-1111-4111-8111-111111111111',
  [DONE]: 'status-template--a2222222-2222-4222-8222-222222222222',
  [USER]: 'user--a3333333-3333-4333-8333-333333333333',
  [GROUP]: 'group--a4444444-4444-4444-8444-444444444444',
  [ORGANIZATION]: 'identity--a5555555-5555-4555-8555-555555555555',
  [LABEL]: 'label--a6666666-6666-4666-8666-666666666666',
};
const INTERNAL_IDS = Object.fromEntries(Object.entries(STANDARD_IDS).map(([internalId, standardId]) => [standardId, internalId]));

const definition: WorkflowDefinitionData = {
  initialState: NEW,
  states: [
    {
      statusId: NEW,
      onEnter: [{ type: 'updateAuthorizedMembers', params: { authorized_members: [{ id: USER, access_right: 'admin', groups_restriction_ids: [GROUP] }, { id: 'CREATOR', access_right: 'view' }] } }],
    },
    { statusId: DONE, onExit: [{ type: 'shareRequestedEntities', params: { organizations: [ORGANIZATION, 'AUTHOR'] } }] },
  ],
  transitions: [
    {
      from: [NEW, '*'],
      to: DONE,
      event: 'close',
      asyncActions: [{ type: 'asyncBulkAction', params: { actions: [{ type: 'SHARE', context: { values: [ORGANIZATION] } }] } }],
      conditions: { filters: { mode: 'and', filters: [{ id: FILTER_ID, key: 'objectLabel', values: [LABEL], operator: 'eq' }], filterGroups: [] } } as never,
    },
    { from: DONE, to: null, event: 'archive' },
  ],
};

const isInternalId = (id: string) => id in STANDARD_IDS;
const isStandardId = (id: string) => id in INTERNAL_IDS;

describe('Workflow references', () => {
  it('collects the status templates of the states apart from the ids of the actions and the conditions, never the id of a filter', () => {
    const { statusIds, otherIds } = collectWorkflowReferences(definition, (id) => id.length === 36);
    expect([...statusIds].sort()).toEqual([NEW, DONE].sort());
    expect([...otherIds].sort()).toEqual([USER, GROUP, ORGANIZATION, LABEL].sort());
  });

  it('maps every reference to its standard id and back, leaving the dynamic members, the any state and the filter ids as they are', () => {
    const exported = mapWorkflowReferences(definition, (id) => STANDARD_IDS[id] ?? id, (id) => (isInternalId(id) ? STANDARD_IDS[id] : id));
    expect(exported.initialState).toBe(STANDARD_IDS[NEW]);
    expect(exported.transitions[0].from).toEqual([STANDARD_IDS[NEW], '*']);
    expect(exported.transitions[1].to).toBeNull();
    expect(exported.states?.[0].onEnter?.[0].params).toEqual({
      authorized_members: [{ id: STANDARD_IDS[USER], access_right: 'admin', groups_restriction_ids: [STANDARD_IDS[GROUP]] }, { id: 'CREATOR', access_right: 'view' }],
    });
    expect(exported.states?.[1].onExit?.[0].params).toEqual({ organizations: [STANDARD_IDS[ORGANIZATION], 'AUTHOR'] });
    const { filters } = exported.transitions[0].conditions as never as { filters: { filters: { id: string; values: string[] }[] } };
    expect(filters.filters[0]).toMatchObject({ id: FILTER_ID, values: [STANDARD_IDS[LABEL]] });
    const imported = mapWorkflowReferences(exported, (id) => INTERNAL_IDS[id] ?? id, (id) => (isStandardId(id) ? INTERNAL_IDS[id] : id));
    expect(imported).toEqual(definition);
  });

  it('keeps the free text parameters, the edited attributes and the literal filter values, even when they look like an id', () => {
    const literal: WorkflowDefinitionData = {
      initialState: NEW,
      states: [{ statusId: NEW, onEnter: [{ type: 'log', params: { message: USER } }] }],
      transitions: [{
        from: NEW,
        to: DONE,
        event: 'close',
        asyncActions: [{ type: 'asyncBulkAction', params: { actions: [{ type: 'REPLACE', context: { type: 'ATTRIBUTE', field: 'description', values: [GROUP] } }] } }],
        conditions: { filters: { mode: 'and', filters: [{ id: FILTER_ID, key: 'name', values: [LABEL], operator: 'eq' }], filterGroups: [] } } as never,
      }],
    };
    const { otherIds } = collectWorkflowReferences(literal, (id) => id.length === 36);
    expect([...otherIds]).toEqual([]);
  });

  it('validates the configuration of a bundle', () => {
    const exported = mapWorkflowReferences(definition, (id) => STANDARD_IDS[id] ?? id, (id) => STANDARD_IDS[id] ?? id);
    expect(workflowImportSchema.safeParse({ target_type: 'Report', scope: 'GLOBAL', name: 'Review', definition: exported }).success).toBe(true);
    expect(workflowImportSchema.safeParse({ target_type: 'Report', scope: 'OTHER', definition: exported }).success).toBe(false);
    expect(workflowImportSchema.safeParse({ target_type: 'Report', scope: 'GLOBAL', definition: { states: [] } }).success).toBe(false);
    expect(workflowImportSchema.safeParse({ target_type: 'Report', scope: 'GLOBAL', definition: exported, unknown: true }).success).toBe(false);
  });
});
