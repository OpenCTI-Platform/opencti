import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/database/middleware-loader', () => ({
  internalFindByIds: vi.fn(),
}));

import { internalFindByIds } from '../../../../src/database/middleware-loader';
import { convertDashboardIds, convertFilterGroupIds } from '../../../../src/modules/workspace/workspace-utils';
import type { StoreDashboardVariable } from '../../../../src/modules/workspace/workspace-variables-types';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = {} as AuthContext;
const user = {} as AuthUser;
const SECTOR_ID = '11111111-1111-4111-8111-111111111111';
const SECTOR_STIX = 'identity--11111111-1111-4111-8111-111111111111';
const MERGED_STIX = 'identity--22222222-2222-4222-8222-222222222222';
const MARKING_ID = '33333333-3333-4333-8333-333333333333';
const MARKING_STIX = 'marking-definition--33333333-3333-4333-8333-333333333333';
const ENTITIES = {
  [SECTOR_ID]: { internal_id: SECTOR_ID, standard_id: SECTOR_STIX },
  [SECTOR_STIX]: { internal_id: SECTOR_ID, standard_id: SECTOR_STIX },
  // A STIX id kept by the entity it was merged into
  [MERGED_STIX]: { internal_id: SECTOR_ID, standard_id: SECTOR_STIX },
  [MARKING_ID]: { internal_id: MARKING_ID, standard_id: MARKING_STIX },
  [MARKING_STIX]: { internal_id: MARKING_ID, standard_id: MARKING_STIX },
};
const filterOn = (key: string, values: string[]) => ({ mode: 'and', filters: [{ key: [key], values, operator: 'eq', mode: 'or' }], filterGroups: [] });

describe('convertDashboardIds', () => {
  beforeEach(() => {
    vi.mocked(internalFindByIds).mockReset();
    vi.mocked(internalFindByIds).mockImplementation(async (_context, _user, ids) => {
      return Object.fromEntries((ids as string[]).filter((id) => id in ENTITIES).map((id) => [id, ENTITIES[id as keyof typeof ENTITIES]])) as never;
    });
  });

  it('should resolve the ids of the widgets and of the variables in a single lookup', async () => {
    const widgets = [{ dataSelection: [{ filters: filterOn('objectMarking', [MARKING_ID]), dynamicFrom: filterOn('id', [SECTOR_ID]) }] }];
    const variables: StoreDashboardVariable[] = [
      { id: 'v1', name: 'Sector', type: 'entity', entityTypes: ['Sector'], restriction: { mode: 'selection', values: [SECTOR_ID] }, defaultValue: SECTOR_ID },
      { id: 'v2', name: 'Marking', type: 'marking', restriction: { mode: 'filters', filters: filterOn('id', [MARKING_ID]) as never }, defaultValue: null },
      // A text value shaped like an id is not an entity reference
      { id: 'v3', name: 'Text', type: 'text', restriction: { mode: 'none' }, defaultValue: SECTOR_ID },
    ];
    await convertDashboardIds(context, user, widgets, variables, 'internal');
    expect(internalFindByIds).toHaveBeenCalledTimes(1);
    expect(vi.mocked(internalFindByIds).mock.calls[0][2]).toEqual([MARKING_ID, SECTOR_ID]);
    expect(widgets[0].dataSelection[0].filters.filters[0].values).toEqual([MARKING_STIX]);
    expect(widgets[0].dataSelection[0].dynamicFrom.filters[0].values).toEqual([SECTOR_STIX]);
    expect(variables[0]).toMatchObject({ defaultValue: SECTOR_STIX, restriction: { mode: 'selection', values: [SECTOR_STIX] } });
    expect((variables[1].restriction as { filters: { filters: { values: string[] }[] } }).filters.filters[0].values).toEqual([MARKING_STIX]);
    expect(variables[2].defaultValue).toEqual(SECTOR_ID);
  });

  it('should skip a malformed variable of a stored manifest instead of failing', async () => {
    // A custom view export reads the stored manifest as it is: a legacy variables key may hold anything
    const variables = [
      null,
      'x',
      { id: 'v1', type: 'entity' },
      { id: 'v2', type: 'entity', restriction: { mode: 'selection' }, defaultValue: SECTOR_ID },
      { id: 'v3', type: 'entity', restriction: { mode: 'selection', values: [SECTOR_ID, 7] } },
    ] as unknown as StoreDashboardVariable[];
    await expect(convertDashboardIds(context, user, [], variables, 'internal')).resolves.not.toThrow();
    expect((variables[3] as StoreDashboardVariable).defaultValue).toEqual(SECTOR_STIX);
    expect(((variables[4] as StoreDashboardVariable).restriction as { values: unknown[] }).values).toEqual([SECTOR_STIX, 7]);
    await expect(convertDashboardIds(context, user, [], 'not a list' as never, 'internal')).resolves.not.toThrow();
  });

  it('should never keep a value twice in a selection once converted on import', async () => {
    const variables: StoreDashboardVariable[] = [
      { id: 'v1', name: 'Sector', type: 'entity', entityTypes: ['Sector'], restriction: { mode: 'selection', values: [SECTOR_STIX, MERGED_STIX] }, defaultValue: MERGED_STIX },
    ];
    await convertDashboardIds(context, user, [], variables, 'stix');
    expect(variables[0]).toMatchObject({ defaultValue: SECTOR_ID, restriction: { mode: 'selection', values: [SECTOR_ID] } });
  });

  it('should not look anything up without an id to convert', async () => {
    const widgets = [{ dataSelection: [{ filters: filterOn('entity_type', ['Malware']) }] }];
    await convertDashboardIds(context, user, widgets, [], 'internal');
    expect(internalFindByIds).not.toHaveBeenCalled();
    expect(widgets[0].dataSelection[0].filters.filters[0].values).toEqual(['Malware']);
  });

  it.each([
    ['a filter', { key: ['objectLabel'] }],
    ['a regardingOf filter', { key: ['regardingOf'] }],
    ['the id of a regardingOf filter', { key: ['regardingOf'], values: [{ key: 'id' }] }],
    ['the dynamic part of a dynamicRegardingOf filter', { key: ['dynamicRegardingOf'], values: [{ key: 'dynamic' }] }],
    ['the relationship_type of a regardingOf filter', { key: ['regardingOf'], values: [{ key: 'relationship_type' }] }],
    ['the relationship_type of a dynamicRegardingOf filter', { key: ['dynamicRegardingOf'], values: [{ key: 'relationship_type' }] }],
  ])('should refuse %s without values before any lookup', async (_label, filter) => {
    const widgets = [{ dataSelection: [{ filters: { mode: 'and', filters: [filter], filterGroups: [] } }] }];
    await expect(convertDashboardIds(context, user, widgets, [], 'stix')).rejects.toThrowError('Invalid filter, its values must be a list');
    expect(internalFindByIds).not.toHaveBeenCalled();
  });
});

describe('convertFilterGroupIds', () => {
  beforeEach(() => {
    vi.mocked(internalFindByIds).mockReset();
    vi.mocked(internalFindByIds).mockImplementation(async (_context, _user, ids) => {
      return Object.fromEntries((ids as string[]).filter((id) => id in ENTITIES).map((id) => [id, ENTITIES[id as keyof typeof ENTITIES]])) as never;
    });
  });

  it('should convert the values of a filter in place, and report nothing when every id is found', async () => {
    const group = filterOn('objectMarking', [MARKING_ID, 'TLP:CLEAR']);
    expect(await convertFilterGroupIds(context, user, group as never, 'internal')).toEqual({ unresolvedIds: [] });
    expect(group.filters[0].values).toEqual([MARKING_STIX, 'TLP:CLEAR']);
  });

  it('should convert the id of a regardingOf filter and keep its relationship type', async () => {
    const group = {
      mode: 'and',
      filters: [{ key: ['regardingOf'], values: [{ key: 'id', values: [SECTOR_ID] }, { key: 'relationship_type', values: ['targets'] }] }],
      filterGroups: [],
    };
    expect(await convertFilterGroupIds(context, user, group as never, 'internal')).toEqual({ unresolvedIds: [] });
    expect(group.filters[0].values).toEqual([{ key: 'id', values: [SECTOR_STIX] }, { key: 'relationship_type', values: ['targets'] }]);
  });

  it('should keep every subfilter of a regardingOf filter in place, and only change the ids', async () => {
    const group = {
      mode: 'and',
      filters: [{
        key: ['regardingOf'],
        values: [
          { key: 'relationship_type', values: ['targets'] },
          { key: 'id', values: [SECTOR_ID] },
          { key: 'direction_forced', values: [true] },
          { key: 'is_inferred', values: [false] },
        ],
      }],
      filterGroups: [],
    };
    expect(await convertFilterGroupIds(context, user, group as never, 'internal')).toEqual({ unresolvedIds: [] });
    expect(group.filters[0].values).toEqual([
      { key: 'relationship_type', values: ['targets'] },
      { key: 'id', values: [SECTOR_STIX] },
      { key: 'direction_forced', values: [true] },
      { key: 'is_inferred', values: [false] },
    ]);
  });

  it('should ignore the values that are not strings, and leave them untouched', async () => {
    const nested = { mode: 'and', filters: [], filterGroups: [] };
    const group = { mode: 'and', filters: [{ key: ['id'], values: [SECTOR_ID, 7, true, nested] }], filterGroups: [] };
    expect(await convertFilterGroupIds(context, user, group as never, 'internal')).toEqual({ unresolvedIds: [] });
    expect(vi.mocked(internalFindByIds).mock.calls[0][2]).toEqual([SECTOR_ID]);
    expect(group.filters[0].values).toEqual([SECTOR_STIX, 7, true, nested]);
  });

  it('should convert the nested groups, in the other direction too', async () => {
    const group = { mode: 'and', filters: [], filterGroups: [filterOn('objectMarking', [MARKING_STIX]), filterOn('id', [MERGED_STIX])] };
    expect(await convertFilterGroupIds(context, user, group as never, 'stix')).toEqual({ unresolvedIds: [] });
    expect(group.filterGroups[0].filters[0].values).toEqual([MARKING_ID]);
    expect(group.filterGroups[1].filters[0].values).toEqual([SECTOR_ID]);
    expect(internalFindByIds).toHaveBeenCalledTimes(1);
  });

  it('should keep an id that is not found as it is, and return it', async () => {
    const MISSING = '99999999-9999-4999-8999-999999999999';
    const group = { mode: 'and', filters: [], filterGroups: [filterOn('id', [SECTOR_ID, MISSING])] };
    expect(await convertFilterGroupIds(context, user, group as never, 'internal')).toEqual({ unresolvedIds: [MISSING] });
    expect(group.filterGroups[0].filters[0].values).toEqual([SECTOR_STIX, MISSING]);
  });

  it('should not look anything up when there is no id', async () => {
    expect(await convertFilterGroupIds(context, user, filterOn('entity_type', ['Report']) as never, 'internal')).toEqual({ unresolvedIds: [] });
    expect(internalFindByIds).not.toHaveBeenCalled();
  });
});
