import { describe, expect, it } from 'vitest';
import { buildContainerMembersTaskFilters } from './containerMembersTaskFilters';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';

const listFilters: FilterGroup = {
  mode: 'and',
  filters: [{ key: 'created_at', values: ['2026-01-01'], operator: 'gt', mode: 'or' }],
  filterGroups: [],
};
const entityType = { key: 'entity_type', values: ['stix-core-relationship'], operator: 'eq', mode: 'or' };
const members = { key: 'objects', values: ['c1'], operator: 'eq', mode: 'or' };

describe('buildContainerMembersTaskFilters', () => {
  it('select all: keeps the list filters, the entity type and the membership filter', () => {
    expect(buildContainerMembersTaskFilters({
      listFilters,
      containerId: 'c1',
      selectedIds: undefined,
      entityTypes: ['stix-core-relationship'],
    })).toEqual({
      mode: 'and',
      filters: [entityType, members],
      filterGroups: [listFilters],
    });
  });

  it('explicit selection: only the entity type, the membership and the selected ids apply, not the list filters', () => {
    expect(buildContainerMembersTaskFilters({
      listFilters,
      containerId: 'c1',
      selectedIds: ['r1', 'r2'],
      entityTypes: ['stix-core-relationship'],
    })).toEqual({
      mode: 'and',
      filters: [entityType, members, { key: 'ids', values: ['r1', 'r2'], operator: 'eq', mode: 'or' }],
      filterGroups: [],
    });
  });

  it('keeps the membership filter when the list filters were emptied by cleaning', () => {
    expect(buildContainerMembersTaskFilters({
      listFilters: undefined,
      containerId: 'c1',
      selectedIds: undefined,
      entityTypes: ['stix-core-relationship'],
    })).toEqual({
      mode: 'and',
      filters: [entityType, members],
      filterGroups: [],
    });
  });

  it('puts the entity type at the top level, never in a nested group', () => {
    const group = buildContainerMembersTaskFilters({
      listFilters,
      containerId: 'c1',
      selectedIds: undefined,
      entityTypes: ['stix-core-relationship'],
    });
    expect(group.filters.map((f) => f.key)).toContain('entity_type');
  });
});
