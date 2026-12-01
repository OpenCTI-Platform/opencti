import { describe, expect, it } from 'vitest';
import { buildContainerMembersTaskFilters } from './containerMembersTaskFilters';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';

const listFilters: FilterGroup = {
  mode: 'and',
  filters: [{ key: 'entity_type', values: ['stix-core-relationship'], operator: 'eq', mode: 'or' }],
  filterGroups: [],
};

describe('buildContainerMembersTaskFilters', () => {
  it('select all: keeps the list filters and adds the membership filter', () => {
    expect(buildContainerMembersTaskFilters(listFilters, 'c1', undefined)).toEqual({
      mode: 'and',
      filters: [{ key: 'objects', values: ['c1'], operator: 'eq', mode: 'or' }],
      filterGroups: [listFilters],
    });
  });

  it('explicit selection: also restricts to the selected ids', () => {
    expect(buildContainerMembersTaskFilters(listFilters, 'c1', ['r1', 'r2'])).toEqual({
      mode: 'and',
      filters: [
        { key: 'objects', values: ['c1'], operator: 'eq', mode: 'or' },
        { key: 'ids', values: ['r1', 'r2'], operator: 'eq', mode: 'or' },
      ],
      filterGroups: [listFilters],
    });
  });

  it('keeps the membership filter when the list filters were emptied by cleaning', () => {
    expect(buildContainerMembersTaskFilters(undefined, 'c1', ['r1'])).toEqual({
      mode: 'and',
      filters: [
        { key: 'objects', values: ['c1'], operator: 'eq', mode: 'or' },
        { key: 'ids', values: ['r1'], operator: 'eq', mode: 'or' },
      ],
      filterGroups: [],
    });
  });
});
