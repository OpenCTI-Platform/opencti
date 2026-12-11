import { describe, expect, it } from 'vitest';
import { describeViewChanges, hasViewChanges } from './dataTableViewChanges';
import type { ViewDefaults, ViewState } from './dataTableViewState';

const defaults: ViewDefaults = { initialSortBy: 'created_at', initialOrderAsc: false, defaultColumnIds: ['name', 'createdBy', 'created_at'] };
const column = (id: string, visible = true) => ({ id, visible, percentWidth: 20 });
const group = (value: string) => ({ mode: 'and', filters: [{ id: 'f', key: 'entity_type', values: [value], operator: 'eq', mode: 'or' }], filterGroups: [] });
const baseline: ViewState = { filters: group('Report'), columns: [column('name'), column('createdBy')], sortBy: 'name', orderAsc: true, pageSize: 50 };

describe('describeViewChanges', () => {
  it('should not list a column the list cannot display any more as removed', () => {
    const known = { ...defaults, knownColumnIds: ['name', 'createdBy'] };
    const saved: ViewState = { ...baseline, columns: [column('name'), column('attribute:deleted'), column('createdBy')] };
    expect(hasViewChanges(describeViewChanges(baseline, saved, known))).toBe(false);
  });

  it('should find nothing when the list shows the view', () => {
    const changes = describeViewChanges({ ...baseline, filters: group('Report') }, baseline, defaults);
    expect(hasViewChanges(changes)).toBe(false);
  });

  it('should tell the columns added and removed, and the columns only moved', () => {
    const changes = describeViewChanges({ ...baseline, columns: [column('name'), column('confidence'), column('created_at')] }, baseline, defaults);
    expect(changes.columnsAdded).toEqual(['confidence', 'created_at']);
    expect(changes.columnsRemoved).toEqual(['createdBy']);
    const moved = describeViewChanges({ ...baseline, columns: [column('createdBy'), column('name')] }, baseline, defaults);
    expect(moved).toMatchObject({ columnsAdded: [], columnsRemoved: [], columnsReordered: true });
  });

  it('should tell a change of the redirection mode, the default of the list being the one of a view without', () => {
    const withMode: ViewDefaults = { ...defaults, initialRedirectionMode: 'overview' };
    expect(describeViewChanges({ ...baseline, redirectionMode: 'content' }, baseline, withMode).redirectionMode).toBe(true);
    expect(hasViewChanges(describeViewChanges({ ...baseline, redirectionMode: 'overview' }, baseline, withMode))).toBe(false);
  });

  it('should tell the filters, the sort and the rows per page', () => {
    expect(describeViewChanges({ ...baseline, filters: group('Malware') }, baseline, defaults).filters).toBe(true);
    expect(describeViewChanges({ ...baseline, filters: undefined }, baseline, defaults).filters).toBe(true);
    expect(describeViewChanges({ ...baseline, sortBy: 'created_at' }, baseline, defaults).sort).toBe(true);
    expect(describeViewChanges({ ...baseline, pageSize: 100 }, baseline, defaults).pageSize).toBe(true);
  });

  it('should not count the sort by relevance of a search as a change', () => {
    expect(describeViewChanges({ ...baseline, sortBy: '_score', orderAsc: false }, baseline, defaults).sort).toBe(false);
  });

  it('should compare the default columns when a state has none', () => {
    const changes = describeViewChanges({ columns: undefined }, { columns: [column('name')] }, defaults);
    expect(changes.columnsAdded).toEqual(['createdBy', 'created_at']);
  });
});
