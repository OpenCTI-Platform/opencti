import { describe, expect, it } from 'vitest';
import { getDefaultViewState, getViewUrlParam, isSameViewState, stateToViewContent, viewToState, type ViewDefaults, type ViewState } from './dataTableViewState';

const defaults: ViewDefaults = { initialSortBy: 'created_at', initialOrderAsc: false, defaultColumnIds: ['name', 'createdBy', 'created_at'] };
const column = (id: string, visible = true, percentWidth = 20) => ({ id, visible, percentWidth });
const group = (...values: string[]) => ({ mode: 'and', filters: values.length ? [{ id: 'f1', key: 'entity_type', values, operator: 'eq', mode: 'or' }] : [], filterGroups: [] });

describe('viewToState', () => {
  it('should give the filters, columns, sort and rows per page of a view', () => {
    const state = viewToState({
      columns: JSON.stringify([column('name'), column('confidence', false)]),
      filters: JSON.stringify(group('Report')),
      page_size: 50,
      order_by: 'name',
      order_mode: 'desc',
    });
    expect(state.columns).toEqual([column('name'), column('confidence', false)]);
    expect(state.filters?.filters[0]).toMatchObject({ key: 'entity_type', values: ['Report'] });
    expect(state.sortBy).toEqual('name');
    expect(state.orderAsc).toBe(false);
    expect(state.pageSize).toEqual(50);
  });

  it('should rebuild the ids the front uses in the filters', () => {
    const filters = viewToState({ columns: '[]', filters: JSON.stringify({ mode: 'and', filters: [{ key: 'name', values: ['a'] }], filterGroups: [] }) }).filters;
    expect(filters?.filters[0].id).toBeTruthy();
  });

  it('should ignore filters that are not a filter group, never breaking the list', () => {
    expect(viewToState({ columns: '[]', filters: 'not json' }).filters).toBeUndefined();
    expect(viewToState({ columns: '[]', filters: '[]' }).filters).toBeUndefined();
    expect(viewToState({ columns: '[]', filters: null }).filters).toBeUndefined();
  });

  it('should leave the sort and the rows per page of the list when the view has none', () => {
    const state = viewToState({ columns: '[]', order_by: null, order_mode: null, page_size: null });
    expect(state.sortBy).toBeUndefined();
    expect(state.pageSize).toBeUndefined();
  });
});

describe('isSameViewState', () => {
  it('should not take a column the list cannot display any more (a deleted custom field) for a change', () => {
    const known = { ...defaults, knownColumnIds: ['name', 'createdBy', 'created_at'] };
    const saved: ViewState = { columns: [column('name'), column('attribute:deleted'), column('createdBy')] };
    const shown: ViewState = { columns: [column('name'), column('createdBy')] };
    expect(isSameViewState(shown, saved, defaults)).toBe(false);
    expect(isSameViewState(shown, saved, known)).toBe(true);
  });

  const base: ViewState = { filters: group('Report'), columns: [column('name'), column('createdBy')], sortBy: 'name', orderAsc: true, pageSize: 50 };

  it('should find the same state the same, whatever the ids of the filters or the widths of the columns', () => {
    const other: ViewState = { ...base, filters: group('Report'), columns: [column('name', true, 55), column('createdBy', true, 5)] };
    other.filters = { ...group('Report'), filters: [{ ...group('Report').filters[0], id: 'another-id' }] };
    expect(isSameViewState(base, other, defaults)).toBe(true);
  });

  it('should consider no filter, an empty group and an absent group the same', () => {
    expect(isSameViewState({ ...base, filters: undefined }, { ...base, filters: group() }, defaults)).toBe(true);
  });

  it('should find a change of the filters, of the displayed columns or their order, of the sort or of the rows per page', () => {
    expect(isSameViewState(base, { ...base, filters: group('Report', 'Malware') }, defaults)).toBe(false);
    expect(isSameViewState(base, { ...base, filters: undefined }, defaults)).toBe(false);
    expect(isSameViewState(base, { ...base, columns: [column('name'), column('createdBy', false)] }, defaults)).toBe(false);
    expect(isSameViewState(base, { ...base, columns: [column('createdBy'), column('name')] }, defaults)).toBe(false);
    expect(isSameViewState(base, { ...base, sortBy: 'created_at' }, defaults)).toBe(false);
    expect(isSameViewState(base, { ...base, orderAsc: false }, defaults)).toBe(false);
    expect(isSameViewState(base, { ...base, pageSize: 100 }, defaults)).toBe(false);
  });

  it('should not count a hidden column as a change, nor its place', () => {
    const withHidden = { ...base, columns: [column('name'), column('createdBy'), column('created_at', false)] };
    const hiddenFirst = { ...base, columns: [column('created_at', false), column('name'), column('createdBy')] };
    expect(isSameViewState(withHidden, hiddenFirst, defaults)).toBe(true);
  });

  it('should compare no columns to the default columns, and no sort or rows per page to the defaults of the list', () => {
    const asDefaults = getDefaultViewState(defaults);
    const explicit: ViewState = { columns: defaults.defaultColumnIds.map((id) => column(id)), sortBy: 'created_at', orderAsc: false, pageSize: 25 };
    expect(isSameViewState(asDefaults, explicit, defaults)).toBe(true);
    expect(isSameViewState(asDefaults, { ...explicit, orderAsc: true }, defaults)).toBe(false);
  });
});

describe('stateToViewContent', () => {
  const defaultColumns = defaults.defaultColumnIds.map((id) => column(id));

  it('should save the filters without the ids of the front, the columns, the sort and the rows per page', () => {
    const content = stateToViewContent(
      { filters: group('Report'), columns: [column('name')], sortBy: 'name', orderAsc: false, pageSize: 100 },
      defaultColumns,
      () => true,
    );
    expect(JSON.parse(content.filters ?? '{}').filters[0]).not.toHaveProperty('id');
    expect(JSON.parse(content.columns)).toEqual([column('name')]);
    expect(content).toMatchObject({ page_size: 100, order_by: 'name', order_mode: 'desc' });
  });

  it('should save the default columns when the list shows its default columns, and no filters when there are none', () => {
    const content = stateToViewContent({ filters: group() }, defaultColumns, () => true);
    expect(JSON.parse(content.columns)).toEqual(defaultColumns);
    expect(content.filters).toBeUndefined();
    expect(content.order_by).toBeUndefined();
  });

  it('should not save the sort of a column the list cannot sort on', () => {
    const content = stateToViewContent({ sortBy: 'objectLabel', orderAsc: true }, defaultColumns, (id) => id !== 'objectLabel');
    expect(content.order_by).toBeUndefined();
    expect(content.order_mode).toBeUndefined();
  });
});

describe('the redirection mode of a view', () => {
  const withMode: ViewDefaults = { ...defaults, initialRedirectionMode: 'overview' };

  it('should be given by a view, saved with it, and left to the list when the view has none', () => {
    expect(viewToState({ columns: '[]', redirection_mode: 'knowledge' }).redirectionMode).toEqual('knowledge');
    expect(viewToState({ columns: '[]' }).redirectionMode).toBeUndefined();
    expect(stateToViewContent({ redirectionMode: 'content' }, [], () => true).redirection_mode).toEqual('content');
    expect(stateToViewContent({}, [], () => true).redirection_mode).toBeUndefined();
  });

  it('should be a change of the view when it differs from the one of the view, the default of the list being the one of a view without', () => {
    expect(isSameViewState({ redirectionMode: 'knowledge' }, { redirectionMode: 'overview' }, withMode)).toBe(false);
    expect(isSameViewState({ redirectionMode: 'overview' }, {}, withMode)).toBe(true);
    // A list without redirection mode has none to compare
    expect(isSameViewState({}, {}, defaults)).toBe(true);
  });
});

describe('getViewUrlParam', () => {
  it('should keep a saved view in the url, so that a reload or a link opens it', () => {
    expect(getViewUrlParam('v1')).toEqual('v1');
    expect(getViewUrlParam('v1', 'v2')).toEqual('v1');
  });

  it('should keep the default view out of the url, unless the user opens another view first', () => {
    expect(getViewUrlParam('default')).toBeUndefined();
    expect(getViewUrlParam('default', 'v2')).toEqual('default');
  });
});
