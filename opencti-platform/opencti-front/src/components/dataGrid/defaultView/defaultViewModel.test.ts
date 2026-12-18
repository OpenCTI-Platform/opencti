import { describe, expect, it } from 'vitest';
import { fromViewNode, isSameViewContent, parseViewPreferences, toViewAttributes, withListView } from './defaultViewModel';

const columns = [
  { id: 'name', visible: true, percentWidth: 30 },
  { id: 'first_seen', visible: false, percentWidth: 12.5 },
];

describe('view preferences', () => {
  it('reads what the profile holds, and nothing when it holds nothing valid', () => {
    expect(parseViewPreferences(JSON.stringify({ 'view-reports': { default: 'v1' } }))).toEqual({ 'view-reports': { default: 'v1' } });
    ['', null, undefined, 'not json', '[]', '12'].forEach((value) => expect(parseViewPreferences(value)).toEqual({}));
  });

  it('records the view of a list without touching the other lists, and forgets it', () => {
    const preferences = { 'view-reports': { default: 'v1' }, 'view-malwares': { default: 'v2' } };
    expect(withListView(preferences, 'view-reports', 'v3')).toEqual({ 'view-malwares': { default: 'v2' }, 'view-reports': { default: 'v3' } });
    expect(withListView(preferences, 'view-reports', undefined)).toEqual({ 'view-malwares': { default: 'v2' } });
  });
});

describe('the columns and the sort of a view', () => {
  it('goes to the attributes of a view and back', () => {
    const attributes = toViewAttributes({ columns, sort: { sortBy: 'first_seen', orderAsc: false } });
    expect(attributes.order_by).toBe('first_seen');
    expect(attributes.order_mode).toBe('desc');
    expect(fromViewNode({ id: 'v1', ...attributes })).toEqual({ columns, sort: { sortBy: 'first_seen', orderAsc: false } });
  });

  it('saves no sort for a list without sort, and reads the direction of a sort', () => {
    expect(toViewAttributes({ columns, sort: {} })).toMatchObject({ order_by: undefined, order_mode: undefined });
    expect(fromViewNode({ id: 'v1', columns: '[]', order_by: 'name', order_mode: 'asc' }).sort).toEqual({ sortBy: 'name', orderAsc: true });
    expect(fromViewNode({ id: 'v1', columns: '[]', order_by: null, order_mode: null }).sort).toEqual({});
  });

  it('ignores the columns that are malformed, or a view that is not a JSON', () => {
    expect(fromViewNode({ id: 'v1', columns: JSON.stringify([...columns, { id: 12 }, 'name', null]) }).columns).toEqual(columns);
    expect(fromViewNode({ id: 'v1', columns: 'not json' }).columns).toEqual([]);
    expect(fromViewNode({ id: 'v1', columns: '{}' }).columns).toEqual([]);
  });

  it('compares the columns in their order, their width and the sort', () => {
    const content = { columns, sort: { sortBy: 'name', orderAsc: true } };
    expect(isSameViewContent(content, { columns: [...columns], sort: { sortBy: 'name', orderAsc: true } })).toBe(true);
    expect(isSameViewContent(content, { columns: [...columns].reverse(), sort: content.sort })).toBe(false);
    expect(isSameViewContent(content, { columns: [{ ...columns[0], percentWidth: 31 }, columns[1]], sort: content.sort })).toBe(false);
    expect(isSameViewContent(content, { columns, sort: { sortBy: 'name', orderAsc: false } })).toBe(false);
  });
});
