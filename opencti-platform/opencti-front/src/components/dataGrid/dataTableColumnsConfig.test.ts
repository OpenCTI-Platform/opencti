import { describe, expect, it, vi } from 'vitest';
import {
  browserListColumnConfig,
  computeVisibleWidthRatio,
  isSameListColumnConfig,
  isWaitingForColumns,
  resolveStoredColumnsConfig,
  toListColumnConfig,
} from './dataTableColumnsConfig';
import type { DataTableColumns } from './dataTableTypes';

const columns = [
  { id: 'select', visible: true },
  { id: 'name', visible: true, percentWidth: 40, order: 0 },
  { id: 'objectLabel', visible: false, percentWidth: 30, order: 1 },
  { id: 'objectAssignee', visible: true, percentWidth: 10.123, order: 2 },
  { id: 'navigate', visible: true },
] as DataTableColumns;

describe('dataTableColumnsConfig', () => {
  it('keeps the data columns in their order, with their visibility and width', () => {
    expect(toListColumnConfig(columns)).toEqual([
      { id: 'name', visible: true, percentWidth: 40 },
      { id: 'objectLabel', visible: false, percentWidth: 30 },
      { id: 'objectAssignee', visible: true, percentWidth: 10.12 },
    ]);
  });

  it('enlarges the visible columns to fill the table when some are hidden', () => {
    // About 50% visible: each visible column is about twice as wide
    expect(computeVisibleWidthRatio(columns)).toBeCloseTo(100 / 50.123);
    // More than 100%: the table scrolls horizontally instead
    expect(computeVisibleWidthRatio(columns.map((c) => ({ ...c, visible: true, percentWidth: c.percentWidth && 40 })))).toBe(1);
  });

  it('rebuilds the configuration kept by the browser, added columns included, in the order displayed', () => {
    const stored = {
      select: { percentWidth: 0 },
      name: { percentWidth: 30, visible: true, index: 1 },
      first_seen: { percentWidth: 12, index: 2 },
      objectLabel: { percentWidth: 20, visible: false, index: 0 },
    };
    expect(browserListColumnConfig(stored)).toEqual([
      { id: 'objectLabel', visible: false, percentWidth: 20 },
      { id: 'name', visible: true, percentWidth: 30 },
      { id: 'first_seen', visible: true, percentWidth: 12 },
    ]);
    expect(browserListColumnConfig({})).toBeUndefined();
  });

  it('compares configurations', () => {
    const config = toListColumnConfig(columns);
    expect(isSameListColumnConfig(config, toListColumnConfig(columns))).toBe(true);
    expect(isSameListColumnConfig(config, config.slice(1))).toBe(false);
  });

  describe('resolveStoredColumnsConfig', () => {
    const shown = [{ id: 'name', visible: true, percentWidth: 40 }];
    const kept = [{ id: 'name', visible: true, percentWidth: 20 }, { id: 'objectLabel', visible: false, percentWidth: 10 }];

    it('rebuilds the columns from the ones displayed', () => {
      expect(resolveStoredColumnsConfig({ current: shown, isFirstDisplay: false, getFirstDisplay: () => kept })).toEqual(shown);
      expect(resolveStoredColumnsConfig({ current: shown, isFirstDisplay: true, getFirstDisplay: () => kept })).toEqual(shown);
    });

    it('uses the columns kept for the list for the first display only', () => {
      expect(resolveStoredColumnsConfig({ current: undefined, isFirstDisplay: true, getFirstDisplay: () => kept })).toEqual(kept);
    });

    it('falls back to the platform default, not to the columns kept, once the default columns were shown', () => {
      // The list is rebuilt when its parent renders again, just after the default columns were shown
      const getFirstDisplay = vi.fn(() => kept);
      expect(resolveStoredColumnsConfig({ current: undefined, isFirstDisplay: false, getFirstDisplay })).toBeUndefined();
      expect(getFirstDisplay).not.toHaveBeenCalled();
    });
  });
});

describe('isWaitingForColumns', () => {
  const defaultColumnIds = ['name', 'created_at'];
  const base = { isViewLoading: false, areAttributesLoading: true, hasSavedView: false, keptColumns: undefined, defaultColumnIds };
  const config = (...ids: string[]) => ids.map((id) => ({ id, visible: true, percentWidth: 10 }));

  it('does not wait for the attributes when only the default columns are kept (the list shows at once, as without the feature)', () => {
    expect(isWaitingForColumns(base)).toBe(false);
    expect(isWaitingForColumns({ ...base, keptColumns: config('created_at', 'name') })).toBe(false);
  });

  it('waits for the attributes when the browser kept an added one', () => {
    expect(isWaitingForColumns({ ...base, keptColumns: config('name', 'x_opencti_score') })).toBe(true);
  });

  it('waits for the attributes when the list opens on a saved view, even when it holds default columns only', () => {
    expect(isWaitingForColumns({ ...base, hasSavedView: true })).toBe(true);
  });

  it('waits for the view while it loads, and for nothing once everything is loaded', () => {
    expect(isWaitingForColumns({ ...base, isViewLoading: true, areAttributesLoading: false })).toBe(true);
    expect(isWaitingForColumns({ ...base, areAttributesLoading: false, hasSavedView: true, keptColumns: config('x_opencti_score') })).toBe(false);
  });
});
