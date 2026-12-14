import { describe, expect, it } from 'vitest';
import { closeTab, getTabIds, MAX_TABS, moveTab, parseViewPreferences, pinView, setDefaultView } from './dataTableViewPreferences';

const readable = ['v1', 'v2', 'v3', 'v4', 'v5', 'v6'];
const manyViews = Array.from({ length: MAX_TABS + 5 }, (_, i) => `m${i}`);

describe('parseViewPreferences', () => {
  it('should read the preferences of the lists, and nothing from a malformed value', () => {
    expect(parseViewPreferences(JSON.stringify({ reports: { default: 'v1', pinned: ['v1'] } }))).toEqual({ reports: { default: 'v1', pinned: ['v1'] } });
    expect(parseViewPreferences(undefined)).toEqual({});
    expect(parseViewPreferences('not json')).toEqual({});
    expect(parseViewPreferences('[]')).toEqual({});
  });
});

describe('getTabIds', () => {
  it('should always have the default view, alone without preferences', () => {
    expect(getTabIds(undefined, readable)).toEqual(['default']);
    expect(getTabIds({ pinned: ['v1'] }, readable)).toEqual(['default', 'v1']);
  });

  it('should put the view that opens first in the first place', () => {
    expect(getTabIds({ default: 'v2', pinned: ['default', 'v1', 'v2'] }, readable)).toEqual(['v2', 'default', 'v1']);
  });

  it('should drop the views the user cannot read any more, and keep the tabs up to the limit of the row', () => {
    expect(getTabIds({ pinned: ['default', 'gone', 'v1'] }, readable)).toEqual(['default', 'v1']);
    expect(getTabIds({ default: 'gone', pinned: ['default'] }, readable)).toEqual(['default']);
    // The row keeps a few tabs: the other views are in the menu of all the views
    expect(getTabIds({ pinned: ['default', ...manyViews] }, manyViews)).toHaveLength(MAX_TABS);
  });
});

describe('pinView', () => {
  it('should add a view as the last tab, once', () => {
    const pinned = pinView(undefined, 'v1', readable);
    expect(pinned.pinned).toEqual(['default', 'v1']);
    expect(pinView(pinned, 'v1', readable).pinned).toEqual(['default', 'v1']);
  });

  describe('when the tabs are full', () => {
    const full = { pinned: ['default', 'v1', 'v2', 'v3', 'v4'] };

    it('should push the row to the left: the first tab closes and the view joins at the end', () => {
      expect(pinView(full, 'v5', readable, 'default').pinned).toEqual(['default', 'v2', 'v3', 'v4', 'v5']);
    });

    it('should not close the view the user is leaving, nor the one that opens first: the next tab closes', () => {
      expect(pinView(full, 'v5', readable, 'v1').pinned).toEqual(['default', 'v1', 'v3', 'v4', 'v5']);
      expect(pinView({ default: 'v1', pinned: ['v1', 'default', 'v2', 'v3', 'v4'] }, 'v5', readable, 'v2').pinned)
        .toEqual(['v1', 'default', 'v2', 'v4', 'v5']);
    });
  });
});

describe('closeTab', () => {
  it('should close a tab without forgetting the other ones, and never the default view', () => {
    expect(closeTab({ pinned: ['default', 'v1', 'v2'] }, 'v1', readable).pinned).toEqual(['default', 'v2']);
    expect(closeTab({ pinned: ['default', 'v1'] }, 'default', readable).pinned).toEqual(['default', 'v1']);
  });

  it('should not keep a closed view as the one that opens first', () => {
    expect(closeTab({ default: 'v1', pinned: ['v1', 'default'] }, 'v1', readable)).toEqual({ pinned: ['default'] });
  });
});

describe('setDefaultView', () => {
  it('should make a view the one that opens first, and a tab', () => {
    const preferences = setDefaultView({ pinned: ['default'] }, 'v1', readable);
    expect(preferences).toEqual({ default: 'v1', pinned: ['default', 'v1'] });
    expect(getTabIds(preferences, readable)).toEqual(['v1', 'default']);
  });

  it('should go back to the platform default view', () => {
    expect(setDefaultView({ default: 'v1', pinned: ['default', 'v1'] }, undefined, readable)).toEqual({ pinned: ['default', 'v1'] });
    expect(setDefaultView({ default: 'v1', pinned: ['default', 'v1'] }, 'default', readable)).toEqual({ pinned: ['default', 'v1'] });
  });

  it('should move the default view to the first tab when it becomes the one that opens first', () => {
    const preferences = { default: 'v1', pinned: ['v1', 'default', 'v2'] };
    expect(setDefaultView(preferences, 'default', readable)).toEqual({ pinned: ['default', 'v1', 'v2'] });
    // Removing the default of a view does the same: the platform default view is the one that opens first again
    expect(setDefaultView(preferences, undefined, readable)).toEqual({ pinned: ['default', 'v1', 'v2'] });
    // A default view that was dragged after the others, with no default set
    expect(getTabIds(setDefaultView({ pinned: ['v1', 'default'] }, 'default', readable), readable)).toEqual(['default', 'v1']);
  });
});

describe('moveTab', () => {
  it('should reorder the tabs, the first one being the view that opens first', () => {
    const moved = moveTab({ pinned: ['default', 'v1', 'v2'] }, 2, 0, readable);
    expect(moved).toEqual({ default: 'v2', pinned: ['v2', 'default', 'v1'] });
    expect(moveTab(moved, 1, 0, readable)).toEqual({ pinned: ['default', 'v2', 'v1'] });
  });
});
