import { DEFAULT_VIEW_ID } from './dataTableViewState';
import type { ListViewPreferences } from './dataTableViewTypes';

export type ViewPreferences = Record<string, ListViewPreferences>;

/**
 * The tabs a user keeps open for a list, the default view included: the row stays short. The other views are not lost,
 * they are in the menu of all the views, which opens them as tabs again.
 */
export const MAX_TABS = 5;

export const parseViewPreferences = (value?: string | null): ViewPreferences => {
  if (!value) return {};
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
};

export const serializeViewPreferences = (preferences: ViewPreferences) => JSON.stringify(preferences);

/**
 * The tabs of a list, in their order: the platform default view is always there, and the view the user opens first
 * comes first. The views the user cannot read any more (deleted, no longer shared) are not tabs.
 */
export const getTabIds = (preferences: ListViewPreferences | undefined, readableViewIds: string[]): string[] => {
  const readable = (id: string) => id === DEFAULT_VIEW_ID || readableViewIds.includes(id);
  const pinned = (preferences?.pinned ?? []).filter(readable);
  const ordered = pinned.includes(DEFAULT_VIEW_ID) ? pinned : [DEFAULT_VIEW_ID, ...pinned];
  const first = preferences?.default && readable(preferences.default) ? preferences.default : undefined;
  const withFirst = first ? [first, ...ordered.filter((id) => id !== first)] : ordered;
  return withFirst.filter((id, index) => withFirst.indexOf(id) === index).slice(0, MAX_TABS);
};

/**
 * Pins a view as a tab, at the end of the row. When the tabs are full, the row moves to the left: the first tab that is neither
 * the default view, nor the opened one (the view the user is leaving), nor the one that opens first is closed, and its view stays
 * in the menu of all the views.
 */
export const pinView = (
  preferences: ListViewPreferences | undefined,
  viewId: string,
  readableViewIds: string[],
  activeViewId?: string,
): ListViewPreferences => {
  const tabs = getTabIds(preferences, readableViewIds);
  if (tabs.includes(viewId)) return { ...preferences, pinned: tabs };
  if (tabs.length < MAX_TABS) return { ...preferences, pinned: [...tabs, viewId] };
  const closed = tabs.find((id) => id !== DEFAULT_VIEW_ID && id !== activeViewId && id !== preferences?.default);
  if (!closed) return { ...preferences, pinned: tabs };
  return { ...preferences, pinned: [...tabs.filter((id) => id !== closed), viewId] };
};

/** Closes a tab: the view is not deleted, and stays reachable from the views menu. The default view cannot be closed. */
export const closeTab = (preferences: ListViewPreferences | undefined, viewId: string, readableViewIds: string[]): ListViewPreferences => {
  if (viewId === DEFAULT_VIEW_ID) return { ...preferences, pinned: getTabIds(preferences, readableViewIds) };
  const next: ListViewPreferences = { ...preferences, pinned: getTabIds(preferences, readableViewIds).filter((id) => id !== viewId) };
  if (next.default === viewId) delete next.default;
  return next;
};

/** Sets (or, with undefined, unsets) the view that opens first. It is a tab. */
export const setDefaultView = (
  preferences: ListViewPreferences | undefined,
  viewId: string | undefined,
  readableViewIds: string[],
  activeViewId?: string,
): ListViewPreferences => {
  if (!viewId || viewId === DEFAULT_VIEW_ID) {
    // The platform default view opens first again: it is the first tab, as when it is dragged there
    const { default: _removed, ...rest } = preferences ?? {};
    return { ...rest, pinned: [DEFAULT_VIEW_ID, ...getTabIds(rest, readableViewIds).filter((id) => id !== DEFAULT_VIEW_ID)] };
  }
  return { ...pinView(preferences, viewId, readableViewIds, activeViewId), default: viewId };
};

/** Moves a tab to a new place among the tabs. */
export const moveTab = (
  preferences: ListViewPreferences | undefined,
  fromIndex: number,
  toIndex: number,
  readableViewIds: string[],
): ListViewPreferences => {
  const tabs = getTabIds(preferences, readableViewIds);
  const [moved] = tabs.splice(fromIndex, 1);
  if (!moved) return { ...preferences, pinned: getTabIds(preferences, readableViewIds) };
  tabs.splice(toIndex, 0, moved);
  // The first tab is the view that opens first
  const next: ListViewPreferences = { ...preferences, pinned: tabs };
  if (tabs[0] === DEFAULT_VIEW_ID) delete next.default;
  else next.default = tabs[0];
  return next;
};
