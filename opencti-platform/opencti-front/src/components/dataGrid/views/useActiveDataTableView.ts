import { useCallback, useState } from 'react';

const storageKeyOf = (listKey: string) => `${listKey}_activeDataTableView`;

const readActiveView = (listKey: string): string | undefined => {
  try {
    return window.localStorage.getItem(storageKeyOf(listKey)) ?? undefined;
  } catch {
    return undefined;
  }
};

/**
 * The view applied to a list, remembered in the browser: it only tells which view the panel shows and
 * whether the columns differ from it. The columns themselves are in the profile (list_columns) and the
 * view is a copy, so a view that is not found any more (deleted, no longer shared) is simply ignored.
 */
const useActiveDataTableView = (listKey: string) => {
  const [activeViewId, setState] = useState<string | undefined>(() => readActiveView(listKey));
  const setActiveViewId = useCallback((viewId?: string) => {
    try {
      if (viewId) window.localStorage.setItem(storageKeyOf(listKey), viewId);
      else window.localStorage.removeItem(storageKeyOf(listKey));
    } catch {
      // The browser storage is not available: the view is only remembered while the panel is open.
    }
    setState(viewId);
  }, [listKey]);
  return [activeViewId, setActiveViewId] as const;
};

export default useActiveDataTableView;
