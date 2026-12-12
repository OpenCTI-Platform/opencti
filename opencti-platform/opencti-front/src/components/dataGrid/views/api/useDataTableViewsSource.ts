import { useState } from 'react';
import useDataTableViewPreferences from './useDataTableViewPreferences';
import useDataTableViewsList from './useDataTableViewsList';
import { readViewInUrl } from '../model/dataTableViewStorage';
import { DEFAULT_VIEW_ID } from '../model/dataTableViewState';
import type { DataTableViewsSource } from '../model/dataTableViewTypes';

/**
 * Loads what a list needs to open its view: the views of its type and what the user keeps of them (the view that opens first).
 * The list only waits for them when it has to show a saved view: with the default view, it is displayed at once.
 */
const useDataTableViewsSource = (storageKey: string, enabled: boolean) => {
  const { views, isLoading, addView, replaceView, removeView } = useDataTableViewsList(storageKey, enabled);
  const { preferences, savePreferences } = useDataTableViewPreferences(storageKey);
  // Read before the list rewrites the url from its own state
  const [viewInUrl] = useState(readViewInUrl);

  const wantedViewId = viewInUrl ?? preferences?.default ?? DEFAULT_VIEW_ID;
  const isSavedView = wantedViewId !== DEFAULT_VIEW_ID;
  // A view the user cannot read (deleted, no longer shared) or that does not exist opens the default view
  const initialViewId = isSavedView && views?.some(({ id }) => id === wantedViewId) ? wantedViewId : DEFAULT_VIEW_ID;

  const source: DataTableViewsSource = {
    initialViewId,
    views,
    preferences,
    savePreferences,
    addView,
    replaceView: (view) => replaceView(view as Parameters<typeof replaceView>[0]),
    removeView,
  };
  return { source, isWaiting: enabled && isSavedView && isLoading };
};

export default useDataTableViewsSource;
