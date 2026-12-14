import { useRef } from 'react';
import { type OpenView, resolveOpenView } from '../model/dataTableOpenView';
import type { ViewDefaults } from '../model/dataTableViewState';
import type { DataTableViewsSource } from '../model/dataTableViewTypes';

/**
 * The view the list opens with (see OpenView), worked out once, as soon as the views the list needs are known:
 * the browser storage is read once, not on every render, and the result does not change while the list is displayed.
 * Undefined while the list waits for its views, and for a list without views.
 */
const useDataTableOpenView = (storageKey: string, source: DataTableViewsSource | undefined, isWaiting: boolean, defaults: ViewDefaults) => {
  const resolved = useRef<OpenView>(undefined);
  if (!resolved.current && source && !isWaiting) {
    resolved.current = resolveOpenView(storageKey, source.initialViewId, source.views, defaults);
  }
  return source ? resolved.current : undefined;
};

export default useDataTableOpenView;
