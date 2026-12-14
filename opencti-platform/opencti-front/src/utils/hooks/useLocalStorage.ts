import * as R from 'ramda';
import { Dispatch, SetStateAction, SyntheticEvent, useCallback, useState } from 'react';
import { v4 as uuid } from 'uuid';
import { type SavedFiltersSelectionData } from 'src/components/saved_filters/SavedFilterSelection';
import { OrderMode, PaginationOptions } from '../../components/list_lines';
import {
  cloneFilterGroup,
  emptyFilterGroup,
  ensureFilterIds,
  findFilterFromKey,
  isFilterGroupNotEmpty,
  isUniqFilter,
  pruneEmptyFiltersAndGroups,
  canonicalizeFilterGroupForBackend,
  stringifyFilterGroupForUrl,
  useFetchFilterKeysSchema,
} from '../filters/filtersUtils';
import { isEmptyField, isNotEmptyField, removeEmptyFields } from '../utils';
import { MESSAGING$ } from '../../relay/environment';
import createFilterHelpers from '../filters/createFilterHelpers';
import { LocalStorage } from './useLocalStorageModel';
import useBus from './useBus';
import { Filter, FilterGroup, FilterValue, handleFilterHelpers } from '../filters/filtersHelpers-types';

export interface NumberOfElements {
  number?: number;
  symbol?: string;
  original?: number;
}

export interface UseLocalStorageHelpers extends handleFilterHelpers {
  handleSearch: (value: string) => void;
  handleRemoveFilter: (key: string, op?: string, id?: string) => void;
  handleSort: (field: string, order: boolean) => void;
  handleAddFilter: HandleAddFilter;
  handleRemoveRepresentationFilter: (id: string, value: FilterValue) => void;
  handleAddRepresentationFilter: (id: string, value: FilterValue) => void;
  handleChangeRepresentationFilter: (id: string, oldValue: FilterValue, newValue: FilterValue) => void;
  handleAddSingleValueFilter: (id: string, value?: FilterValue) => void;
  handleReplaceFilterValues: (id: string, values: FilterValue[]) => void;
  handleChangeFilterKey: (id: string, newFilter: Filter) => void;
  handleSwitchFilter: HandleAddFilter;
  handleToggleExports: () => void;
  handleSetNumberOfElements: (value: NumberOfElements) => void;
  handleToggleTypes: (type: string) => void;
  handleClearTypes: () => void;
  handleAddProperty: (field: string, value: unknown) => void;
  handleChangeView: (value: string) => void;
  handleClearAllFilters: () => void;
  handleSetFilters: (filters: FilterGroup) => void;
  handleChangeSavedFilters: (savedFilters: SavedFiltersSelectionData) => void;
  handleRemoveSavedFilters: () => void;
  /** Sets what a view of the list holds (filters, sort, rows per page, view in the url) in one change. */
  handleSetViewState: (state: Pick<LocalStorage, 'filters' | 'sortBy' | 'orderAsc' | 'pageSize' | 'redirectionMode' | 'dtview'>) => void;
}

export const localStorageToPaginationOptions = (
  { searchTerm, filters, sortBy, orderAsc, ...props }: LocalStorage,
): PaginationOptions => {
  // Remove only display options, not query linked
  const localOptions = { ...props };
  delete localOptions.openExports;
  delete localOptions.selectAll;
  delete localOptions.redirectionMode;
  delete localOptions.selectedElements;
  delete localOptions.deSelectedElements;
  delete localOptions.numberOfElements;
  delete localOptions.view;
  delete localOptions.zoom;
  delete localOptions.latestAddFilterId;
  delete localOptions.latestAddFilterKey;
  delete localOptions.pageSize;
  delete localOptions.savedFilters;
  delete localOptions.dtview;
  // Rebuild some pagination options
  const basePagination: PaginationOptions = { ...localOptions };
  if (searchTerm) {
    basePagination.search = searchTerm;
  }
  if (sortBy !== undefined && sortBy !== null) {
    basePagination.orderMode = orderAsc ? OrderMode.asc : OrderMode.desc;
    basePagination.orderBy = sortBy;
  }
  basePagination.filters = isFilterGroupNotEmpty(filters) ? filters : undefined;
  return basePagination;
};

export type HandleAddFilter = (
  k: string,
  id: string | null,
  op?: string,
  event?: SyntheticEvent,
) => void;

const buildParamsFromHistory = (params: LocalStorage) => {
  return removeEmptyFields({
    filters:
      params.filters && isFilterGroupNotEmpty(params.filters)
        // the frontend-only ids (filter and group) must not reach the URL: they are rehydrated
        // on the way back in by withFilterIds, and would otherwise churn in shared links.
        ? stringifyFilterGroupForUrl(params.filters)
        : undefined,
    zoom: JSON.stringify(params.zoom),
    searchTerm: params.searchTerm,
    sortBy: params.sortBy,
    orderAsc: params.orderAsc,
    timeField: params.timeField,
    dashboard: params.dashboard,
    redirectionMode: params.redirectionMode,
    pageSize: params.pageSize,
    view: params.view,
    dtview: params.dtview,
    types:
      params.types && params.types.length > 0
        ? params.types.join(',')
        : undefined,
  });
};

const searchParamsToStorage = (searchObject: URLSearchParams) => {
  const zoom = searchObject.get('zoom');
  const stringFilters = searchObject.get('filters');
  let filters = stringFilters ? JSON.parse(stringFilters) : undefined;
  if (filters && !filters.mode) { // if filters are in the old format
    // Remove the filters from local storage
    filters = undefined;
    // Remove the filters from the URL
    const currentUrl = window.location.href;
    const newUrl = currentUrl.split('?')[0];
    window.history.replaceState(null, '', newUrl);
    // Display a warning message
    setTimeout(() => { // delay the message to be sure the page is loaded
      MESSAGING$.notifyError('Your url contains filters in a deprecated format, parameters stored in the url have been removed.');
    }, 1000);
  }
  return removeEmptyFields({
    filters,
    zoom: zoom ? JSON.parse(zoom) : undefined,
    searchTerm: searchObject.get('searchTerm')
      ? searchObject.get('searchTerm')
      : undefined,
    sortBy: searchObject.get('sortBy'),
    types: searchObject.get('types')
      ? searchObject.get('types')?.split(',')
      : undefined,
    orderAsc: searchObject.get('orderAsc')
      ? searchObject.get('orderAsc') === 'true'
      : undefined,
    timeField: searchObject.get('timeField'),
    dashboard: searchObject.get('dashboard'),
    pageSize: searchObject.get('pageSize'),
    view: searchObject.get('view'),
    dtview: searchObject.get('dtview'),
  });
};

const setStoredValueToHistory = (
  initialValue: LocalStorage | undefined,
  valueToStore: LocalStorage,
) => {
  const searchParams = new URLSearchParams(window.location.search);
  const finalParams = searchParamsToStorage(searchParams);
  const urlParams = buildParamsFromHistory(valueToStore);
  if (!R.equals(urlParams, buildParamsFromHistory(finalParams))) {
    const effectiveParams = new URLSearchParams(urlParams);
    let newUrl = window.location.pathname;
    if (
      Object.entries(urlParams).some(
        ([k, v]) => initialValue?.[k as keyof LocalStorage] !== v,
      )
    ) {
      newUrl += `?${effectiveParams.toString()}`;
    }
    window.history.replaceState(null, '', newUrl);
  }
};

/**
 * State entry point helper: gives a frontend-only id to every filter group and every filter of a
 * stored value (coming from the url, the local storage or the initial value). Existing ids are
 * preserved, so the returned value is referentially stable once every group/filter is identified.
 */
const withFilterIds = <T extends LocalStorage>(value: T): T => {
  if (!value?.filters) return value;
  const filters = ensureFilterIds(value.filters);
  return filters === value.filters ? value : { ...value, filters };
};

// The lists whose url carried the state of a list (filters, sort...) without a view when they were displayed: a link to a
// filtered list. The url is read here, before this hook aligns it on what the browser kept, which a later reading cannot tell.
const KEYS_OF_LISTS_LINKED_WITH_PARAMS = new Set<string>();
const LIST_PARAMS_OF_URL = ['filters', 'searchTerm', 'sortBy', 'orderAsc', 'pageSize'] as const;

/** Whether the list of this key was displayed from a link with its own state, and not from the menu. Tells it once. */
export const consumeUrlListParams = (key: string): boolean => KEYS_OF_LISTS_LINKED_WITH_PARAMS.delete(key);

const useLocalStorage = <T extends LocalStorage = LocalStorage>(
  key: string,
  initialValue?: T,
  ignoreUri?: boolean,
  ignoreDispatch = false,
): [T, Dispatch<SetStateAction<T>>] => {
  // State to store our value
  // Pass initial state function to useState so logic is only executed once
  const [storedValue, setStoredValue] = useState<T>(() => {
    if (typeof window === 'undefined') {
      return withFilterIds(initialValue as T);
    }
    try {
      const searchParams = new URLSearchParams(window.location.search);
      const finalParams = !ignoreUri
        ? searchParamsToStorage(searchParams)
        : null;
      if (finalParams && !finalParams.dtview && LIST_PARAMS_OF_URL.some((param) => finalParams[param] !== undefined)) {
        KEYS_OF_LISTS_LINKED_WITH_PARAMS.add(key);
      } else {
        KEYS_OF_LISTS_LINKED_WITH_PARAMS.delete(key);
      }
      // Get from local storage by key
      const item = window.localStorage.getItem(key);
      // Parse stored json or if none return initialValue
      let value = item ? JSON.parse(item) : null;
      if (isEmptyField(value)) {
        value = initialValue;
      }
      // The view of a list is the one of the url: the one kept from the last visit must not come back (the list opens the
      // view its user opens first), while a link or a reload of the page keeps its own.
      if (value?.dtview) value = { ...value, dtview: undefined };
      // Values from uri must be prioritized on initial loading
      // Localstorage must be rewritten to ensure consistency
      if (isNotEmptyField(finalParams)) {
        const initialState = { ...value, ...finalParams };
        window.localStorage.setItem(key, JSON.stringify(initialState));
        return withFilterIds(initialState);
      }
      // Need to clear the local storage ?
      if (!R.equals(removeEmptyFields(value), value) || isEmptyField(item)) {
        const initialState = removeEmptyFields(value) as T;
        window.localStorage.setItem(key, JSON.stringify(initialState));
        return withFilterIds(initialState);
      }
      return withFilterIds(value);
    } catch {
      // If error also return initialValue
      throw Error('Error while initializing values in local storage');
    }
  });

  const dispatch = useBus(key, (v) => {
    if (!R.equals(v, storedValue) && !ignoreDispatch) {
      setStoredValue(v);
    }
  });
  // Return a wrapped version of useState's setter function that ...
  // ... persists the new value to localStorage.
  const setValue = (
    value: T | ((val: T) => T),
  ) => {
    try {
      // Allow value to be a function so we have same API as useState
      let valueToStore = value instanceof Function ? value(storedValue) : value;
      valueToStore = removeEmptyFields(valueToStore) as T;
      // Save state
      setStoredValue(valueToStore);
      dispatch(key, valueToStore);
      // Save to local storage + re-align uri if needed
      if (typeof window !== 'undefined') {
        window.localStorage.setItem(key, JSON.stringify(valueToStore));
        if (!ignoreUri) {
          setStoredValueToHistory(initialValue, valueToStore);
        }
      }
    } catch {
      // A more advanced implementation would handle the error case
      throw Error('Error while setting values in local storage');
    }
  };
  // re-align uri if needed
  if (!ignoreUri) {
    setStoredValueToHistory(initialValue, storedValue);
  }
  return [storedValue, setValue];
};

export type PaginationLocalStorage<U = Record<string, unknown>> = {
  viewStorage: LocalStorage;
  helpers: UseLocalStorageHelpers;
  paginationOptions: U;
  localStorageKey: string;
  /** The sort the list had before a search sorted it by relevance (a search sets `_score`). */
  sortBeforeSearch: { sortBy?: string; orderAsc?: boolean };
};

export const usePaginationLocalStorage = <U>(
  key: string,
  initialValue: LocalStorage,
  ignoreUri?: boolean,
): PaginationLocalStorage<U> => {
  const [viewStorage, setValue] = useLocalStorage(key, initialValue, ignoreUri);

  const callback = useCallback((v: LocalStorage) => {
    setValue(v);
  }, [viewStorage]);

  const dispatch = useBus(`${key}_paginationStorage`, callback);

  const paginationOptions = localStorageToPaginationOptions({
    count: viewStorage.pageSize ? Number.parseInt(viewStorage.pageSize, 10) : 25,
    ...viewStorage,
    sortBy: viewStorage.sortBy ?? initialValue.sortBy,
    orderAsc: viewStorage.orderAsc ?? initialValue.orderAsc,
  });

  const filterKeysSchema = useFetchFilterKeysSchema();

  const [storedSortBy, setStoredSortBy] = useState(viewStorage.sortBy);
  const [storedOrderAsc, setStoredOrderAsc] = useState(viewStorage.orderAsc);

  const updateStorage = (newValue: LocalStorage) => {
    setValue(newValue);
    dispatch(`${key}_paginationStorage`, newValue);
  };

  // Filter edition semantics are shared with useFiltersState: this adapter only says where the
  // filters are read from and written to (local storage + url + pagination bus).
  const filterHelpers = createFilterHelpers({
    applyChange: (compute, whenNoFilters) => {
      const currentFilters = viewStorage.filters;
      if (!currentFilters && whenNoFilters === 'skip') return;
      const result = compute(currentFilters ?? emptyFilterGroup);
      if (!result) return;
      updateStorage({
        ...viewStorage,
        filters: result.filters,
        latestAddFilterId: result.anchor?.id,
        latestAddFilterKey: result.anchor?.key,
      });
    },
    getLatestAddFilterId: () => viewStorage.latestAddFilterId,
    clearAllFilters: () => updateStorage({
      ...viewStorage,
      filters: cloneFilterGroup(initialValue.filters ?? emptyFilterGroup),
      searchTerm: initialValue.searchTerm ?? '',
      numberOfElements: viewStorage.numberOfElements,
      savedFilters: undefined,
    }),
  });

  const helpers: UseLocalStorageHelpers = {
    ...filterHelpers,
    handleChangeSavedFilters: (savedFilters: SavedFiltersSelectionData) => {
      const newValue = {
        ...viewStorage,
        // saved filters are persisted in the backend format-agnostic frontend shape, stripped of
        // both filter and group ids: hydrate the missing ids at both levels (idempotent, existing
        // ids preserved), do not re-normalize (normalizeFilterGroupForFrontend would regenerate
        // the filter-level ids unconditionally on every call).
        filters: ensureFilterIds(JSON.parse(savedFilters.filters)),
        latestAddFilterId: undefined,
        latestAddFilterKey: undefined,
        savedFilters,
      };
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleSetViewState: (state) => {
      const newValue = {
        ...viewStorage,
        ...state,
        latestAddFilterId: undefined,
        latestAddFilterKey: undefined,
        // The saved filter picked before no longer describes the filters of the list
        savedFilters: undefined,
      };
      setStoredSortBy(state.sortBy);
      setStoredOrderAsc(state.orderAsc);
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleRemoveSavedFilters: () => {
      const newValue = {
        ...viewStorage,
        savedFilters: undefined,
      };
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleSearch: (value: string) => {
      const newValue = (value === '') ? {
        ...viewStorage,
        searchTerm: value,
        sortBy: storedSortBy === '_score' ? undefined : storedSortBy,
        orderAsc: storedOrderAsc,
      } : {
        ...viewStorage,
        searchTerm: value,
        sortBy: '_score',
        orderAsc: false,
      };
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleRemoveFilter: (k: string, op = 'eq', id?: string) => {
      if (viewStorage.filters) {
        if (id) {
          const filter = findFilterFromKey(viewStorage.filters.filters, k, op);
          if (filter) {
            const values = filter.values.filter((val) => val !== id);
            if (values && values.length > 0) { // values is not empty: only remove 'id' from 'values'
              const newFilterElement = {
                id: uuid(),
                key: k,
                values,
                operator: filter.operator ?? 'eq',
                mode: filter.mode ?? 'or',
              };
              const newBaseFilters = {
                ...viewStorage.filters,
                filters: [
                  ...viewStorage.filters.filters
                    .filter((f) => f.key !== k || f.operator !== op), // remove filter with key=k and operator=op
                  newFilterElement, // remove value=id
                ],
              };
              const newValue = {
                ...viewStorage,
                filters: newBaseFilters,
              };
              setValue(newValue);
              dispatch(`${key}_paginationStorage`, newValue);
            } else { // values is empty: remove the filter with key=k and operator=op
              const newBaseFilters = {
                ...viewStorage.filters,
                filters: [
                  ...viewStorage.filters.filters
                    .filter((f) => f.key !== k || f.operator !== op), // remove filter with key=k and operator=op
                ],
              };
              const newValue = {
                ...viewStorage,
                filters: newBaseFilters,
              };
              setValue(newValue);
              dispatch(`${key}_paginationStorage`, newValue);
            }
          }
        } else {
          const newBaseFilters = {
            ...viewStorage.filters,
            filters: viewStorage.filters.filters
              .filter((f) => f.key !== k || f.operator !== op), // remove filter with key=k and operator=op
          };
          const newValue = {
            ...viewStorage,
            filters: newBaseFilters,
          };
          setValue(newValue);
          dispatch(`${key}_paginationStorage`, newValue);
        }
      }
    },
    handleSort: (field: string, order: boolean) => {
      const newValue = {
        ...viewStorage,
        sortBy: field,
        orderAsc: order,
      };
      setStoredSortBy(field);
      setStoredOrderAsc(order);
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleAddProperty: (field: string, value: unknown) => {
      // eslint-disable-next-line @typescript-eslint/ban-ts-comment
      // @ts-ignore
      if (!R.equals(viewStorage[field], value)) {
        const newValue = {
          ...viewStorage,
          [field]: value,
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      }
    },
    handleAddFilter: (
      k: string,
      id: string | null,
      defaultOp = 'eq',
      event?: SyntheticEvent,
    ) => {
      if (event) {
        event.stopPropagation();
        event.preventDefault();
      }
      let op = defaultOp;
      if (id === null && op === 'eq') { // handle clicking on 'no label' in entities list
        op = 'nil';
      }
      const filter = viewStorage.filters
        ? findFilterFromKey(viewStorage.filters.filters, k, op)
        : undefined;
      if (viewStorage.filters && filter) {
        let newValues: string[] = [];
        if (id !== null) {
          newValues = isUniqFilter(k, filterKeysSchema)
            ? [id]
            : R.uniq([...filter.values, id]);
        }
        const newFilterElement = {
          id: uuid(),
          key: k,
          values: newValues,
          operator: op,
          mode: 'or',
        };
        const newBaseFilters = {
          ...viewStorage.filters,
          filters: [
            ...viewStorage.filters.filters.map((f) => (f.key === k && f.operator === op ? newFilterElement : f)),
          ],
        };
        const newValue = {
          ...viewStorage,
          filters: newBaseFilters,
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      } else {
        const newFilterElement = {
          id: uuid(),
          key: k,
          values: id !== null ? [id] : [],
          operator: op,
          mode: 'or',
        };
        const newBaseFilters = viewStorage.filters ? {
          ...viewStorage.filters,
          filters: [...viewStorage.filters.filters, newFilterElement], // add new filter
        } : {
          mode: 'and',
          filterGroups: [],
          filters: [newFilterElement],
        };
        const newValue = {
          ...viewStorage,
          filters: newBaseFilters,
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      }
    },
    handleSwitchFilter: (
      k: string,
      id: string | null,
      op = 'eq',
      event?: SyntheticEvent,
    ) => {
      if (event) {
        event.stopPropagation();
        event.preventDefault();
      }
      const newFilterElement = {
        id: uuid(),
        key: k,
        values: [id],
        operator: op,
        mode: 'or',
      };
      if (viewStorage.filters && findFilterFromKey(viewStorage.filters.filters, k, op)) {
        const newBaseFilters = {
          ...viewStorage.filters,
          filters: [
            ...viewStorage.filters.filters
              .filter((f) => f.key !== k || f.operator !== op), // remove filter with k as key and op as operator
            newFilterElement, // add new filter
          ],
        };
        const newValue = {
          ...viewStorage,
          filters: newBaseFilters,
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      } else {
        const newBaseFilters = viewStorage.filters ? {
          ...viewStorage.filters,
          filters: [...viewStorage.filters.filters, newFilterElement], // set new filter
        } : {
          mode: 'and',
          filterGroups: [],
          filters: [newFilterElement],
        };
        const newValue = {
          ...viewStorage,
          filters: newBaseFilters,
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      }
    },
    handleChangeView: (value: string) => {
      const oldValue = viewStorage.view;
      const noReset = (oldValue === 'lines' && value === 'cards') || (oldValue === 'cards' && value === 'lines');
      const newValue = noReset
        ? {
            ...viewStorage,
            view: value,
          }
        : {
            ...viewStorage,
            filters: cloneFilterGroup(initialValue.filters ?? emptyFilterGroup),
            searchTerm: initialValue.searchTerm ?? '',
            savedFilters: undefined,
            view: value,
          };
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleToggleExports: () => {
      const newValue = { ...viewStorage, openExports: !viewStorage.openExports };
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleSetNumberOfElements: (nbElements: { number?: number; symbol?: string; original?: number }) => {
      if (!R.equals(nbElements, viewStorage.numberOfElements)) {
        const { number, symbol, original } = nbElements;
        const newValue = {
          ...viewStorage,
          numberOfElements: {
            ...viewStorage.numberOfElements,
            ...(number ? { number } : { number: 0 }),
            ...(symbol ? { symbol } : { symbol: '' }),
            ...(original ? { original } : { original: 0 }),
          },
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      }
    },
    handleToggleTypes: (type: string) => {
      if (viewStorage.types?.includes(type)) {
        const newTypes = viewStorage.types.filter((t) => t !== type);
        const newValue = {
          ...viewStorage,
          types: newTypes,
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      } else {
        const newTypes = viewStorage.types ? [...viewStorage.types, type] : [type];
        const newValue = {
          ...viewStorage,
          types: newTypes,
        };
        setValue(newValue);
        dispatch(`${key}_paginationStorage`, newValue);
      }
    },
    handleClearTypes: () => {
      const newValue = {
        ...viewStorage,
        types: [],
      };
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
    handleSetFilters: (filters: FilterGroup) => {
      const newValue = {
        ...viewStorage,
        filters: ensureFilterIds(filters),
        latestAddFilterId: undefined,
        latestAddFilterKey: undefined,
      };
      setValue(newValue);
      dispatch(`${key}_paginationStorage`, newValue);
    },
  };

  // Clean the filters before sending them to the backend: remove the frontend-only ids at every
  // nesting level and prune the empty filters and empty descendant groups.
  const cleanedFilters = paginationOptions.filters
    ? pruneEmptyFiltersAndGroups(canonicalizeFilterGroupForBackend(paginationOptions.filters))
    : undefined;
  const filters = cleanedFilters && isFilterGroupNotEmpty(cleanedFilters) ? cleanedFilters : undefined;
  const cleanPaginationOptions = {
    ...paginationOptions,
    filters,
  };
  return {
    viewStorage,
    helpers,
    paginationOptions: cleanPaginationOptions as U,
    localStorageKey: key,
    sortBeforeSearch: { sortBy: storedSortBy, orderAsc: storedOrderAsc },
  };
};

export default useLocalStorage;
