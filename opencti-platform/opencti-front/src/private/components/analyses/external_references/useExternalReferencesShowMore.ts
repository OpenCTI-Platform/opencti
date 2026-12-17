import { startTransition, useEffect, useRef, useState } from 'react';
import {
  EXTERNAL_REFERENCES_BATCHES,
  ExternalReferencesShowMoreState,
  getExternalReferencesNextBatch,
  getExternalReferencesRefetchCount,
  getExternalReferencesShowMoreState,
  ShowMoreBatches,
} from './externalReferencesShowMore';

// What the panel needs from the pagination of the references
export interface ExternalReferencesPagination {
  hasNext: boolean;
  isLoadingNext: boolean;
  // Load the next count references, after the last one loaded
  loadNext: (count: number) => void;
  // Refetch the first count references
  refetch: (count: number) => void;
}

// The pagination of a usePaginationFragment whose refetchable query takes the number of references as `count`
interface RelayPagination {
  hasNext: boolean;
  isLoadingNext: boolean;
  loadNext: (count: number) => unknown;
  refetch: (variables: { count: number }, options: { fetchPolicy: 'store-and-network' }) => unknown;
}

export const toExternalReferencesPagination = ({ hasNext, isLoadingNext, loadNext, refetch }: RelayPagination): ExternalReferencesPagination => ({
  hasNext,
  isLoadingNext,
  loadNext: (count) => {
    loadNext(count);
  },
  // In a transition, and from the store first: the panel keeps showing the references while they are refetched
  refetch: (count) => {
    startTransition(() => {
      refetch({ count }, { fetchPolicy: 'store-and-network' });
    });
  },
});

interface UseExternalReferencesShowMoreOptions {
  pagination: ExternalReferencesPagination;
  // How many references are loaded in the connection
  loadedCount: number;
  // Total of the references, from the connection pageInfo
  globalCount: number | null | undefined;
  // Refetch the loaded references every pollInterval ms; no polling when absent
  pollInterval?: number;
  // Sizes of the first batch and of each "Show more"; those of the external references when absent
  batches?: ShowMoreBatches;
}

export interface ExternalReferencesShowMore extends ExternalReferencesShowMoreState {
  // "Show more" loads the next batch, "Show less" folds back to the first one
  toggle: () => void;
  // Refetch the references already loaded, so the panel keeps what the user sees
  refetchLoaded: () => void;
}

const useExternalReferencesShowMore = ({
  pagination,
  loadedCount,
  globalCount,
  pollInterval,
  batches = EXTERNAL_REFERENCES_BATCHES,
}: UseExternalReferencesShowMoreOptions): ExternalReferencesShowMore => {
  // How many references the user asked to see: the first batch, then a next batch per "Show more"
  const [shownCount, setShownCount] = useState(batches.first);
  const state = getExternalReferencesShowMoreState(shownCount, loadedCount, globalCount, batches.first);

  // Read by the polling, so that it is not restarted each time a batch is loaded
  const loadedCountRef = useRef(loadedCount);
  loadedCountRef.current = loadedCount;
  const paginationRef = useRef(pagination);
  paginationRef.current = pagination;

  const refetchLoaded = () => {
    paginationRef.current.refetch(getExternalReferencesRefetchCount(loadedCountRef.current, batches.first));
  };

  useEffect(() => {
    if (!pollInterval) return undefined;
    // A refetch would cancel the "Show more" page being loaded: the tick is skipped, the next one refreshes
    const timer = setInterval(() => {
      if (!paginationRef.current.isLoadingNext) refetchLoaded();
    }, pollInterval);
    return () => clearInterval(timer);
  }, [pollInterval]);

  const toggle = () => {
    if (state.expanded) {
      setShownCount(batches.first);
      return;
    }
    if (pagination.isLoadingNext) return;
    const nextBatch = getExternalReferencesNextBatch(shownCount, loadedCount, batches.next);
    if (nextBatch.countToLoad > 0 && pagination.hasNext) {
      pagination.loadNext(nextBatch.countToLoad);
    }
    setShownCount(nextBatch.shownCount);
  };

  return { ...state, toggle, refetchLoaded };
};

export default useExternalReferencesShowMore;
