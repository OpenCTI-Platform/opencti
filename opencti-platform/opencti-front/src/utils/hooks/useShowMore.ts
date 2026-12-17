import { startTransition, useEffect, useRef, useState } from 'react';
import { getNextBatch, getRefetchCount, getShowMoreState, ShowMoreBatches, ShowMoreState } from '../showMore';

// What the panel needs from the pagination of its items
export interface ShowMorePagination {
  hasNext: boolean;
  isLoadingNext: boolean;
  // Load the next count items, after the last one loaded
  loadNext: (count: number) => void;
  // Refetch the first count items
  refetch: (count: number) => void;
}

// The pagination of a usePaginationFragment whose refetchable query takes the number of items as `count`
interface RelayPagination {
  hasNext: boolean;
  isLoadingNext: boolean;
  loadNext: (count: number) => unknown;
  refetch: (variables: { count: number }, options: { fetchPolicy: 'store-and-network' }) => unknown;
}

export const toShowMorePagination = ({ hasNext, isLoadingNext, loadNext, refetch }: RelayPagination): ShowMorePagination => ({
  hasNext,
  isLoadingNext,
  loadNext: (count) => {
    loadNext(count);
  },
  // In a transition, and from the store first: the panel keeps showing the items while they are refetched
  refetch: (count) => {
    startTransition(() => {
      refetch({ count }, { fetchPolicy: 'store-and-network' });
    });
  },
});

interface UseShowMoreOptions {
  pagination: ShowMorePagination;
  // How many items are loaded in the connection
  loadedCount: number;
  // Total of the items, from the connection pageInfo
  globalCount: number | null | undefined;
  // Refetch the loaded items every pollInterval ms; no polling when absent
  pollInterval?: number;
  // Sizes of the first batch and of each "Show more"
  batches: ShowMoreBatches;
}

export interface ShowMore extends ShowMoreState {
  // "Show more" loads the next batch, "Show less" folds back to the first one
  toggle: () => void;
  // Refetch the items already loaded, so the panel keeps what the user sees
  refetchLoaded: () => void;
}

const useShowMore = ({
  pagination,
  loadedCount,
  globalCount,
  pollInterval,
  batches,
}: UseShowMoreOptions): ShowMore => {
  // How many items the user asked to see: the first batch, then a next batch per "Show more"
  const [shownCount, setShownCount] = useState(batches.first);
  const state = getShowMoreState(shownCount, loadedCount, globalCount, batches.first);

  // Read by the polling, so that it is not restarted each time a batch is loaded
  const loadedCountRef = useRef(loadedCount);
  loadedCountRef.current = loadedCount;
  const paginationRef = useRef(pagination);
  paginationRef.current = pagination;

  const refetchLoaded = () => {
    paginationRef.current.refetch(getRefetchCount(loadedCountRef.current, batches.first));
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
    const nextBatch = getNextBatch(shownCount, loadedCount, batches.next);
    if (nextBatch.countToLoad > 0 && pagination.hasNext) {
      pagination.loadNext(nextBatch.countToLoad);
    }
    setShownCount(nextBatch.shownCount);
  };

  return { ...state, toggle, refetchLoaded };
};

export default useShowMore;
