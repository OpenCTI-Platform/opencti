import { startTransition, useEffect, useRef, useState } from 'react';

// "Show more" of the panels that list a few items of a paginated connection (external references, notes…):
// the first items come with the page, the next ones are loaded by batch with the cursor of the last one loaded.

// Sizes of the batches of a panel: the first one, then the one loaded by each "Show more"
export interface ShowMoreBatches {
  first: number;
  next: number;
}

// Sizes used by the panels of the overviews: 7 items come with the page, then 10 more per "Show more"
export const SHOW_MORE_BATCHES: ShowMoreBatches = { first: 7, next: 10 };

export interface ShowMoreState {
  // How many items the panel displays
  visibleCount: number;
  // Everything is displayed: the button offers to fold back to the first batch
  expanded: boolean;
  // Count given to ShowMoreButton: the items left to display, or, once expanded, the ones it folds away
  hiddenCount: number;
}

/**
 * What the panel displays and what its button says.
 * @param shownCount how many items the user asked to see
 * @param loadedCount how many items are loaded in the connection
 * @param globalCount total of the items, from the connection pageInfo
 * @param firstBatch size of the first batch, the one "Show less" folds back to
 */
export const getShowMoreState = (
  shownCount: number,
  loadedCount: number,
  globalCount: number | null | undefined,
  firstBatch: number,
): ShowMoreState => {
  // An item added in this session is counted even if the total was not refreshed yet
  const total = Math.max(globalCount ?? 0, loadedCount);
  const visibleCount = Math.min(shownCount, loadedCount);
  const remaining = total - visibleCount;
  const expanded = remaining === 0 && total > firstBatch;
  return {
    visibleCount,
    expanded,
    hiddenCount: expanded ? total - firstBatch : remaining,
  };
};

/**
 * The next batch asked by "Show more": items already loaded are displayed again first,
 * only the missing ones are fetched.
 */
export const getNextBatch = (shownCount: number, loadedCount: number, nextBatch: number) => {
  const nextShownCount = shownCount + nextBatch;
  return {
    shownCount: nextShownCount,
    countToLoad: Math.max(nextShownCount - loadedCount, 0),
  };
};

/**
 * How many items to refetch after a change (file upload or deletion, polling):
 * the ones loaded, so that the panel keeps what the user already sees.
 */
export const getRefetchCount = (loadedCount: number, firstBatch: number) => Math.max(loadedCount, firstBatch);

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
  // The list is another one when it changes (a new search): the panel goes back to its first batch
  resetKey?: string;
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
  resetKey,
}: UseShowMoreOptions): ShowMore => {
  // How many items the user asked to see: the first batch, then a next batch per "Show more"
  const [shownCount, setShownCount] = useState(batches.first);
  // Reset while rendering, so that the panel never shows the count of the previous list
  const [currentResetKey, setCurrentResetKey] = useState(resetKey);
  if (currentResetKey !== resetKey) {
    setCurrentResetKey(resetKey);
    setShownCount(batches.first);
  }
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
