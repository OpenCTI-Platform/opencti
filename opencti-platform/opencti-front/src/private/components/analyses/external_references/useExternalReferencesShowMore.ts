import { useEffect, useRef, useState } from 'react';
import { RelayPaginationProp } from 'react-relay';
import { interval } from 'rxjs';
import {
  EXTERNAL_REFERENCES_FIRST_BATCH,
  ExternalReferencesShowMoreState,
  getExternalReferencesNextBatch,
  getExternalReferencesRefetchCount,
  getExternalReferencesShowMoreState,
} from './externalReferencesShowMore';

export type ShowMoreRelay = Pick<RelayPaginationProp, 'isLoading' | 'hasMore' | 'loadMore' | 'refetchConnection'>;

interface UseExternalReferencesShowMoreOptions {
  relay: ShowMoreRelay;
  // How many references are loaded in the connection
  loadedCount: number;
  // Total of the references, from the connection pageInfo
  globalCount: number | null | undefined;
  // Refetch the loaded references every pollInterval ms; no polling when absent
  pollInterval?: number;
}

export interface ExternalReferencesShowMore extends ExternalReferencesShowMoreState {
  // "Show more" loads the next batch, "Show less" folds back to the first one
  toggle: () => void;
  // Refetch the references already loaded, so the panel keeps what the user sees
  refetchLoaded: () => void;
}

const useExternalReferencesShowMore = ({
  relay,
  loadedCount,
  globalCount,
  pollInterval,
}: UseExternalReferencesShowMoreOptions): ExternalReferencesShowMore => {
  // How many references the user asked to see: the first batch, then 10 more per "Show more"
  const [shownCount, setShownCount] = useState(EXTERNAL_REFERENCES_FIRST_BATCH);
  const state = getExternalReferencesShowMoreState(shownCount, loadedCount, globalCount);

  // Read by the polling subscription, so that it is not recreated each time a batch is loaded
  const loadedCountRef = useRef(loadedCount);
  loadedCountRef.current = loadedCount;
  const relayRef = useRef(relay);
  relayRef.current = relay;

  const refetchLoaded = () => {
    relayRef.current.refetchConnection(getExternalReferencesRefetchCount(loadedCountRef.current));
  };

  useEffect(() => {
    if (!pollInterval) return undefined;
    const subscription = interval(pollInterval).subscribe(() => refetchLoaded());
    return () => subscription.unsubscribe();
  }, [pollInterval]);

  const toggle = () => {
    if (state.expanded) {
      setShownCount(EXTERNAL_REFERENCES_FIRST_BATCH);
      return;
    }
    if (relay.isLoading()) return;
    const nextBatch = getExternalReferencesNextBatch(shownCount, loadedCount);
    if (nextBatch.countToLoad > 0 && relay.hasMore()) {
      relay.loadMore(nextBatch.countToLoad);
    }
    setShownCount(nextBatch.shownCount);
  };

  return { ...state, toggle, refetchLoaded };
};

export default useExternalReferencesShowMore;
