import { useState } from 'react';
import { SHOW_MORE_BATCHES, ShowMorePagination, toShowMorePagination } from '../../../../utils/hooks/useShowMore';

// The pagination of a usePaginationFragment of external references, whose refetchable query takes `count` and `search`
interface ExternalReferencesRelayPagination {
  hasNext: boolean;
  isLoadingNext: boolean;
  loadNext: (count: number) => unknown;
  refetch: (variables: { count: number; search?: string | null }, options: { fetchPolicy: 'store-and-network' }) => unknown;
}

/**
 * The pagination of the references of a panel with a search: the term is searched by the API (the loaded batch is
 * replaced by the first one of the matches), and kept by every later refetch (polling, upload of a file).
 */
const useExternalReferencesPagination = (relayPagination: ExternalReferencesRelayPagination): {
  pagination: ShowMorePagination;
  // Search the references matching the term; an empty term lists them all
  onSearch: (term: string) => void;
} => {
  const [search, setSearch] = useState('');
  const withSearch = (term: string): ExternalReferencesRelayPagination['refetch'] => (variables, options) => (
    relayPagination.refetch({ ...variables, search: term || null }, options)
  );
  const pagination = toShowMorePagination({ ...relayPagination, refetch: withSearch(search) });
  const onSearch = (term: string) => {
    setSearch(term);
    toShowMorePagination({ ...relayPagination, refetch: withSearch(term) }).refetch(SHOW_MORE_BATCHES.first);
  };
  return { pagination, onSearch };
};

export default useExternalReferencesPagination;
