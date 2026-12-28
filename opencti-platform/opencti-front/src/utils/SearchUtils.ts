import type { NavigateFunction } from 'react-router';
import { emptyFilterGroup } from './filters/filtersUtils';

// A STIX id (type--uuid) or an internal id (uuid)
export const isAnId = (value: string) => /^([a-z0-9-]+--)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);

export const handleSearchByKeyword = (searchKeyword: string, searchScope: string, navigate: NavigateFunction) => {
  const encodeKey = encodeURIComponent(searchKeyword);
  navigate(`/dashboard/search/${searchScope}/${encodeKey}?sortBy=_score&orderAsc=false`);
};

export const handleSearchByFilter = (
  searchKeyword: string,
  searchScope: string,
  navigate: NavigateFunction,
  stringFilters?: string | null,
) => {
  const link = `/dashboard/search/${searchScope}/${encodeURIComponent(stringFilters ?? JSON.stringify(emptyFilterGroup))}/${searchKeyword}`;
  navigate(link);
};

export const decodeSearchKeyword = (searchKeyword: string) => {
  let searchTerm = '';
  try {
    searchTerm = decodeURIComponent(searchKeyword || '');
  } catch (_e) {
    // Do nothing
  }
  return searchTerm;
};
