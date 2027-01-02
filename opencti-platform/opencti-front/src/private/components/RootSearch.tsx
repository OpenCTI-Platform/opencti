import { Navigate, Route, Routes, useLocation, useNavigationType, useParams } from 'react-router';
import React, { useRef } from 'react';
import { NoMatch } from '@components/Error';
import Search from './Search';
import SearchContainerQuery from './search/SearchContainerQuery';
import SearchIndexedFiles from './search/SearchIndexedFiles';
import SearchResults from './global_search/SearchResults';
import useDraftContext from '../../utils/hooks/useDraftContext';
import useHelper from '../../utils/hooks/useHelper';
import { decodeSearchKeyword } from '../../utils/SearchUtils';

const SearchFiles = () => {
  return (
    <SearchContainerQuery>
      <SearchIndexedFiles />
    </SearchContainerQuery>
  );
};

const SearchKnowledge = () => {
  return (
    <SearchContainerQuery>
      <Search />
    </SearchContainerQuery>
  );
};

/** `?classic=1` opens the advanced search. Its list rewrites its own URL: it stays until the next navigation. */
const useAdvancedSearch = () => {
  const { pathname, search } = useLocation();
  const navigationType = useNavigationType();
  const advancedPath = useRef<string | null>(null);
  if (new URLSearchParams(search).has('classic')) advancedPath.current = pathname;
  else if (navigationType !== 'REPLACE' || advancedPath.current !== pathname) advancedPath.current = null;
  return advancedPath.current === pathname;
};

const SearchKeyword = () => {
  const { keyword } = useParams();
  const { isFeatureEnable } = useHelper();
  const draftContext = useDraftContext();
  const isAdvanced = useAdvancedSearch();
  // In a draft, the lists carry the draft-specific behaviour.
  if (!isFeatureEnable('COMMAND_PALETTE') || draftContext || isAdvanced) return <SearchKnowledge />;
  return <SearchResults keyword={decodeSearchKeyword(keyword ?? '')} />;
};

const RootSearch = () => {
  return (
    <Routes>
      <Route path="/knowledge" element={<SearchKeyword />} />
      <Route path="/knowledge/:keyword" element={<SearchKeyword />} />
      <Route path="/nlq/:filters/:keyword" element={<SearchKnowledge />} />
      <Route path="/files" element={<SearchFiles />} />
      <Route path="/files/:keyword" element={<SearchFiles />} />
      <Route path="/" element={<Navigate to="/dashboard/search/knowledge" replace={true} />} />
      <Route path="/*" element={<NoMatch />} />
    </Routes>
  );
};

export default RootSearch;
