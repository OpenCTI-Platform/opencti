import { useEffect, useState } from 'react';
import { graphql } from 'react-relay';
import { fetchQuery } from '../../../../relay/environment';
import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import type { useContainerMembersCountQuery, useContainerMembersCountQuery$variables } from './__generated__/useContainerMembersCountQuery.graphql';

const membersCountQuery = graphql`
  query useContainerMembersCountQuery($filters: FilterGroup, $search: String) {
    stixCoreRelationships(filters: $filters, search: $search, first: 1) {
      pageInfo {
        globalCount
      }
    }
  }
`;

/**
 * Number of relationships matching the filters and the search (the members of a container among a selection).
 * Null while unknown (disabled, loading or failed).
 */
const useContainerMembersCount = (filters: FilterGroup | undefined, search?: string): number | null => {
  const [result, setResult] = useState<{ key: string; count: number } | null>(null);
  const key = filters ? JSON.stringify({ filters, search }) : null;

  useEffect(() => {
    if (!filters || !key) return undefined;
    let cancelled = false;
    fetchQuery<useContainerMembersCountQuery>(membersCountQuery, { filters, search } as unknown as useContainerMembersCountQuery$variables)
      .toPromise()
      .then((data) => {
        if (!cancelled) setResult({ key, count: data?.stixCoreRelationships?.pageInfo?.globalCount ?? 0 });
      })
      .catch(() => {
        if (!cancelled) setResult(null);
      });
    return () => {
      cancelled = true;
    };
    // The serialized filters stand for the filters object, which is rebuilt at every render
  }, [key]);

  return result && result.key === key ? result.count : null;
};

export default useContainerMembersCount;
