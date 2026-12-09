import React from 'react';
import StixSightingRelationshipHistoryLines, { stixCoreObjectHistoryLinesQuery } from './StixSightingRelationshipHistoryLines';
import useQueryLoading from 'src/utils/hooks/useQueryLoading';
import useHistoryFormatting from 'src/utils/hooks/useHistoryFormatting';
import { StixSightingRelationshipHistoryLinesQuery, StixSightingRelationshipHistoryLinesQuery$variables } from './__generated__/StixSightingRelationshipHistoryLinesQuery.graphql';

interface StixSightingRelationshipLatestHistoryProps {
  stixSightingRelationshipId: string;
}

const StixSightingRelationshipLatestHistory = ({ stixSightingRelationshipId }: StixSightingRelationshipLatestHistoryProps) => {
  const historyFormatting = useHistoryFormatting();
  const paginationOptions = {
    filters: {
      mode: 'and',
      filters: [
        { key: 'context_data.id', values: [stixSightingRelationshipId] },
        { key: 'event_type', values: ['mutation', 'create', 'update', 'delete', 'merge'] },
      ],
      filterGroups: [],
    },
    first: 6,
    orderBy: 'timestamp',
    orderMode: 'desc',
    ...historyFormatting,
  } as unknown as StixSightingRelationshipHistoryLinesQuery$variables;
  const queryRef = useQueryLoading<StixSightingRelationshipHistoryLinesQuery>(
    stixCoreObjectHistoryLinesQuery,
    paginationOptions,
  );
  return (
    <>
      {queryRef && (
        <React.Suspense fallback={<div />}>
          <StixSightingRelationshipHistoryLines
            queryRef={queryRef}
            isRelationLog={false}
            paginationOptions={paginationOptions}
          />
        </React.Suspense>
      )}
    </>
  );
};

export default StixSightingRelationshipLatestHistory;
