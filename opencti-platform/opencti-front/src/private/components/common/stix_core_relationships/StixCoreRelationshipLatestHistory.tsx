import React from 'react';
import { useFormatter } from '../../../../components/i18n';
import StixCoreRelationshipHistoryLines, { stixCoreRelationshipHistoryLinesQuery } from './StixCoreRelationshipHistoryLines';
import CardTitle from '../../../../components/common/card/CardTitle';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import useHistoryFormatting from '../../../../utils/hooks/useHistoryFormatting';
import { StixCoreRelationshipHistoryLinesQuery, StixCoreRelationshipHistoryLinesQuery$variables } from './__generated__/StixCoreRelationshipHistoryLinesQuery.graphql';

interface StixCoreRelationshipLatestHistoryProps {
  stixCoreRelationshipId: string;
}

const StixCoreRelationshipLatestHistory = ({ stixCoreRelationshipId }: StixCoreRelationshipLatestHistoryProps) => {
  const { t_i18n } = useFormatter();
  const historyFormatting = useHistoryFormatting();
  const paginationOptions = {
    filters: {
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: 'context_data.id', values: [stixCoreRelationshipId] },
        { key: 'event_type', values: ['mutation', 'create', 'update', 'delete', 'merge'] },
      ],
    },
    first: 7,
    orderBy: 'timestamp',
    orderMode: 'desc',
    ...historyFormatting,
  } as unknown as StixCoreRelationshipHistoryLinesQuery$variables;
  const queryRef = useQueryLoading<StixCoreRelationshipHistoryLinesQuery>(
    stixCoreRelationshipHistoryLinesQuery,
    paginationOptions,
  );

  const Fallback = (
    <>
      <CardTitle>{t_i18n('Most recent history')}</CardTitle>
      <div />
    </>
  );

  return (
    <>
      {queryRef && (
        <React.Suspense fallback={Fallback}>
          <StixCoreRelationshipHistoryLines
            stixCoreRelationshipId={stixCoreRelationshipId}
            queryRef={queryRef}
            isRelationLog={false}
            paginationOptions={paginationOptions}
          />
        </React.Suspense>
      )}
    </>
  );
};

export default StixCoreRelationshipLatestHistory;
