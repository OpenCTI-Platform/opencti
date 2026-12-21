import React, { Suspense, useState } from 'react';
import { useFormatter } from '../../../../components/i18n';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import CardListSkeleton from '../../common/CardListSkeleton';
import StixCoreRelationshipExternalReferencesLines, { stixCoreRelationshipExternalReferencesLinesQuery } from './StixCoreRelationshipExternalReferencesLines';
import { SHOW_MORE_BATCHES } from '../../../../utils/hooks/useShowMore';
import { StixCoreRelationshipExternalReferencesLinesQuery } from './__generated__/StixCoreRelationshipExternalReferencesLinesQuery.graphql';

interface StixCoreRelationshipExternalReferencesProps {
  stixCoreRelationshipId: string;
}

// The "External references" panel of a relationship overview
const StixCoreRelationshipExternalReferences = ({ stixCoreRelationshipId }: StixCoreRelationshipExternalReferencesProps) => {
  const { t_i18n } = useFormatter();
  // The references are searched by the API, with the term in the variables of the query
  const [search, setSearch] = useState('');
  const queryRef = useQueryLoading<StixCoreRelationshipExternalReferencesLinesQuery>(
    stixCoreRelationshipExternalReferencesLinesQuery,
    { id: stixCoreRelationshipId, count: SHOW_MORE_BATCHES.first, ...(search ? { search } : {}) },
  );
  const skeleton = <CardListSkeleton title={t_i18n('External references')} />;
  if (!queryRef) return skeleton;
  return (
    <Suspense fallback={skeleton}>
      <StixCoreRelationshipExternalReferencesLines
        stixCoreRelationshipId={stixCoreRelationshipId}
        queryRef={queryRef}
        search={search}
        onSearch={setSearch}
      />
    </Suspense>
  );
};

export default StixCoreRelationshipExternalReferences;
