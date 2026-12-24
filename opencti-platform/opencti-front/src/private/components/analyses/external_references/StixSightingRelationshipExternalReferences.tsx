import React, { Suspense, useState } from 'react';
import { useFormatter } from '../../../../components/i18n';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import CardListSkeleton from '../../common/CardListSkeleton';
import StixSightingRelationshipExternalReferencesLines, { stixSightingRelationshipExternalReferencesLinesQuery } from './StixSightingRelationshipExternalReferencesLines';
import { SHOW_MORE_BATCHES } from '../../../../utils/hooks/useShowMore';
import { StixSightingRelationshipExternalReferencesLinesQuery } from './__generated__/StixSightingRelationshipExternalReferencesLinesQuery.graphql';

interface StixSightingRelationshipExternalReferencesProps {
  stixSightingRelationshipId: string;
}

// The "External references" panel of a sighting overview
const StixSightingRelationshipExternalReferences = ({ stixSightingRelationshipId }: StixSightingRelationshipExternalReferencesProps) => {
  const { t_i18n } = useFormatter();
  // The references are searched by the API, with the term in the variables of the query
  const [search, setSearch] = useState('');
  const queryRef = useQueryLoading<StixSightingRelationshipExternalReferencesLinesQuery>(
    stixSightingRelationshipExternalReferencesLinesQuery,
    { id: stixSightingRelationshipId, count: SHOW_MORE_BATCHES.first, ...(search ? { search } : {}) },
  );
  const skeleton = <CardListSkeleton title={t_i18n('External references')} />;
  if (!queryRef) return skeleton;
  return (
    <Suspense fallback={skeleton}>
      <StixSightingRelationshipExternalReferencesLines
        stixSightingRelationshipId={stixSightingRelationshipId}
        queryRef={queryRef}
        search={search}
        onSearch={setSearch}
      />
    </Suspense>
  );
};

export default StixSightingRelationshipExternalReferences;
