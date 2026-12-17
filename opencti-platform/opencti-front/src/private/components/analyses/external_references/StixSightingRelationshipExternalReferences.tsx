import React, { Suspense } from 'react';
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
  const queryRef = useQueryLoading<StixSightingRelationshipExternalReferencesLinesQuery>(
    stixSightingRelationshipExternalReferencesLinesQuery,
    { id: stixSightingRelationshipId, count: SHOW_MORE_BATCHES.first },
  );
  const skeleton = <CardListSkeleton title={t_i18n('External references')} />;
  if (!queryRef) return skeleton;
  return (
    <Suspense fallback={skeleton}>
      <StixSightingRelationshipExternalReferencesLines
        stixSightingRelationshipId={stixSightingRelationshipId}
        queryRef={queryRef}
      />
    </Suspense>
  );
};

export default StixSightingRelationshipExternalReferences;
