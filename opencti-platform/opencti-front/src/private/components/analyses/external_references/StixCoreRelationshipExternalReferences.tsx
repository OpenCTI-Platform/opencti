import React, { Suspense } from 'react';
import { useFormatter } from '../../../../components/i18n';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import CardListSkeleton from '../../common/CardListSkeleton';
import StixCoreRelationshipExternalReferencesLines, { stixCoreRelationshipExternalReferencesLinesQuery } from './StixCoreRelationshipExternalReferencesLines';
import { EXTERNAL_REFERENCES_FIRST_BATCH } from './externalReferencesShowMore';
import { StixCoreRelationshipExternalReferencesLinesQuery } from './__generated__/StixCoreRelationshipExternalReferencesLinesQuery.graphql';

interface StixCoreRelationshipExternalReferencesProps {
  stixCoreRelationshipId: string;
}

// The "External references" panel of a relationship overview
const StixCoreRelationshipExternalReferences = ({ stixCoreRelationshipId }: StixCoreRelationshipExternalReferencesProps) => {
  const { t_i18n } = useFormatter();
  const queryRef = useQueryLoading<StixCoreRelationshipExternalReferencesLinesQuery>(
    stixCoreRelationshipExternalReferencesLinesQuery,
    { id: stixCoreRelationshipId, count: EXTERNAL_REFERENCES_FIRST_BATCH },
  );
  const skeleton = <CardListSkeleton title={t_i18n('External references')} />;
  if (!queryRef) return skeleton;
  return (
    <Suspense fallback={skeleton}>
      <StixCoreRelationshipExternalReferencesLines
        stixCoreRelationshipId={stixCoreRelationshipId}
        queryRef={queryRef}
      />
    </Suspense>
  );
};

export default StixCoreRelationshipExternalReferences;
