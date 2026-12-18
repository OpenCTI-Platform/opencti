import React, { Suspense } from 'react';
import { useFormatter } from '../../../../components/i18n';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import CardListSkeleton from '../../common/CardListSkeleton';
import StixCoreObjectExternalReferencesLines, { stixCoreObjectExternalReferencesLinesQuery } from './StixCoreObjectExternalReferencesLines';
import { EXTERNAL_REFERENCES_FIRST_BATCH } from './externalReferencesShowMore';
import { StixCoreObjectExternalReferencesLinesQuery } from './__generated__/StixCoreObjectExternalReferencesLinesQuery.graphql';

interface StixCoreObjectExternalReferencesProps {
  stixCoreObjectId: string;
}

// The "External references" panel of an entity overview
const StixCoreObjectExternalReferences = ({ stixCoreObjectId }: StixCoreObjectExternalReferencesProps) => {
  const { t_i18n } = useFormatter();
  const queryRef = useQueryLoading<StixCoreObjectExternalReferencesLinesQuery>(
    stixCoreObjectExternalReferencesLinesQuery,
    { id: stixCoreObjectId, count: EXTERNAL_REFERENCES_FIRST_BATCH },
  );
  const skeleton = <CardListSkeleton title={t_i18n('External references')} />;
  if (!queryRef) return skeleton;
  return (
    <Suspense fallback={skeleton}>
      <StixCoreObjectExternalReferencesLines
        stixCoreObjectId={stixCoreObjectId}
        queryRef={queryRef}
      />
    </Suspense>
  );
};

export default StixCoreObjectExternalReferences;
