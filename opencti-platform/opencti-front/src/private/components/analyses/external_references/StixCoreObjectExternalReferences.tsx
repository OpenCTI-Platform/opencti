import React, { Suspense } from 'react';
import { useFormatter } from '../../../../components/i18n';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import CardListSkeleton from '../../common/CardListSkeleton';
import StixCoreObjectExternalReferencesLines, { stixCoreObjectExternalReferencesLinesQuery } from './StixCoreObjectExternalReferencesLines';
import { SHOW_MORE_BATCHES } from '../../../../utils/hooks/useShowMore';
import { StixCoreObjectExternalReferencesLinesQuery } from './__generated__/StixCoreObjectExternalReferencesLinesQuery.graphql';

interface StixCoreObjectExternalReferencesProps {
  stixCoreObjectId: string;
}

// The "External references" panel of an entity overview
const StixCoreObjectExternalReferences = ({ stixCoreObjectId }: StixCoreObjectExternalReferencesProps) => {
  const { t_i18n } = useFormatter();
  const queryRef = useQueryLoading<StixCoreObjectExternalReferencesLinesQuery>(
    stixCoreObjectExternalReferencesLinesQuery,
    { id: stixCoreObjectId, count: SHOW_MORE_BATCHES.first },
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
