import React, { FunctionComponent, useEffect, useState, useTransition } from 'react';
import Typography from '@mui/material/Typography';
import { useFormatter } from '../../../../components/i18n';
import { useQueryLoader } from 'react-relay';
import StixCoreObjectOrStixCoreRelationshipNotesCards, { stixCoreObjectOrStixCoreRelationshipNotesCardsQuery } from './StixCoreObjectOrStixCoreRelationshipNotesCards';
import { SHOW_MORE_BATCHES } from '../../../../utils/hooks/useShowMore';
import { NotesOrdering, OrderingMode, StixCoreObjectOrStixCoreRelationshipNotesCardsQuery } from './__generated__/StixCoreObjectOrStixCoreRelationshipNotesCardsQuery.graphql';
import { GqlFilterGroup } from '../../../../utils/filters/filtersUtils';
import { useIsHiddenEntities } from '../../../../utils/hooks/useEntitySettings';
import { DefaultMarking } from './../../settings/marking_definitions/markingDefinition.types';

interface StixCoreObjectOrStixCoreRelationshipNotesProps {
  stixCoreObjectOrStixCoreRelationshipId: string;
  marginTop?: number;
  isRelationship?: boolean;
  readonly defaultMarkings?: readonly DefaultMarking[];
}

const StixCoreObjectOrStixCoreRelationshipNotes: FunctionComponent<StixCoreObjectOrStixCoreRelationshipNotesProps> = ({
  stixCoreObjectOrStixCoreRelationshipId,
  marginTop,
  isRelationship,
  defaultMarkings,
}) => {
  const { t_i18n } = useFormatter();
  const hiddenNote = useIsHiddenEntities('Note');
  const [queryRef, loadQuery] = useQueryLoader<StixCoreObjectOrStixCoreRelationshipNotesCardsQuery>(
    stixCoreObjectOrStixCoreRelationshipNotesCardsQuery,
  );
  // The notes are searched by the API, with the term in the variables of the query
  const [search, setSearch] = useState('');
  const buildPaginationOptions = (term: string) => ({
    count: SHOW_MORE_BATCHES.first,
    orderBy: 'created' as NotesOrdering,
    orderMode: 'desc' as OrderingMode,
    filters: {
      mode: 'and',
      filters: [
        {
          key: ['objects'],
          values: [stixCoreObjectOrStixCoreRelationshipId],
          operator: 'eq',
        },
      ],
      filterGroups: [],
    } as GqlFilterGroup,
    ...(term ? { search: term } : {}),
  });
  const paginationOptions = buildPaginationOptions(search);
  useEffect(() => {
    loadQuery(buildPaginationOptions(search), { fetchPolicy: 'store-and-network' });
  }, [stixCoreObjectOrStixCoreRelationshipId]);
  // A transition keeps the current notes on screen while the searched ones load, so the page does not jump to the top
  const [, startTransition] = useTransition();
  const handleSearch = (term: string) => {
    startTransition(() => {
      setSearch(term);
      loadQuery(buildPaginationOptions(term), { fetchPolicy: 'store-and-network' });
    });
  };
  const title = isRelationship
    ? t_i18n('Notes about this relationship')
    : t_i18n('Notes about this entity');
  return (
    <>
      {queryRef && !hiddenNote && (
        <React.Suspense
          fallback={(
            <div style={{ height: '100%', marginTop }}>
              <Typography
                variant="h4"
                gutterBottom={true}
                style={{ float: 'left' }}
              >
                {title}
              </Typography>
            </div>
          )}
        >
          <StixCoreObjectOrStixCoreRelationshipNotesCards
            key={stixCoreObjectOrStixCoreRelationshipId}
            id={stixCoreObjectOrStixCoreRelationshipId}
            queryRef={queryRef}
            marginTop={marginTop}
            paginationOptions={paginationOptions}
            defaultMarkings={defaultMarkings}
            title={title}
            onSearch={handleSearch}
          />
        </React.Suspense>
      )}
    </>
  );
};

export default StixCoreObjectOrStixCoreRelationshipNotes;
