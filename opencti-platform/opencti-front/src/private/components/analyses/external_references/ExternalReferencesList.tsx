import React, { useState } from 'react';
import List from '@mui/material/List';
import Stack from '@mui/material/Stack';
import ShowMoreButton from '@common/button/ShowMoreButton';
import SearchInput from '../../../../components/SearchInput';
import Card, { CardProps } from '../../../../components/common/card/Card';
import DeleteDialog from '../../../../components/DeleteDialog';
import ExternalLinkPopover from '../../../../components/ExternalLinkPopover';
import { NO_DATA_WIDGET_MESSAGE } from '../../../../components/dashboard/WidgetNoData';
import { useFormatter } from '../../../../components/i18n';
import Security from '../../../../utils/Security';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import useDeletion from '../../../../utils/hooks/useDeletion';
import { KNOWLEDGE_KNUPDATE } from '../../../../utils/hooks/useGranted';
import { deleteNodeFromId } from '../../../../utils/store';
import AddExternalReferences from './AddExternalReferences';
import { externalReferenceMutationRelationDelete } from './AddExternalReferences';
import ExternalReferenceLine, { ExternalReferenceFileImport } from './ExternalReferenceLine';
import useShowMore, { SHOW_MORE_BATCHES, ShowMorePagination } from '../../../../utils/hooks/useShowMore';
import { ExternalReferenceLine_externalReference$key } from './__generated__/ExternalReferenceLine_externalReference.graphql';
import { AddExternalReferencesRelationDeleteMutation } from './__generated__/AddExternalReferencesRelationDeleteMutation.graphql';

interface ExternalReferencesListProps {
  // The entity, relationship or sighting whose references are listed
  objectId: string;
  // The references loaded in the connection
  edges: ReadonlyArray<{ readonly node: { readonly id: string } & ExternalReferenceLine_externalReference$key } | null | undefined>;
  // Total of the references, from the connection pageInfo
  globalCount: number | null | undefined;
  pagination: ShowMorePagination;
  // Search the references matching a term (an empty term lists them all): the panel has no search input without it
  onSearch?: (term: string) => void;
  // Refetch the loaded references every pollInterval ms; no polling when absent
  pollInterval?: number;
  // Import of the files attached to the references, where the panel offers it
  fileImport?: ExternalReferenceFileImport;
  cardPadding?: CardProps['padding'];
}

// The "External references" panel of the entity, relationship and sighting overviews
const ExternalReferencesList = ({
  objectId,
  edges,
  globalCount,
  pagination,
  onSearch,
  pollInterval,
  fileImport,
  cardPadding,
}: ExternalReferencesListProps) => {
  const { t_i18n } = useFormatter();
  const references = edges.flatMap((edge) => (edge?.node ? [edge.node] : []));
  const { visibleCount, expanded, hiddenCount, toggle, refetchLoaded } = useShowMore({
    pagination,
    loadedCount: references.length,
    globalCount,
    pollInterval,
    batches: SHOW_MORE_BATCHES,
  });

  // The references are searched by the API when the user submits the term (Enter), as in the other search inputs
  const [search, setSearch] = useState('');
  const handleSearch = (value: string) => {
    const term = value.trim();
    setSearch(term);
    onSearch?.(term);
  };

  // Removal of a reference from the object, after confirmation
  const deletion = useDeletion({});
  const { handleOpenDelete, handleCloseDelete, setDeleting } = deletion;
  const [referenceToRemove, setReferenceToRemove] = useState<string | null>(null);
  const [commitRemove] = useApiMutation<AddExternalReferencesRelationDeleteMutation>(externalReferenceMutationRelationDelete);
  const handleOpenRemove = (referenceId: string) => {
    setReferenceToRemove(referenceId);
    handleOpenDelete();
  };
  const handleCloseRemove = () => {
    handleCloseDelete();
    setReferenceToRemove(null);
  };
  const handleRemove = () => {
    if (!referenceToRemove) return;
    setDeleting(true);
    commitRemove({
      variables: {
        id: referenceToRemove,
        fromId: objectId,
        relationship_type: 'external-reference',
      },
      updater: (store) => {
        deleteNodeFromId(store, objectId, 'Pagination_externalReferences', undefined, referenceToRemove);
      },
      onCompleted: () => {
        setDeleting(false);
        handleCloseRemove();
      },
      onError: () => {
        setDeleting(false);
      },
    });
  };

  // Confirmation before browsing the url of a reference
  const [externalLink, setExternalLink] = useState<string | URL | undefined>(undefined);
  const [displayExternalLink, setDisplayExternalLink] = useState(false);
  const handleBrowse = (url: string) => {
    setExternalLink(url);
    setDisplayExternalLink(true);
  };

  return (
    <div style={{ height: '100%' }}>
      <Card
        padding={cardPadding}
        title={t_i18n('External references')}
        action={(
          <Stack direction="row" sx={{ alignItems: 'center', gap: 1 }}>
            <Security needs={[KNOWLEDGE_KNUPDATE]} placeholder={<div style={{ height: 29 }} />}>
              <AddExternalReferences stixCoreObjectOrStixCoreRelationshipId={objectId} />
            </Security>
            {onSearch && (references.length > 0 || search !== '') && (
              <SearchInput variant="thin" onSubmit={handleSearch} keyword={search} />
            )}
          </Stack>
       )}
      >
        {references.length > 0 ? (
          <List sx={{ pt: 0, mb: 0 }}>
            {references.slice(0, visibleCount).map((reference) => (
              <ExternalReferenceLine
                key={reference.id}
                externalReference={reference}
                objectId={objectId}
                onRemove={() => handleOpenRemove(reference.id)}
                onBrowse={handleBrowse}
                onFilesChange={refetchLoaded}
                fileImport={fileImport}
              />
            ))}
          </List>
        ) : (
          <div style={{ display: 'table', height: '100%', width: '100%', paddingTop: 15, paddingBottom: 15 }}>
            <span style={{ display: 'table-cell', verticalAlign: 'middle', textAlign: 'center' }}>
              {t_i18n(NO_DATA_WIDGET_MESSAGE)}
            </span>
          </div>
        )}
        <ShowMoreButton
          expanded={expanded}
          onToggle={toggle}
          hiddenCount={hiddenCount}
          sx={{ mt: 1, display: 'flex', mx: 'auto' }}
        />
      </Card>
      <DeleteDialog
        deletion={deletion}
        submitDelete={handleRemove}
        onClose={handleCloseRemove}
        message={t_i18n('Do you want to remove this external reference?')}
      />
      <ExternalLinkPopover
        displayExternalLink={displayExternalLink}
        externalLink={externalLink}
        setDisplayExternalLink={setDisplayExternalLink}
        setExternalLink={setExternalLink}
      />
    </div>
  );
};

export default ExternalReferencesList;
