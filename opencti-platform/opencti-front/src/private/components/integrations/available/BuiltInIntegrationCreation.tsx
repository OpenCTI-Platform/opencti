import React from 'react';
import SyncCreation from '@components/data/sync/SyncCreation';
import IngestionTaxiiCreation from '@components/data/ingestionTaxii/IngestionTaxiiCreation';
import IngestionTaxiiCollectionCreation from '@components/data/ingestionTaxiiCollection/IngestionTaxiiCollectionCreation';
import IngestionRssCreation from '@components/data/ingestionRss/IngestionRssCreation';
import { IngestionCsvCreationContainer } from '@components/data/ingestionCsv/IngestionCsvCreation';
import { IngestionJsonCreationContainer } from '@components/data/ingestionJson/IngestionJsonCreation';
import FormCreationContainer from '@components/data/forms/FormCreationContainer';
import { IngestionRssLinesDataTableQuery$variables } from '@components/data/ingestionRss/__generated__/IngestionRssLinesDataTableQuery.graphql';
import { BuiltInIntegrationKind } from '@components/integrations/available/builtInIntegrations';
import useOpenCreatedIntegration from '@components/integrations/available/useOpenCreatedIntegration';

interface BuiltInIntegrationCreationProps {
  activeKind: BuiltInIntegrationKind | null;
  onClose: () => void;
}

// Hosts the existing per-kind creation drawers, driven from the catalog cards.
// Every drawer stays mounted (closed) so opening one plays the standard
// slide-in transition instead of appearing already open. Once a feed is
// created, the user lands on its page (see useOpenCreatedIntegration).
const BuiltInIntegrationCreation = ({ activeKind, onClose }: BuiltInIntegrationCreationProps) => {
  const openCreatedIntegration = useOpenCreatedIntegration();
  const openCreated = (kind: BuiltInIntegrationKind) => (id: string) => openCreatedIntegration(kind, id);
  return (
    <>
      <SyncCreation
        open={activeKind === 'sync'}
        handleClose={onClose}
        onCreated={openCreated('sync')}
      />
      <IngestionTaxiiCreation
        triggerButton={false}
        open={activeKind === 'taxii'}
        handleClose={onClose}
        onCreated={openCreated('taxii')}
      />
      <IngestionTaxiiCollectionCreation
        open={activeKind === 'taxii-push'}
        handleClose={onClose}
        onCreated={openCreated('taxii-push')}
      />
      <IngestionRssCreation
        triggerButton={false}
        open={activeKind === 'rss'}
        handleClose={onClose}
        onCreated={openCreated('rss')}
        paginationOptions={{ count: 25 } as IngestionRssLinesDataTableQuery$variables}
      />
      <IngestionCsvCreationContainer
        triggerButton={false}
        open={activeKind === 'csv'}
        handleClose={onClose}
        onCreated={openCreated('csv')}
      />
      <IngestionJsonCreationContainer
        triggerButton={false}
        open={activeKind === 'json'}
        handleClose={onClose}
        onCreated={openCreated('json')}
        isDuplicated={false}
      />
      <FormCreationContainer
        triggerButton={false}
        open={activeKind === 'form'}
        handleClose={onClose}
        onCreated={openCreated('form')}
      />
    </>
  );
};

export default BuiltInIntegrationCreation;
