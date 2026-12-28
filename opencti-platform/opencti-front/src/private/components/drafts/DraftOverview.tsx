import React, { FunctionComponent } from 'react';
import { DraftRootFragment$data } from '@components/drafts/__generated__/DraftRootFragment.graphql';
import { Grid, Stack } from '@mui/material';
import useOverviewLayoutCustomization from '../../../utils/hooks/useOverviewLayoutCustomization';
import DraftBasicInformation from './DraftBasicInformation';
import DraftDetails from '@components/drafts/DraftDetails';
import DraftEdition from '@components/drafts/DraftEdition';
import DraftDelete from '@components/drafts/DraftDelete';
import { useGetCurrentUserAccessRight } from '../../../utils/authorizedMembers';
import useGranted, { KNOWLEDGE_KNUPDATE } from '../../../utils/hooks/useGranted';

interface DraftOverviewProps {
  draft: DraftRootFragment$data;
}

const DraftOverview: FunctionComponent<DraftOverviewProps> = ({ draft }) => {
  const draftOverviewLayoutCustomization = useOverviewLayoutCustomization(draft.entity_type);
  const currentAccessRight = useGetCurrentUserAccessRight(draft.currentUserAccessRight);
  const canEdit = useGranted([KNOWLEDGE_KNUPDATE]) && currentAccessRight.canEdit;

  return (
    <>
      {canEdit && (
        <Stack
          direction="row"
          sx={{
            justifyContent: 'flex-end',
            gap: 1,
          }}
        >
          <DraftDelete draftId={draft.id} entityId={draft.entity_id} currentUserAccessRight={draft.currentUserAccessRight} />
          <DraftEdition draftId={draft.id} overviewData={draft} />
        </Stack>
      )}
      <Grid
        data-testid="draft-overview-panels"
        container={true}
        spacing={3}
        style={{ marginBottom: 20 }}
      >
        {
          draftOverviewLayoutCustomization.map(({ key, width }) => {
            switch (key) {
              case 'details':
                return (
                  <Grid key={key} size={width} data-testid="draft-overview-details">
                    <DraftDetails draft={draft} />
                  </Grid>
                );
              case 'basicInformation':
                return (
                  <Grid key={key} size={width} data-testid="draft-overview-basic-information">
                    <DraftBasicInformation draft={draft} />
                  </Grid>
                );
              default:
                return null;
            }
          })
        }
      </Grid>
    </>
  );
};

export default DraftOverview;
