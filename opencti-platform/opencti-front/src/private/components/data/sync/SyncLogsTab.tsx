import React, { Suspense, useEffect, useState } from 'react';
import { graphql, PreloadedQuery, usePreloadedQuery, useQueryLoader } from 'react-relay';
import Box from '@mui/material/Box';
import Stack from '@mui/material/Stack';
import { IconButton, Spinner, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../../../components/common/tooltip/TooltipTrigger';
import { RefreshOutlined } from '@mui/icons-material';
import { useFormatter } from '../../../../components/i18n';
import type { SyncLogsTabQuery } from './__generated__/SyncLogsTabQuery.graphql';
import IngestionLogTab from '../IngestionLogTab';

export const syncLogsTabQuery = graphql`
  query SyncLogsTabQuery($id: String!) {
    synchronizerLogs(id: $id) {
      timestamp
      level
      type
      identifier
      message
      meta
    }
  }
`;

interface SyncLogsTabProps {
  feedId: string;
  feedName: string;
}

const SyncLogsTabBody: React.FC<{
  queryRef: PreloadedQuery<SyncLogsTabQuery>;
  feedName: string;
}> = ({ queryRef, feedName }) => {
  const data = usePreloadedQuery(syncLogsTabQuery, queryRef);
  const logs = (data?.synchronizerLogs ?? []).filter((e): e is NonNullable<typeof e> => e != null);
  return <IngestionLogTab name={feedName} logHistory={logs} />;
};

const SyncLogsTab: React.FC<SyncLogsTabProps> = ({ feedId, feedName }) => {
  const { t_i18n } = useFormatter();
  const [queryRef, loadQuery] = useQueryLoader<SyncLogsTabQuery>(syncLogsTabQuery);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    loadQuery({ id: feedId }, { fetchPolicy: 'network-only' });
  }, [feedId, loadQuery]);

  useEffect(() => {
    setRefreshing(false);
  }, [queryRef]);

  const handleRefresh = () => {
    setRefreshing(true);
    loadQuery({ id: feedId }, { fetchPolicy: 'network-only' });
  };

  return (
    <Box>
      <Stack
        direction="row"
        sx={{
          justifyContent: 'flex-end',
          mb: 1,
        }}
      >
        <Tooltip>
          <TooltipTrigger asChild>
            <IconButton
              size="sm"
              priority="tertiary"
              onClick={handleRefresh}
              disabled={refreshing || !queryRef}
              aria-label={t_i18n('Refresh')}
              icon={<RefreshOutlined fontSize="small" sx={{ opacity: refreshing ? 0.6 : 1 }} aria-hidden />}
            />
          </TooltipTrigger>
          <TooltipContent>{t_i18n('Refresh')}</TooltipContent>
        </Tooltip>
      </Stack>
      {queryRef ? (
        <Suspense
          fallback={(
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
              <Spinner size="xl" label={t_i18n('Loading synchronizer logs...')} />
            </Box>
          )}
        >
          <SyncLogsTabBody queryRef={queryRef} feedName={feedName} />
        </Suspense>
      ) : (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
          <Spinner size="xl" label={t_i18n('Loading synchronizer logs...')} />
        </Box>
      )}
    </Box>
  );
};

export default SyncLogsTab;
