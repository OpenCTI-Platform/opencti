import React from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Link as RouterLink } from 'react-router';
import { Box, Stack } from '@mui/material';
import { Card, Icon, Text } from '@filigran/design-system';
import Button from '@common/button/Button';
import { useFormatter } from '../../../components/i18n';
import { HuntSourceNoticeQuery } from './__generated__/HuntSourceNoticeQuery.graphql';

const huntSourceNoticeQuery = graphql`
  query HuntSourceNoticeQuery {
    huntSources {
      id
      active
    }
  }
`;

// Shown when nothing can be searched, and why.
const HuntSourceNotice = () => {
  const { t_i18n } = useFormatter();
  const { huntSources } = useLazyLoadQuery<HuntSourceNoticeQuery>(huntSourceNoticeQuery, {}, { fetchPolicy: 'store-and-network' });
  if (huntSources.some((source) => source.active)) return null;
  const inactive = huntSources.length > 0;
  return (
    <Card padding={16}>
      <Stack direction="row" spacing={2} sx={{ alignItems: 'center' }}>
        <Icon name="satellite-dish" size={20} />
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Text variant="content-base-bold" as="p">
            {inactive ? t_i18n('Your hunt platforms are not running') : t_i18n('Connect a platform to start hunting')}
          </Text>
          <Text variant="content-compact" as="p" className="text-default-secondary">
            {inactive
              ? t_i18n('A hunt runs in your SIEM or EDR through its hunt connector. Start the connector to hunt again.')
              : t_i18n('A hunt runs in your SIEM or EDR through a hunt connector, such as Elastic Hunt. An administrator deploys one per platform.')}
          </Text>
        </Box>
        <Button variant="secondary" component={RouterLink} to="/dashboard/integrations/catalog?type=INTERNAL_HUNT">
          {t_i18n('Browse hunt connectors')}
        </Button>
      </Stack>
    </Card>
  );
};

export default HuntSourceNotice;
