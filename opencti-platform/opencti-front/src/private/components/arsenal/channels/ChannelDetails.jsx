import React from 'react';
import { graphql, useFragment } from 'react-relay';
import Grid from '@mui/material/Grid';
import CustomFieldValuesDisplay from '@components/common/custom_fields/CustomFieldValuesDisplay';
import Card from '@common/card/Card';
import { useFormatter } from '../../../../components/i18n';
import ExpandableMarkdown from '../../../../components/ExpandableMarkdown';
import ItemOpenVocabList from '../../../../components/ItemOpenVocabList';
import Label from '../../../../components/common/label/Label';

const ChannelDetailsFragment = graphql`
  fragment ChannelDetails_channel on Channel {
    id
    entity_type
    customFieldValues {
      ...CustomFieldValuesDisplay_values @relay(mask: false)
    }
    description
    channel_types
  }
`;

export const ChannelDetails = ({
  channelData,
}) => {
  const { t_i18n } = useFormatter();
  const channel = useFragment(ChannelDetailsFragment, channelData);
  return (
    <Card title={t_i18n('Details')}>
      <Grid container={true} spacing={2}>
        <Grid size={12}>
          <Label>
            {t_i18n('Description')}
          </Label>
          <ExpandableMarkdown source={channel.description} limit={400} />
        </Grid>
        <Grid size={6}>
          <Label>
            {t_i18n('Channel types')}
          </Label>
          <ItemOpenVocabList type="channel_types_ov" values={channel.channel_types} />
        </Grid>
        <CustomFieldValuesDisplay entityType={channel.entity_type} values={channel.customFieldValues ?? []} />
      </Grid>
    </Card>
  );
};

export default ChannelDetails;
