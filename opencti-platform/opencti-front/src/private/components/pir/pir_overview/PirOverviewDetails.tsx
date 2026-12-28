/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import React from 'react';
import { graphql, useFragment } from 'react-relay';
import { Grid, Typography } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import { PirOverviewDetailsRedisFragment$key } from '@components/pir/pir_overview/__generated__/PirOverviewDetailsRedisFragment.graphql';
import { PirOverviewDetailsFragment$key } from './__generated__/PirOverviewDetailsFragment.graphql';
import ExpandableMarkdown from '../../../../components/ExpandableMarkdown';
import { useFormatter } from '../../../../components/i18n';
import ItemCreators from '../../../../components/ItemCreators';
import FilterIconButton from '../../../../components/FilterIconButton';
import { minutesBetweenDates, streamEventIdToDate, stringFormatMinutes } from '../../../../utils/Time';
import PirCriteriaDisplay from '../PirCriteriaDisplay';
import type { Theme } from '../../../../components/Theme';
import CardAccordion from '../../../../components/common/card/CardAccordion';
import { pirCriteriaToCustomCriteria, pirCriteriaToFilterGroups } from '../pir-criteria-utils';
import PirCriteriaList from '../PirCriteriaList';
import Tag from '@common/tag/Tag';
import Label from '../../../../components/common/label/Label';
import PirOverviewRescan from './PirOverviewRescan';

const detailsFragment = graphql`
  fragment PirOverviewDetailsFragment on Pir {
    id
    description
    pir_rescan_days
    created_at
    lastEventId
    creators {
      id
      name
    }
    pir_filters
    pir_type
    pir_criteria {
      id
      name
      mode
      entity_types_to_flag
      rules {
        kind
        relationship_side
        filters
      }
    }
    queue_messages
    pirRescan {
      status
      step
      step_count
      checked
      flagged
      unflagged
      refreshed
      ended_at
      error
    }
  }
`;

const detailsRedisFragment = graphql`
  fragment PirOverviewDetailsRedisFragment on Query {
    redisStreamInfo {
      lastEventId
    }
  }
`;

interface PirOverviewDetailsProps {
  data: PirOverviewDetailsFragment$key;
  dataStream: PirOverviewDetailsRedisFragment$key;
}

/**
 * Card with the details of a PIR, including its processing state (live stream and rescan).
 */
const PirOverviewDetails = ({ data, dataStream }: PirOverviewDetailsProps) => {
  const theme = useTheme<Theme>();
  const { t_i18n, fldt, n } = useFormatter();
  const pir = useFragment(detailsFragment, data);
  const { redisStreamInfo } = useFragment(detailsRedisFragment, dataStream);
  const lastEventDate = streamEventIdToDate(pir.lastEventId);
  const lastStreamEventDate = streamEventIdToDate(redisStreamInfo?.lastEventId);
  const diffInMinutes = minutesBetweenDates(lastEventDate, lastStreamEventDate);

  const criteria = pirCriteriaToFilterGroups(pir.pir_criteria);

  return (
    <Grid size={{ xs: 12 }}>
      <CardAccordion
        title="PIR Details"
        preview={(
          <div style={{
            flex: 1,
            display: 'flex',
            gap: theme.spacing(3),
            justifyContent: 'space-between',
            marginRight: theme.spacing(5),
          }}
          >
            <div>
              <Label>{t_i18n('Rescan period (days)')}</Label>
              <Typography variant="body2" gutterBottom>
                {pir.pir_rescan_days}
              </Typography>
            </div>
            <div>
              <Label>{t_i18n('Filters')}</Label>
              <FilterIconButton
                key={pir.pir_filters}
                filters={JSON.parse(pir.pir_filters)}
                entityTypes={['Stix-Core-Object']}
                variant="tag"
              />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(1) }}>
              <Label>{t_i18n('Processing')}</Label>
              <div style={{ display: 'flex', alignItems: 'center', gap: theme.spacing(1) }}>
                <Typography variant="body2">{t_i18n('Live stream')}:</Typography>
                <Tag
                  label={diffInMinutes > 1 ? `${stringFormatMinutes(diffInMinutes, t_i18n)} ${t_i18n('behind live stream')}` : t_i18n('ON TIME')}
                  labelTextTransform="none"
                  tooltipTitle={`${t_i18n('Last event processed')}: ${fldt(lastEventDate)}`}
                />
              </div>
              <PirOverviewRescan rescan={pir.pirRescan} />
              <Tag label={`${n(pir.queue_messages)} ${t_i18n('messages in queue')}`} />
            </div>
            <div>
              <Label>{t_i18n('Creation date')}</Label>
              {fldt(pir.created_at)}
            </div>
            <div>
              <Label>{t_i18n('Creators')}</Label>
              <ItemCreators creators={pir.creators ?? []} />
            </div>
          </div>
        )}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: theme.spacing(3) }}>
          <div>
            <Label>{t_i18n('Description')}</Label>
            <ExpandableMarkdown source={pir.description} limit={400} />
          </div>
          <div>
            <Label>{t_i18n('Criteria')}</Label>
            {pir.pir_type === 'THREAT_CUSTOM'
              ? <PirCriteriaList criteria={pirCriteriaToCustomCriteria(pir.pir_criteria)} />
              : <PirCriteriaDisplay criteria={criteria} full />}
          </div>
        </div>
      </CardAccordion>
    </Grid>
  );
};

export default PirOverviewDetails;
