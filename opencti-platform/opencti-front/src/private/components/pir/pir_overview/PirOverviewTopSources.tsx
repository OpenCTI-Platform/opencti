/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import Grid from '@mui/material/Grid';
import { graphql, useFragment } from 'react-relay';
import StixCoreObjectsDonut from '../../common/stix_core_objects/StixCoreObjectsDonut';
import PirRelationshipsDonut from '@components/pir/PirRelationshipsDonut';
import { PirOverviewTopSourcesFragment$key } from './__generated__/PirOverviewTopSourcesFragment.graphql';
import { useFormatter } from '../../../../components/i18n';
import Card from '../../../../components/common/card/Card';

const topSourcesFragment = graphql`
  fragment PirOverviewTopSourcesFragment on Pir {
    id
  }
`;

interface PirOverviewTopSourcesProps {
  data: PirOverviewTopSourcesFragment$key;
}

const PirOverviewTopSources = ({ data }: PirOverviewTopSourcesProps) => {
  const { t_i18n } = useFormatter();
  const { id } = useFragment(topSourcesFragment, data);

  const flaggedEntitiesTopSourcesDataSelection = [
    {
      attribute: 'created-by.internal_id',
      isTo: false,
      filters: {
        mode: 'and',
        filters: [
          {
            key: 'regardingOf',
            values: [
              { key: 'relationship_type', values: ['in-pir'] },
              { key: 'id', values: [id] },
            ],
          },
        ],
        filterGroups: [],
      },
    },
  ];

  const config = {
    startDate: null,
    endDate: null,
  };

  return (
    <Grid container spacing={3}>
      <Grid size={{ xs: 6 }}>
        <Card
          padding="small"
          title={t_i18n('Top authors of threat entities')}
        >
          <StixCoreObjectsDonut
            dataSelection={flaggedEntitiesTopSourcesDataSelection}
            variant="inLine"
            height={250}
            withoutTitle
            popover={undefined}
            host={undefined}
            config={config}
          />
        </Card>
      </Grid>
      <Grid size={{ xs: 6 }}>
        <Card
          padding="small"
          title={t_i18n('Top authors of relationships from threats')}
        >
          <PirRelationshipsDonut pirId={id} />
        </Card>
      </Grid>
    </Grid>
  );
};

export default PirOverviewTopSources;
