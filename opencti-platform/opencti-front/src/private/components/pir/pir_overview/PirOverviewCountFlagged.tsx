/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { graphql, useFragment } from 'react-relay';
import Grid from '@mui/material/Grid';
import { PirOverviewCountFlaggedFragment$key } from './__generated__/PirOverviewCountFlaggedFragment.graphql';
import { useFormatter } from '../../../../components/i18n';
import PirRelationshipsMultiAreaChart from '../PirRelationshipsMultiAreaChart';
import Card from '../../../../components/common/card/Card';

const countFlaggedFragment = graphql`
  fragment PirOverviewCountFlaggedFragment on Pir {
    id
  }
`;

interface PirOverviewCountFlaggedProps {
  data: PirOverviewCountFlaggedFragment$key;
}

const PirOverviewCountFlagged = ({ data }: PirOverviewCountFlaggedProps) => {
  const { t_i18n } = useFormatter();
  const { id } = useFragment(countFlaggedFragment, data);

  return (
    <Grid size={{ xs: 12 }}>
      <Card
        padding="small"
        title={t_i18n('Number of threats over time')}
      >
        <PirRelationshipsMultiAreaChart pirId={id} />
      </Card>
    </Grid>
  );
};

export default PirOverviewCountFlagged;
