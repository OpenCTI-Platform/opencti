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

import { CSSProperties, Suspense } from 'react';
import Grid from '@mui/material/Grid';
import { graphql, PreloadedQuery, useFragment, usePreloadedQuery } from 'react-relay';
import { useTheme } from '@mui/material/styles';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { PirOverviewCountsQuery } from './__generated__/PirOverviewCountsQuery.graphql';
import { PirOverviewCountsFragment$key } from './__generated__/PirOverviewCountsFragment.graphql';
import { useFormatter } from '../../../../components/i18n';
import { dayAgo } from '../../../../utils/Time';
import type { Theme } from '../../../../components/Theme';
import CardTitle from '../../../../components/common/card/CardTitle';
import CardNumber from '../../../../components/common/card/CardNumber';
import { buildPirCounts, PirCount } from './pir-overview-counts-utils';

const PirOverviewCountsDummy = () => {
  const theme = useTheme<Theme>();
  const dummyStyle: CSSProperties = {
    height: 97,
    background: theme.palette.background.paper,
  };
  return (
    <>
      <Grid size={{ xs: 3 }} style={dummyStyle}></Grid>
      <Grid size={{ xs: 3 }} style={dummyStyle}></Grid>
      <Grid size={{ xs: 3 }} style={dummyStyle}></Grid>
      <Grid size={{ xs: 3 }} style={dummyStyle}></Grid>
    </>
  );
};

const countsFragment = graphql`
  fragment PirOverviewCountsFragment on Pir {
    id
    pir_type
    pir_criteria {
      entity_types_to_flag
    }
  }
`;

const countsQuery = graphql`
  query PirOverviewCountsQuery($pirId: ID!, $startDate: DateTime) {
    pirRelationshipsDistribution(
      field: "entity_type",
      operation: count,
      startDate: $startDate
      relationship_type: "in-pir"
      pirId: $pirId
    ) {
      label
      value
    }
  }
`;

const PirOverviewCount = ({ label, value, value24h }: PirCount) => {
  const { t_i18n } = useFormatter();

  return (
    <Grid size={{ xs: 3 }}>
      <CardNumber
        label={t_i18n(`entity_${label}`)}
        entityType={label}
        value={value}
        diffLabel={t_i18n('24 hours')}
        diffValue={value24h}
      />
    </Grid>
  );
};

interface PirOverviewCountsComponentProps {
  pirType: string;
  entityTypesToFlag: string[];
  countsQueryRef: PreloadedQuery<PirOverviewCountsQuery>;
  counts24hQueryRef: PreloadedQuery<PirOverviewCountsQuery>;
}

const PirOverviewCountsComponent = ({
  pirType,
  entityTypesToFlag,
  countsQueryRef,
  counts24hQueryRef,
}: PirOverviewCountsComponentProps) => {
  const resultAll = usePreloadedQuery(countsQuery, countsQueryRef);
  const result24h = usePreloadedQuery(countsQuery, counts24hQueryRef);

  const counts = buildPirCounts(
    pirType,
    entityTypesToFlag,
    (resultAll.pirRelationshipsDistribution ?? []).filter((d) => !!d),
    (result24h.pirRelationshipsDistribution ?? []).filter((d) => !!d),
  );

  return counts.map((count) => (
    <PirOverviewCount
      key={count.label}
      {...count}
    />
  ));
};

interface PirOverviewCountsProps {
  data: PirOverviewCountsFragment$key;
}

const PirOverviewCounts = ({ data }: PirOverviewCountsProps) => {
  const { t_i18n } = useFormatter();
  const {
    id: pirId,
    pir_type,
    pir_criteria,
  } = useFragment(countsFragment, data);

  const countsQueryRef = useQueryLoading<PirOverviewCountsQuery>(
    countsQuery,
    { pirId },
  );
  const counts24hQueryRef = useQueryLoading<PirOverviewCountsQuery>(
    countsQuery,
    { pirId, startDate: dayAgo() },
  );

  return (
    <Grid size={{ xs: 12 }}>
      <CardTitle>
        {pir_type === 'THREAT_CUSTOM' ? t_i18n('Number of entities') : t_i18n('Number of threats')}
      </CardTitle>
      <Grid container spacing={3}>
        <Suspense fallback={<PirOverviewCountsDummy />}>
          {countsQueryRef && counts24hQueryRef && (
            <PirOverviewCountsComponent
              pirType={pir_type}
              entityTypesToFlag={pir_criteria.flatMap(({ entity_types_to_flag }) => entity_types_to_flag)}
              countsQueryRef={countsQueryRef}
              counts24hQueryRef={counts24hQueryRef}
            />
          )}
        </Suspense>
      </Grid>
    </Grid>
  );
};

export default PirOverviewCounts;
