import React, { Suspense } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import { Navigate, useParams } from 'react-router';
import { Box } from '@mui/material';
import Card from '@common/card/Card';
import Breadcrumbs from '../../../components/Breadcrumbs';
import TitleMainEntity from '../../../components/common/typography/TitleMainEntity';
import Loader from '../../../components/Loader';
import ErrorNotFound from '../../../components/ErrorNotFound';
import { useFormatter } from '../../../components/i18n';
import useGranted, { KNOWLEDGE_KNHUNT } from '../../../utils/hooks/useGranted';
import HuntDetails from './HuntDetails';
import { HuntQuery } from './__generated__/HuntQuery.graphql';

// Runs need the right to hunt: without it they are not asked for, and the page still shows the hunt.
export const huntQuery = graphql`
  query HuntQuery($id: String!, $canSeeRuns: Boolean!) {
    hunt(id: $id) {
      id
      name
      ...HuntDetails_hunt
      runs(first: 1) @include(if: $canSeeRuns) {
        edges {
          node {
            id
          }
        }
      }
    }
  }
`;

// A hunt opens on its latest run, which holds the whole page. What is left here is a hunt whose runs cannot be seen.
const HuntComponent = ({ huntId }: { huntId: string }) => {
  const { t_i18n } = useFormatter();
  const canSeeRuns = useGranted([KNOWLEDGE_KNHUNT]);
  // Never from the store: the latest run it knows may have been deleted since.
  const { hunt } = useLazyLoadQuery<HuntQuery>(huntQuery, { id: huntId, canSeeRuns }, { fetchPolicy: 'network-only' });
  if (!hunt) return <ErrorNotFound />;
  const latestRun = hunt.runs?.edges[0]?.node;
  if (latestRun) return <Navigate to={`/dashboard/hunts/${hunt.id}/runs/${latestRun.id}`} replace={true} />;
  return (
    <>
      <Breadcrumbs elements={[
        canSeeRuns ? { label: t_i18n('Threat hunting'), link: '/dashboard/hunts' } : { label: t_i18n('Threat hunting') },
        { label: hunt.name, current: true },
      ]}
      />
      <Box sx={{ mb: 2.5 }}>
        <TitleMainEntity>{hunt.name}</TitleMainEntity>
      </Box>
      <Card title={t_i18n('Details')}><HuntDetails data={hunt} /></Card>
    </>
  );
};

const Hunt = () => {
  const { huntId } = useParams() as { huntId: string };
  return (
    <Suspense fallback={<Loader />}>
      <HuntComponent key={huntId} huntId={huntId} />
    </Suspense>
  );
};

export default Hunt;
