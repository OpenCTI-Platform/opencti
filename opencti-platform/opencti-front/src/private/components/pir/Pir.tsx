/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import React, { Suspense } from 'react';
import { graphql, usePreloadedQuery } from 'react-relay';
import type { PreloadedQuery } from 'react-relay';
import { Route, Routes, useParams } from 'react-router';
import { PirQuery } from './__generated__/PirQuery.graphql';
import PirHeader from './PirHeader';
import PirTabs from './PirTabs';
import PirKnowledge from './pir_knowledge/PirKnowledge';
import PirOverview from './pir_overview/PirOverview';
import ErrorNotFound from '../../../components/ErrorNotFound';
import useQueryLoading from '../../../utils/hooks/useQueryLoading';
import Loader from '../../../components/Loader';
import PirAnalyses from './pir_analyses/PirAnalyses';
import PirHistory from './pir_history/PirHistory';

const pirQuery = graphql`
  query PirQuery($id: ID!) {
    pir(id: $id) {
      ...PirAnalysesFragment
      ...PirEditionFragment
      ...PirHeaderFragment
      ...PirHistoryFragment
      ...PirKnowledgeFragment
      ...PirOverviewFragment
      ...PirTabsFragment
    }
  }
`;

interface PirComponentProps {
  pirQueryRef: PreloadedQuery<PirQuery>;
}

const PirComponent = ({
  pirQueryRef,
}: PirComponentProps) => {
  const { pir } = usePreloadedQuery(pirQuery, pirQueryRef);

  if (!pir) return <ErrorNotFound />;

  return (
    <>
      <PirHeader data={pir} editionData={pir} />
      <PirTabs data={pir} />
      <Routes>
        <Route
          path="/"
          element={<PirOverview data={pir} />}
        />
        <Route
          path="/threats"
          element={<PirKnowledge data={pir} />}
        />
        <Route
          path="/activities"
          element={<PirHistory data={pir} />}
        />
        <Route
          path="/analyses"
          element={<PirAnalyses data={pir} />}
        />
      </Routes>
    </>
  );
};

const Pir = () => {
  const { pirId } = useParams() as { pirId?: string };
  if (!pirId) return <ErrorNotFound />;
  const pirQueryRef = useQueryLoading<PirQuery>(pirQuery, { id: pirId });

  return (
    <Suspense fallback={<Loader />}>
      {pirQueryRef && <PirComponent pirQueryRef={pirQueryRef} />}
    </Suspense>
  );
};

export default Pir;
