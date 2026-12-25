/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import React, { Suspense, useEffect } from 'react';
import { Route, Routes, useParams } from 'react-router';
import { graphql, usePreloadedQuery, useQueryLoader } from 'react-relay';
import type { PreloadedQuery } from 'react-relay';
import { RootPlaybookQuery } from './__generated__/RootPlaybookQuery.graphql';
import { PlaybookComponentsQuery } from './__generated__/PlaybookComponentsQuery.graphql';
import Playbook, { playbookComponentsQuery } from './Playbook';
import Loader from '../../../../components/Loader';
import ErrorNotFound from '../../../../components/ErrorNotFound';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';

const playbookQuery = graphql`
  query RootPlaybookQuery($id: String!) {
    playbook(id: $id) {
      ...Playbook_playbook
    }
  }
`;

interface RootPlaybookComponentProps {
  playbookQueryRef: PreloadedQuery<RootPlaybookQuery>;
  playbookComponentsQueryRef: PreloadedQuery<PlaybookComponentsQuery>;
}

const RootPlaybookComponent = ({
  playbookQueryRef,
  playbookComponentsQueryRef,
}: RootPlaybookComponentProps) => {
  const data = usePreloadedQuery(playbookQuery, playbookQueryRef);
  const { playbook } = data;
  if (!playbook) return <ErrorNotFound />;

  return (
    <Routes>
      <Route
        path="/"
        element={(
          <Playbook
            dataPlaybook={playbook}
            playbookComponentsQueryRef={playbookComponentsQueryRef}
          />
        )}
      />
    </Routes>
  );
};

const RootPlaybook = () => {
  const { playbookId } = useParams();
  if (!playbookId) return <ErrorNotFound />;

  const playbookComponentsQueryRef = useQueryLoading<PlaybookComponentsQuery>(
    playbookComponentsQuery,
  );

  const [playbookQueryRef, loadPlaybookQuery] = useQueryLoader<RootPlaybookQuery>(playbookQuery);
  useEffect(() => {
    loadPlaybookQuery({ id: playbookId }, { fetchPolicy: 'network-only' });
  }, [playbookId]);

  return (
    <Suspense fallback={<Loader />}>
      {playbookQueryRef && playbookComponentsQueryRef && (
        <RootPlaybookComponent
          playbookQueryRef={playbookQueryRef}
          playbookComponentsQueryRef={playbookComponentsQueryRef}
        />
      )}
    </Suspense>
  );
};

export default RootPlaybook;
