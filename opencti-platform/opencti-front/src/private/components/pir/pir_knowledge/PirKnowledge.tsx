/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { graphql, useFragment } from 'react-relay';
import React from 'react';
import PirKnowledgeEntities from '@components/pir/pir_knowledge/PirKnowledgeEntities';
import { PirKnowledgeFragment$key } from './__generated__/PirKnowledgeFragment.graphql';
import { emptyFilterGroup, useGetDefaultFilterObject } from '../../../../utils/filters/filtersUtils';
import { usePaginationLocalStorage } from '../../../../utils/hooks/useLocalStorage';
import { PaginationOptions } from '../../../../components/list_lines';

const knowledgeFragment = graphql`
  fragment PirKnowledgeFragment on Pir {
    id
  }
`;

interface PirKnowledgeProps {
  data: PirKnowledgeFragment$key;
}

const PirKnowledge = ({ data }: PirKnowledgeProps) => {
  const pir = useFragment(knowledgeFragment, data);
  const pirId = pir.id;
  const LOCAL_STORAGE_KEY = `Pir-SourcesFlaggedList-${pirId}`;

  const initialValues = {
    filters: {
      ...emptyFilterGroup,
      filters: useGetDefaultFilterObject(['pir_score', 'last_pir_score_date'], ['Stix-Domain-Object']),
    },
    searchTerm: '',
    sortBy: 'pir_score',
    orderAsc: false,
    openExports: false,
  };

  const localStorage = usePaginationLocalStorage<PaginationOptions>(
    LOCAL_STORAGE_KEY,
    initialValues,
  );

  return (
    <div>
      <PirKnowledgeEntities
        pirId={pirId}
        localStorage={localStorage}
        initialValues={initialValues}
        additionalHeaderButtons={[]}
      />
    </div>
  );
};

export default PirKnowledge;
