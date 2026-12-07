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

import { graphql, useFragment, useLazyLoadQuery } from 'react-relay';
import React, { Suspense, useMemo } from 'react';
import PirKnowledgeEntities, { PirKnowledgeCriterion } from '@components/pir/pir_knowledge/PirKnowledgeEntities';
import { PirKnowledgeFragment$data, PirKnowledgeFragment$key } from './__generated__/PirKnowledgeFragment.graphql';
import { PirKnowledgeTargetsQuery } from './__generated__/PirKnowledgeTargetsQuery.graphql';
import { inputToScoringRule } from '../pir_form/pir-scoring-rules';
import Loader, { LoaderVariant } from '../../../../components/Loader';
import { emptyFilterGroup, useGetDefaultFilterObject } from '../../../../utils/filters/filtersUtils';
import { usePaginationLocalStorage } from '../../../../utils/hooks/useLocalStorage';
import { PaginationOptions } from '../../../../components/list_lines';

const knowledgeFragment = graphql`
  fragment PirKnowledgeFragment on Pir {
    id
    pir_criteria {
      id
      name
      weight
      subject_types
      rules {
        name
      }
      scoring_rules {
        id
        points
        applies_to_type
        condition {
          kind
          filters
          relationship_type
          direction
          intermediate_type
          second_relationship_type
          target_ids
        }
      }
    }
  }
`;

// The entities the scoring rules end at, resolved at once to name them in the explanations.
const targetsQuery = graphql`
  query PirKnowledgeTargetsQuery($filters: FilterGroup, $count: Int) {
    stixCoreObjects(filters: $filters, first: $count) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

type PirKnowledgeTargets = Readonly<Record<string, { label: string; type: string }>>;

/**
 * The criteria of the PIR as the explanations read them: name, weight, flagged types, rules and scoring rules with their entities named.
 *
 * @param criteria The stored criteria.
 * @param targets The names and types of the entities the scoring rules end at.
 * @returns The criteria.
 */
const toKnowledgeCriteria = (criteria: PirKnowledgeFragment$data['pir_criteria'], targets: PirKnowledgeTargets): PirKnowledgeCriterion[] => {
  return criteria.map((criterion) => ({
    id: criterion.id,
    name: criterion.name,
    weight: criterion.weight,
    subject_types: criterion.subject_types,
    rules: criterion.rules,
    scoring_rules: criterion.scoring_rules.map((rule) => inputToScoringRule(rule, targets)),
  }));
};

interface PirKnowledgeListProps {
  pirId: string;
  criteria: PirKnowledgeFragment$data['pir_criteria'];
}

/**
 * The list of the flagged entities, the explanations naming the criteria and the scoring rules.
 *
 * @param props.criteria The stored criteria.
 * @param props.targets The names and types of the entities the scoring rules end at.
 */
const PirKnowledgeList = ({ pirId, criteria, targets }: PirKnowledgeListProps & { targets: PirKnowledgeTargets }) => {
  const LOCAL_STORAGE_KEY = `Pir-SourcesFlaggedList-${pirId}`;
  const knowledgeCriteria = useMemo(() => toKnowledgeCriteria(criteria, targets), [criteria, targets]);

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
        criteria={knowledgeCriteria}
        localStorage={localStorage}
        initialValues={initialValues}
        additionalHeaderButtons={[]}
      />
    </div>
  );
};

/**
 * Resolves the entities the scoring rules end at in one query, then shows the list.
 *
 * @param props.ids The ids to resolve, at least one.
 */
const PirKnowledgeTargetsLoader = ({ ids, ...props }: PirKnowledgeListProps & { ids: string[] }) => {
  const data = useLazyLoadQuery<PirKnowledgeTargetsQuery>(targetsQuery, {
    filters: { mode: 'and', filterGroups: [], filters: [{ key: ['ids'], values: ids }] },
    count: ids.length,
  });
  const targets = useMemo(() => Object.fromEntries((data.stixCoreObjects?.edges ?? [])
    .map(({ node }) => [node.id, { label: node.representative.main, type: node.entity_type }])), [data]);
  return <PirKnowledgeList {...props} targets={targets} />;
};

interface PirKnowledgeProps {
  data: PirKnowledgeFragment$key;
}

const PirKnowledge = ({ data }: PirKnowledgeProps) => {
  const pir = useFragment(knowledgeFragment, data);
  const ids = useMemo(() => [...new Set(pir.pir_criteria.flatMap((criterion) => criterion.scoring_rules
    .flatMap((rule) => rule.condition.target_ids ?? [])))], [pir]);

  return (
    <Suspense fallback={<Loader variant={LoaderVariant.inElement} />}>
      {ids.length > 0
        ? <PirKnowledgeTargetsLoader pirId={pir.id} criteria={pir.pir_criteria} ids={ids} />
        : <PirKnowledgeList pirId={pir.id} criteria={pir.pir_criteria} targets={{}} />}
    </Suspense>
  );
};

export default PirKnowledge;
