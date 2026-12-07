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

import { graphql } from 'react-relay';
import React, { ReactNode } from 'react';
import PirRadialScore from '@components/pir/pir_knowledge/PirRadialScore';
import { Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { PirKnowledgeEntities_SourcesFlaggedFragment$data } from './__generated__/PirKnowledgeEntities_SourcesFlaggedFragment.graphql';
import {
  PirKnowledgeEntitiesSourcesFlaggedListQuery,
  PirKnowledgeEntitiesSourcesFlaggedListQuery$variables,
} from './__generated__/PirKnowledgeEntitiesSourcesFlaggedListQuery.graphql';
import { PirKnowledgeEntities_SourceFlaggedFragment$data } from './__generated__/PirKnowledgeEntities_SourceFlaggedFragment.graphql';
import { formatFiltersInPirContext, isFilterGroupNotEmpty, useRemoveIdAndIncorrectKeysFromFilterGroupObject } from '../../../../utils/filters/filtersUtils';
import { PaginationLocalStorage } from '../../../../utils/hooks/useLocalStorage';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { DataTableProps } from '../../../../components/dataGrid/dataTableTypes';
import DataTable from '../../../../components/dataGrid/DataTable';
import { PaginationOptions } from '../../../../components/list_lines';
import { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import useAuth from '../../../../utils/hooks/useAuth';
import { LocalStorage } from '../../../../utils/hooks/useLocalStorageModel';
import { defaultRender } from '../../../../components/dataGrid/dataTableUtils';
import { useFormatter } from '../../../../components/i18n';
import { useComputeLink } from '../../../../utils/hooks/useAppData';
import { pirApplicableCriteriaCount, pirExplanationLines, signedPoints } from '../pir-page-utils';
import type { PirScoringRuleFormData } from '../pir_form/pir-scoring-rules';
import { usePirScoringRulePhrase } from '../pir_form/PirScoringRuleEditor';

const sourceFlaggedFragment = graphql`
  fragment PirKnowledgeEntities_SourceFlaggedFragment on StixDomainObject
  @argumentDefinitions(
    pirId: { type: "ID!"}
  ) {
    id
    entity_type
    created_at
    representative {
      main
    }
    objectLabel {
      id
      color
      value
    }
    objectMarking {
      id
      definition
      x_opencti_order
      x_opencti_color
    }
    creators {
      id
      name
    }
    createdBy {
      ... on Identity {
        name
      }
    }
    pirInformation(pirId: $pirId) {
      pir_score
      last_pir_score_date
      pir_explanation {
        criterion {
          id
        }
        scoring_rule_ids
      }
    }
  }
`;

const sourcesFlaggedFragment = graphql`
  fragment PirKnowledgeEntities_SourcesFlaggedFragment on Query
  @argumentDefinitions(
    pirId: { type: "ID!"}
    search: { type: "String" }
    count: { type: "Int", defaultValue: 25 }
    cursor: { type: "ID" }
    orderBy: { type: "StixDomainObjectsOrdering", defaultValue: created }
    orderMode: { type: "OrderingMode", defaultValue: asc }
    filters: { type: "FilterGroup" }
  )
  @refetchable(queryName: "PirsKnowledgeEntities_SourcesFlaggedRefetchQuery") {
    stixDomainObjects(
      search: $search
      first: $count
      after: $cursor
      orderBy: $orderBy
      pirId: $pirId
      orderMode: $orderMode
      filters: $filters
    ) @connection(key: "PaginationPirKnowledgeEntities_stixDomainObjects") {
      edges {
        node {
          id
          ...PirKnowledgeEntities_SourceFlaggedFragment
          @arguments(
            pirId: $pirId
          )
        }
      }
      pageInfo {
        endCursor
        hasNextPage
        globalCount
      }
    }
  }
`;

const sourcesFlaggedListQuery = graphql`
  query PirKnowledgeEntitiesSourcesFlaggedListQuery(
    $pirId: ID!
    $search: String
    $count: Int!
    $cursor: ID
    $orderBy: StixDomainObjectsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
  ) {
    ...PirKnowledgeEntities_SourcesFlaggedFragment
    @arguments(
      pirId: $pirId
      search: $search
      count: $count
      cursor: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    )
  }
`;

// A criterion as the explanations read it, its scoring rules with their entities named.
export interface PirKnowledgeCriterion {
  id: string;
  name: string;
  weight: number;
  subject_types: ReadonlyArray<string>;
  rules: ReadonlyArray<{ readonly name?: string | null }>;
  scoring_rules: PirScoringRuleFormData[];
}

interface PirKnowledgeEntitiesProps {
  pirId: string;
  criteria: ReadonlyArray<PirKnowledgeCriterion>;
  localStorage: PaginationLocalStorage<PaginationOptions>;
  initialValues: LocalStorage;
  additionalHeaderButtons: ReactNode[];
}

type PirInformation = NonNullable<PirKnowledgeEntities_SourceFlaggedFragment$data['pirInformation']>;

const PirKnowledgeEntities = ({
  pirId,
  criteria,
  localStorage,
  initialValues,
  additionalHeaderButtons,
}: PirKnowledgeEntitiesProps) => {
  const { ftd, t_i18n } = useFormatter();
  const computeLink = useComputeLink();
  const scoringRulePhrase = usePirScoringRulePhrase();

  const {
    viewStorage,
    helpers,
    localStorageKey,
    paginationOptions,
  } = localStorage;

  const filters = useRemoveIdAndIncorrectKeysFromFilterGroupObject(viewStorage.filters, ['Stix-Domain-Object']);

  const contextFilters: FilterGroup = {
    mode: 'and',
    filters: [
      { key: 'regardingOf',
        operator: 'eq',
        mode: 'and',
        values: [
          { key: 'id', values: [pirId], operator: 'eq', mode: 'or' },
          { key: 'relationship_type', values: ['in-pir'], operator: 'eq', mode: 'or' },
        ],
      },
    ],
    filterGroups: filters && isFilterGroupNotEmpty(filters)
      ? [formatFiltersInPirContext(filters, pirId)]
      : [],
  };
  const queryPaginationOptions = {
    ...paginationOptions,
    pirId,
    filters: contextFilters,
  } as unknown as PirKnowledgeEntitiesSourcesFlaggedListQuery$variables;

  const queryRef = useQueryLoading<PirKnowledgeEntitiesSourcesFlaggedListQuery>(
    sourcesFlaggedListQuery,
    queryPaginationOptions,
  );

  const {
    platformModuleHelpers: { isRuntimeFieldEnable },
  } = useAuth();
  const isRuntimeSort = isRuntimeFieldEnable() ?? false;

  const dataColumns: DataTableProps['dataColumns'] = {
    pirScore: {
      id: 'pir_score',
      label: 'Score',
      percentWidth: 6,
      isSortable: true,
      render: ({ entity_type, pirInformation }: { entity_type: string; pirInformation: PirInformation }) => {
        // The matched criteria, every rule of a matched group and the scoring rules that applied, found by their ids
        // in the criteria of the PIR.
        const lines = pirExplanationLines(pirInformation.pir_explanation, criteria);
        if (lines.length === 0) return <PirRadialScore value={pirInformation.pir_score} />;
        const total = Math.max(lines.length, pirApplicableCriteriaCount(criteria, entity_type));

        return (
          <Tooltip>
            <TooltipTrigger asChild>
              <div>
                <PirRadialScore value={pirInformation.pir_score} />
              </div>
            </TooltipTrigger>
            <TooltipContent>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <strong>
                  {t_i18n('Score {score}: matched {matched} of {total} rules', {
                    values: { score: pirInformation.pir_score, matched: lines.length, total },
                  })}
                </strong>
                {lines.map((line) => (
                  <div key={line.id}>
                    <div>{t_i18n('{name} (score {score})', { values: { name: line.name, score: line.weight } })}</div>
                    {line.rules.map((rule, index) => (
                      <div key={`rule-${index}`} style={{ paddingLeft: 12 }}>{rule}</div>
                    ))}
                    {line.scoringRules.map((rule) => (
                      <div key={rule.id} style={{ paddingLeft: 12 }}>
                        {`${signedPoints(rule.points)} ${scoringRulePhrase(rule)}`}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </TooltipContent>
          </Tooltip>
        );
      },
    },
    pirLastScoreDate: {
      id: 'last_pir_score_date',
      label: 'Last score evolution',
      percentWidth: 11,
      isSortable: true,
      render: ({ pirInformation }) => defaultRender(ftd(pirInformation.last_pir_score_date)),
    },
    entity_type: { percentWidth: 10 },
    name: { percentWidth: 20 },
    createdBy: { isSortable: isRuntimeSort },
    creator: { isSortable: isRuntimeSort },
    objectLabel: { percentWidth: 10 },
    created_at: { percentWidth: 11 },
    objectMarking: { isSortable: isRuntimeSort },
  };

  return (
    <>
      {queryRef && (
        <DataTable
          removeSelectAll
          disableLineSelection
          dataColumns={dataColumns}
          resolvePath={(d: PirKnowledgeEntities_SourcesFlaggedFragment$data) => {
            return d.stixDomainObjects?.edges?.map((e) => e?.node);
          }}
          storageKey={localStorageKey}
          initialValues={initialValues}
          contextFilters={contextFilters}
          preloadedPaginationProps={{
            linesQuery: sourcesFlaggedListQuery,
            linesFragment: sourcesFlaggedFragment,
            queryRef,
            nodePath: ['stixDomainObjects', 'pageInfo', 'globalCount'],
            setNumberOfElements: helpers.handleSetNumberOfElements,
          }}
          lineFragment={sourceFlaggedFragment}
          entityTypes={['Stix-Domain-Object']}
          searchContextFinal={{ entityTypes: ['Stix-Domain-Object'] }}
          currentView={viewStorage.view}
          getComputeLink={(e: PirKnowledgeEntities_SourceFlaggedFragment$data) => {
            if (!e.entity_type) return '';
            return computeLink(e);
          }}
          additionalHeaderButtons={additionalHeaderButtons}
          additionalFilterKeys={['pir_score', 'last_pir_score_date']}
        />
      )}
    </>
  );
};

export default PirKnowledgeEntities;
