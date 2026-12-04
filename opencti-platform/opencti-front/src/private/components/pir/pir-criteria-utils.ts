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

import { FilterGroup } from '../../../utils/filters/filtersHelpers-types';

/**
 * The part of a PIR criterion the screens need: its id and the filters of its rules.
 */
export interface PirCriterionRules {
  readonly id?: string;
  readonly rules: ReadonlyArray<{ readonly filters: string }>;
}

/**
 * Parses the filters of one rule, or returns nothing if they cannot be parsed.
 *
 * @param filters Filters of the rule, as stored (a JSON string).
 * @returns The parsed filter group, or an empty list.
 */
const parseRuleFilters = (filters: string): FilterGroup[] => {
  try {
    return [JSON.parse(filters) as FilterGroup];
  } catch {
    return [];
  }
};

/**
 * Lists the filter groups of every rule of the given criteria, in order.
 *
 * @param criteria Criteria of a PIR.
 * @returns The parsed filters of their rules; filters that cannot be parsed are skipped.
 */
export const pirCriteriaToFilterGroups = (criteria: ReadonlyArray<PirCriterionRules>): FilterGroup[] => {
  return criteria.flatMap(({ rules }) => rules.flatMap(({ filters }) => parseRuleFilters(filters)));
};

/**
 * Lists the filter groups of the criteria an entity is flagged for.
 *
 * @param explanations Explanations of the flag, each naming its criterion by id.
 * @param criteria Criteria of the PIR.
 * @returns The filters of each explained criterion once, in the order of the explanations;
 * an explanation whose criterion is unknown is skipped.
 */
export const pirExplanationsToFilterGroups = (
  explanations: ReadonlyArray<{ readonly criterion: { readonly id: string } }>,
  criteria: ReadonlyArray<PirCriterionRules>,
): FilterGroup[] => {
  const criterionIds = [...new Set(explanations.map(({ criterion }) => criterion.id))];

  return criterionIds.flatMap((criterionId) => {
    const criterion = criteria.find(({ id }) => id === criterionId);

    return criterion
      ? pirCriteriaToFilterGroups([criterion])
      : [];
  });
};

/**
 * Keeps the filter groups the criteria chips can display: those holding a relationship type and a target.
 *
 * @param groups Filter groups of PIR criteria.
 * @returns The groups with both an `entity_type` and a `toId` filter.
 */
export const pirDisplayableFilterGroups = (groups: FilterGroup[]): FilterGroup[] => {
  return groups.filter(({ filters }) => {
    const hasRelationshipType = filters.some(({ key }) => key.includes('entity_type'));
    const hasTarget = filters.some(({ key }) => key.includes('toId'));

    return hasRelationshipType && hasTarget;
  });
};
