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
import { emptyFilterGroup, normalizeFilterGroupForFrontend } from '../../../utils/filters/filtersUtils';

/**
 * The part of a PIR criterion the screens need: its id and the filters of its rules.
 */
export interface PirCriterionRules {
  readonly id?: string;
  readonly rules: ReadonlyArray<{ readonly filters: string }>;
}

/**
 * Tells whether a parsed value has the shape of a filter group: lists of filters and of nested groups.
 *
 * @param value Value parsed from the stored filters.
 * @returns True if the screens can read it as a filter group.
 */
const isFilterGroupShape = (value: unknown): value is FilterGroup => {
  return typeof value === 'object'
    && value !== null
    && Array.isArray((value as FilterGroup).filters)
    && Array.isArray((value as FilterGroup).filterGroups);
};

/**
 * Parses the filters of one rule, or returns nothing if they are not a filter group.
 *
 * @param filters Filters of the rule, as stored (a JSON string).
 * @returns The parsed filter group, or an empty list.
 */
const parseRuleFilters = (filters: string): FilterGroup[] => {
  try {
    const parsed: unknown = JSON.parse(filters);
    return isFilterGroupShape(parsed) ? [parsed] : [];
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

/**
 * The filters selecting the objects of a container to show for a PIR: the entities its criteria name, and the ones it
 * flags. The API refuses a filter without value, so the criteria that name no entity add none.
 *
 * @param referencedIds The ids named by the criteria of the PIR.
 * @param pirId The id of the PIR.
 * @returns The filter group.
 */
export const pirContainerObjectsFilters = (referencedIds: string[], pirId: string) => ({
  mode: 'or' as const,
  filterGroups: [],
  filters: [
    ...(referencedIds.length > 0 ? [{ key: ['ids'], values: referencedIds }] : []),
    {
      key: ['regardingOf'],
      values: [
        { key: 'relationship_type', values: ['in-pir'] },
        { key: 'id', values: [pirId] },
      ],
    },
  ],
});

/** A criterion as the screens that list criteria show it. */
export interface PirDisplayedCriterion {
  id: string;
  name: string;
  mode: 'and' | 'or';
  entityTypesToFlag: string[];
  rules: {
    id: string;
    kind: 'entity' | 'relationship' | 'container';
    relationship_side: 'from' | 'to';
    filters: FilterGroup;
  }[];
}

/** A criterion of a custom PIR, as the API returns it. */
export interface PirStoredCriterion {
  readonly id: string;
  readonly name: string;
  readonly mode: string;
  readonly entity_types_to_flag: ReadonlyArray<string>;
  readonly rules: ReadonlyArray<{
    readonly kind: string;
    readonly relationship_side?: string | null;
    readonly filters: string;
  }>;
}

/** Names the relationship type as the creation form does, so that the chips say "Relationship type". */
const asRelationshipFilters = (group: FilterGroup): FilterGroup => ({
  ...group,
  filters: group.filters.map((filter) => (filter.key === 'entity_type' ? { ...filter, key: 'relationship_type' } : filter)),
  filterGroups: group.filterGroups.map(asRelationshipFilters),
});

/**
 * Reads the stored criteria of a custom PIR as the creation form holds them, to show them the same way.
 *
 * @param criteria Criteria of the PIR.
 * @returns The criteria to display.
 */
export const pirCriteriaToCustomCriteria = (criteria: ReadonlyArray<PirStoredCriterion>): PirDisplayedCriterion[] => {
  return criteria.map((criterion) => ({
    id: criterion.id,
    name: criterion.name,
    mode: criterion.mode === 'or' ? 'or' : 'and',
    entityTypesToFlag: [...criterion.entity_types_to_flag],
    rules: criterion.rules.map((rule, index) => {
      const kind = rule.kind as PirDisplayedCriterion['rules'][number]['kind'];
      const [stored] = parseRuleFilters(rule.filters);
      const filters = stored ? normalizeFilterGroupForFrontend(stored) : emptyFilterGroup;

      return {
        id: `${criterion.id}-${index}`,
        kind,
        relationship_side: rule.relationship_side === 'to' ? 'to' : 'from',
        filters: kind === 'relationship' ? asRelationshipFilters(filters) : filters,
      };
    }),
  }));
};
