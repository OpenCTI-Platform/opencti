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
import { deserializeFilterGroupForFrontend, emptyFilterGroup } from '../../../utils/filters/filtersUtils';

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

// Filter keys whose values are entity ids, the same as PIR_ID_FILTER_KEYS of the backend (src/modules/pir/pir-utils.ts),
// which selects the containers of a PIR: the front cannot import backend code, keep the two in step.
const ID_FILTER_KEYS = [
  'objectLabel',
  'objectMarking',
  'createdBy',
  'objectAssignee',
  'objectParticipant',
  'objects',
  'fromId',
  'toId',
  'connectedToId',
  'connectedToId_sideEvents',
  'ids',
  'creator_id',
];

/**
 * Lists the entity ids named by a filter group: the values of the filters holding ids, the ids of regardingOf, and the
 * ones found in the groups of the dynamic filters and in the nested groups.
 *
 * @param group Filter group, as stored.
 * @returns The ids, duplicates included.
 */
const filterGroupReferencedIds = (group: FilterGroup): string[] => {
  const ids = (group.filters ?? []).flatMap(({ key, values }) => {
    const keys = [key].flat();
    if (keys.includes('dynamicFrom') || keys.includes('dynamicTo')) {
      return (values as FilterGroup[]).flatMap(filterGroupReferencedIds);
    }
    if (keys.includes('regardingOf') || keys.includes('dynamicRegardingOf')) {
      return (values as { key: string; values: unknown[] }[]).flatMap((value) => {
        if (value.key === 'dynamic') {
          return (value.values as FilterGroup[]).flatMap(filterGroupReferencedIds);
        }

        return value.key === 'id' ? value.values as string[] : [];
      });
    }

    return keys.some((k) => ID_FILTER_KEYS.includes(k)) ? values as string[] : [];
  });

  return [...ids, ...(group.filterGroups ?? []).flatMap(filterGroupReferencedIds)];
};

/**
 * Lists the entity ids the rules of a PIR name, whatever the kind of the rule and the filter.
 *
 * @param criteria Criteria of a PIR.
 * @returns The distinct ids.
 */
export const pirCriteriaReferencedIds = (criteria: ReadonlyArray<PirCriterionRules>): string[] => {
  return [...new Set(pirCriteriaToFilterGroups(criteria).flatMap(filterGroupReferencedIds))];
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
      const filters = (stored && deserializeFilterGroupForFrontend(rule.filters)) || emptyFilterGroup;

      return {
        id: `${criterion.id}-${index}`,
        kind,
        relationship_side: rule.relationship_side === 'to' ? 'to' : 'from',
        filters: kind === 'relationship' ? asRelationshipFilters(filters) : filters,
      };
    }),
  }));
};
