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

import type { FieldOption } from '../../../../utils/field';
import type { Filter, FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { removeEmptyFiltersFromList, serializeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import { PirAddInput } from './__generated__/PirCreationMutation.graphql';

export interface PirEditionFormData {
  name: string | null;
  description: string | null;
}

// A criterion of a custom PIR as the form holds it: its entity types to flag come from the
// "Flagged types" field of the form, the same for every criterion.
export interface PirCustomCriterionFormData {
  // Only identifies the criterion in the form, it is not sent to the API.
  id: string;
  name: string;
  // Whether all the rules must match, or any of them.
  mode: 'and' | 'or';
  rules: PirCustomRuleFormData[];
}

export interface PirCustomRuleFormData {
  // Only identifies the rule in the form, it is not sent to the API.
  id: string;
  // What the filters are applied to: the flagged entity, its relationships or its containers.
  kind: 'entity' | 'relationship' | 'container';
  // Side of the relationship where the flagged entity is, only read for a relationship rule.
  relationship_side: 'from' | 'to';
  filters: FilterGroup;
}

export type PirType = NonNullable<PirCreationFormData['pir_type']>;

export interface PirCreationFormData {
  pir_type?: 'THREAT_LANDSCAPE' | 'THREAT_CUSTOM';
  name: string;
  description: string;
  pir_rescan_days: number;
  confidence: number | null;
  // Properties for "THREAT_LANDSCAPE" PIR
  locations: FieldOption[];
  sectors: FieldOption[];
  // Properties for "THREAT_CUSTOM" PIR
  entity_types_to_flag: string[];
  criteria: PirCustomCriterionFormData[];
}

// Entities a threat landscape PIR flags (the same list as the migration of existing PIRs).
const THREAT_LANDSCAPE_ENTITY_TYPES_TO_FLAG = ['Campaign', 'Intrusion-Set', 'Threat-Actor', 'Malware'];

/**
 * Helper function to convert a list of entities to a PIR criteria.
 *
 * @param options List of entities to filter.
 * @param relType Type of the relation linked to the entities.
 * @returns An array of criteria for PIR, one per entity, named after the relation and the entity.
 */
const formOptionsToPirCriteria = (options: FieldOption[], relType: string): PirAddInput['pir_criteria'] => {
  return options.map((option) => ({
    name: `${relType} ${option.label}`,
    weight: 1,
    entity_types_to_flag: THREAT_LANDSCAPE_ENTITY_TYPES_TO_FLAG,
    mode: 'and',
    rules: [{
      kind: 'relationship',
      relationship_side: 'from',
      filters: {
        mode: 'and',
        filterGroups: [],
        filters: [
          { key: ['entity_type'], values: [relType], operator: 'eq', mode: 'or' },
          { key: ['toId'], values: [option.value], operator: 'eq', mode: 'or' },
        ],
      },
    }],
  }));
};

/**
 * The filter group of a rule in the format of the API. The relationship type of a relationship rule is picked with the
 * "relationship_type" filter, the API reads it on "entity_type".
 */
const toApiFilters = (filterGroup: FilterGroup): PirAddInput['pir_criteria'][number]['rules'][number]['filters'] => {
  const renameType = (group: FilterGroup): FilterGroup => ({
    ...group,
    filters: group.filters.map((filter) => (filter.key === 'relationship_type' ? { ...filter, key: 'entity_type' } : filter)),
    filterGroups: group.filterGroups.map(renameType),
  });

  return JSON.parse(serializeFilterGroupForBackend(renameType(filterGroup)));
};

/**
 * Transforms data of PIR creation form to API input.
 *
 * @param data Form data to convert.
 * @returns Object compatible with API format.
 */
export const pirFormDataToMutationInput = (data: PirCreationFormData): PirAddInput => {
  const pirType = data.pir_type ?? 'THREAT_LANDSCAPE';
  const criteria: PirAddInput['pir_criteria'] = pirType === 'THREAT_LANDSCAPE'
    ? [
        ...formOptionsToPirCriteria(data.locations, 'targets'),
        ...formOptionsToPirCriteria(data.sectors, 'targets'),
      ]
    : data.criteria.map((criterion) => ({
        name: criterion.name,
        weight: 1,
        mode: criterion.mode,
        entity_types_to_flag: data.entity_types_to_flag,
        rules: criterion.rules.map((rule) => ({
          kind: rule.kind,
          ...(rule.kind === 'relationship' ? { relationship_side: rule.relationship_side } : {}),
          filters: toApiFilters(rule.filters),
        })),
      }));

  return {
    name: data.name,
    pir_type: pirType,
    description: data.description || undefined,
    pir_rescan_days: Number(data.pir_rescan_days),
    pir_criteria: criteria,
    pir_filters: {
      mode: 'and',
      filterGroups: [],
      filters: [{
        key: ['confidence'],
        values: [`${data.confidence ?? 0}`],
        operator: 'gte',
        mode: 'or',
      }],
    },
  };
};

// A filter as the form holds it (string key) or as the API input holds it (array of keys).
interface PirFilter {
  readonly key: string | readonly string[];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly values: readonly any[];
}

// A filter group as the form holds it or as the API input holds it.
interface PirFilterGroup {
  readonly filters: readonly PirFilter[];
  readonly filterGroups: readonly PirFilterGroup[];
}

// Keys reading another element through a dynamic filter group.
const DYNAMIC_KEYS = ['dynamicFrom', 'dynamicTo', 'dynamicRegardingOf'];

// Keys reading an end of a relationship through a dynamic filter group.
const DYNAMIC_END_KEYS = ['dynamicFrom', 'dynamicTo'];

/**
 * Reads the keys of a filter, as an array whatever its shape: a string in the form, an array in the API input.
 *
 * @param filter The filter.
 * @returns The keys of the filter.
 */
const filterKeys = (filter: PirFilter): readonly string[] => {
  return typeof filter.key === 'string'
    ? [filter.key]
    : filter.key;
};

/**
 * Collects the filters of a group holding one of the keys, at any depth of nested filter groups (the dynamic groups
 * of the filters are not entered).
 *
 * @param group The filter group.
 * @param keys The keys to keep.
 * @returns The filters holding one of the keys.
 */
const extractFilters = (
  group: PirFilterGroup,
  keys: string[],
): PirFilter[] => {
  return [
    ...(group.filters ?? []).filter((filter) => filterKeys(filter).some((key) => keys.includes(key))),
    ...(group.filterGroups ?? []).flatMap((nested) => extractFilters(nested, keys)),
  ];
};

/**
 * Reads the values of a sub-filter of a composite filter (regardingOf, dynamicRegardingOf).
 *
 * @param filter The composite filter.
 * @param subKey The sub-filter key.
 * @returns The values of the sub-filter, empty when it is absent.
 */
const subFilterValues = (
  filter: PirFilter,
  subKey: string,
): PirFilterGroup[] => {
  return (filter.values as { key: string; values: PirFilterGroup[] }[])
    .find((value) => value.key === subKey)?.values ?? [];
};

/**
 * Reads the filter groups a dynamic filter reads its element with: the values of dynamicFrom / dynamicTo, the
 * dynamic sub-filter of dynamicRegardingOf.
 *
 * @param filter The dynamic filter.
 * @returns The inner filter groups.
 */
const dynamicGroups = (filter: PirFilter): PirFilterGroup[] => {
  return filterKeys(filter).includes('dynamicRegardingOf')
    ? subFilterValues(filter, 'dynamic')
    : filter.values as PirFilterGroup[];
};

/**
 * Tells if a filter group holds no filter, in itself or in its nested groups.
 *
 * @param group The filter group.
 * @returns True when the group has no condition.
 */
const isGroupEmpty = (group: PirFilterGroup): boolean => {
  return (group.filters ?? []).length === 0
    && (group.filterGroups ?? []).every(isGroupEmpty);
};

/**
 * Tells if a filter group holds, at any depth (nested groups and dynamic groups included), a dynamicRegardingOf
 * filter whose dynamic group holds a condition on the related entity. The same condition is written as a relationship
 * rule reading the related entity with dynamicFrom / dynamicTo, which the PIR keeps up to date. A dynamicRegardingOf
 * with an empty or missing dynamic group only reads the relationships of its element: it is allowed.
 *
 * Same rule as hasDynamicRegardingOfWithCondition of the backend (src/modules/pir/engine/pir-engine-second-step.ts),
 * which refuses such a PIR at creation: the front cannot import backend code, keep the two in step.
 *
 * @param filters The filters of a rule, in the form shape or in the API input shape.
 * @returns True when such a dynamicRegardingOf is found.
 */
export const hasDynamicRegardingOfWithCondition = (
  filters: PirFilterGroup | undefined,
): boolean => {
  if (!filters) {
    return false;
  }
  const hasCondition = extractFilters(filters, ['dynamicRegardingOf'])
    .some((filter) => !dynamicGroups(filter).every(isGroupEmpty));

  return hasCondition
    || extractFilters(filters, DYNAMIC_KEYS)
      .some((filter) => dynamicGroups(filter).some(hasDynamicRegardingOfWithCondition));
};

/**
 * Finds a condition more than one step away from the related entity that hasDynamicRegardingOfWithCondition (checked
 * first) leaves: a dynamicFrom / dynamicTo inside the group of a dynamicFrom / dynamicTo, at any AND / OR level of
 * either group.
 *
 * Same rule as findDeeperCondition of the backend (src/modules/pir/engine/pir-engine-second-step.ts), which refuses
 * such a PIR at creation: the front cannot import backend code, keep the two in step.
 *
 * @param filters The filters of a rule, in the form shape or in the API input shape.
 * @returns The first deeper condition (its key and the key of the dynamic filter holding it), null when none.
 */
export const findDeeperPirCondition = (
  filters: PirFilterGroup | undefined,
): { inner: string; outer: string } | null => {
  if (!filters) {
    return null;
  }

  for (const outerFilter of extractFilters(filters, DYNAMIC_END_KEYS)) {
    const [deeperFilter] = dynamicGroups(outerFilter)
      .flatMap((group) => extractFilters(group, DYNAMIC_END_KEYS));
    if (deeperFilter) {
      return {
        inner: filterKeys(deeperFilter).find((key) => DYNAMIC_END_KEYS.includes(key)) as string,
        outer: filterKeys(outerFilter).find((key) => DYNAMIC_END_KEYS.includes(key)) as string,
      };
    }
  }

  return null;
};

/**
 * Tells if a filter group holds, at any depth (dynamic groups included), a filter left without a value. Such a filter
 * is dropped when sent to the API, which would widen what the rule matches.
 *
 * @param filters The filters of a rule, in the form shape.
 * @returns True when such a filter is found.
 */
const hasFilterWithoutValue = (filters: PirFilterGroup): boolean => {
  const list = (filters.filters ?? []) as Filter[];

  return removeEmptyFiltersFromList(list).length !== list.length
    || (filters.filterGroups ?? []).some(hasFilterWithoutValue)
    || extractFilters(filters, DYNAMIC_KEYS)
      .some((filter) => dynamicGroups(filter).some(hasFilterWithoutValue));
};

/**
 * Why the filters of a rule cannot be used to create a PIR.
 *
 * @param filters The filters of a rule, in the form shape.
 * @returns The message to translate, null when the filters can be used.
 */
export const getPirRuleError = (filters: PirFilterGroup): string | null => {
  if (hasFilterWithoutValue(filters)) {
    return 'A filter has no value: set one or remove the filter.';
  }
  if (hasDynamicRegardingOfWithCondition(filters)) {
    return 'A dynamic "In regards of" filter cannot have a condition on the related entity: use a relationship rule with a dynamic source or target.';
  }
  if (findDeeperPirCondition(filters)) {
    return 'A dynamic source or target filter cannot be placed inside another one.';
  }

  return null;
};
