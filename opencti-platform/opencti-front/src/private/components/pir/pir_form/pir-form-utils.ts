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

import type { FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { emptyFilterGroup, normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import type { FieldOption } from '../../../../utils/field';
import { PirAddInput } from './__generated__/PirCreationMutation.graphql';
import { threatLandscapeToCriteria } from './pir-threat-landscape';

export interface PirEditionFormData {
  name: string | null;
  description: string | null;
}

export interface PirRuleFormData {
  kind: 'entity' | 'relationship' | 'container';
  subject_side?: 'from' | 'to';
  filters: FilterGroup;
}

export interface PirCriterionFormData {
  weight: number;
  subject_types: string[];
  mode: 'and' | 'or';
  rules: PirRuleFormData[];
}

// TODO Task 10: the scoring rule of an item, filled by the scoring step.
export type PirScoringRuleFormData = Record<string, unknown>;

// An item of the criteria step: a named rule, or a group of rules all needed (AND). Filled by Task 8.
export interface PirItemFormData {
  id: string;
  kind: 'rule' | 'group';
  name: string;
  // The user renamed the item: its name no longer follows its rules.
  renamed: boolean;
  weight: number;
  rules: PirRuleFormData[];
  scoring_rules: PirScoringRuleFormData[];
}

export type PirFormType = 'THREAT_LANDSCAPE' | 'THREAT_CUSTOM';

export interface PirCreationFormData {
  pir_type: PirFormType;
  name: string;
  description: string;
  pir_rescan_days: number;
  confidence: number;
  // Custom PIR: the flagged entity types.
  subject_types: string[];
  // Threat landscape PIR: the targeted sectors and locations, as the entity pickers hold them.
  sectors: FieldOption[];
  locations: FieldOption[];
  // Custom PIR: the criteria of the current criteria step.
  criteria: PirCriterionFormData[];
  // Custom PIR: the items of the criteria step, used from Task 8 on.
  items: PirItemFormData[];
}

/**
 * Builds the form data of a new rule: an entity rule with no filter.
 *
 * @returns A rule ready to be pushed in the rules of a criterion.
 */
export const emptyPirRuleFormData = (): PirRuleFormData => ({
  kind: 'entity',
  filters: emptyFilterGroup,
});

/**
 * Builds the form data of a new criterion: weight 1, no subject type, AND mode and one empty rule.
 *
 * @returns A criterion ready to be pushed in the criteria of the form.
 */
export const emptyPirCriterionFormData = (): PirCriterionFormData => ({
  weight: 1,
  subject_types: [],
  mode: 'and',
  rules: [emptyPirRuleFormData()],
});

/**
 * Converts a rule of the form to the API input.
 * The filters are sent as objects (array keys, no frontend ids), and the subject side
 * only exists on relationship rules.
 *
 * @param rule Rule of the form.
 * @returns The rule input of the API.
 */
const pirRuleFormDataToInput = (rule: PirRuleFormData): PirAddInput['pir_criteria'][number]['rules'][number] => ({
  kind: rule.kind,
  ...(rule.kind === 'relationship'
    ? { subject_side: rule.subject_side }
    : {}),
  filters: normalizeFilterGroupForBackend(rule.filters),
});

/**
 * Transforms data of PIR creation form to API input: a threat landscape PIR gets one criterion per targeted sector
 * and location, a custom PIR the criteria of its criteria step.
 *
 * @param data Form data to convert.
 * @returns Object compatible with API format.
 */
export const pirFormDataToMutationInput = (data: PirCreationFormData): PirAddInput => ({
  pir_type: data.pir_type,
  name: data.name,
  description: data.description || undefined,
  pir_rescan_days: Number(data.pir_rescan_days),
  pir_criteria: data.pir_type === 'THREAT_LANDSCAPE'
    ? threatLandscapeToCriteria(
        data.sectors.map(({ value }) => value),
        data.locations.map(({ value }) => value),
        Object.fromEntries([...data.sectors, ...data.locations].map(({ value, label }) => [value, label])),
      )
    : data.criteria.map((criterion) => ({
        weight: Number(criterion.weight),
        subject_types: criterion.subject_types,
        mode: criterion.mode,
        rules: criterion.rules.map(pirRuleFormDataToInput),
      })),
  pir_filters: {
    mode: 'and',
    filterGroups: [],
    filters: [{
      key: ['confidence'],
      values: [`${data.confidence}`],
      operator: 'gte',
      mode: 'or',
    }],
  },
});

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
