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

// Mirror of the backend list (pir-utils.ts): filter keys whose values are entity ids.
const PIR_ID_FILTER_KEYS = [
  'ids',
  'fromId',
  'toId',
  'objects',
  'objectLabel',
  'regardingOf',
  'dynamicFrom',
  'dynamicTo',
];

const PIR_DYNAMIC_FILTER_KEYS = ['dynamicFrom', 'dynamicTo'];

/**
 * Collects the entity ids referenced by a filter group: the values of the ids, fromId, toId,
 * objects and objectLabel filters, the `id` values of the regardingOf filters, and the ones
 * found in the groups of the dynamicFrom and dynamicTo filters, nested groups included.
 *
 * @param group The filter group to read.
 * @returns The ids found in the group, duplicates included.
 */
const collectFilterGroupIds = (group: FilterGroup): string[] => {
  const ids: string[] = [];

  (group.filters ?? []).forEach((filter) => {
    const keys = Array.isArray(filter.key)
      ? filter.key
      : [filter.key];
    if (!keys.some((key) => PIR_ID_FILTER_KEYS.includes(key))) return;

    if (keys.includes('regardingOf')) {
      const regardingIds = filter.values.find((value) => value?.key === 'id')?.values ?? [];
      ids.push(...regardingIds);
    } else if (keys.some((key) => PIR_DYNAMIC_FILTER_KEYS.includes(key))) {
      filter.values.forEach((value) => ids.push(...collectFilterGroupIds(value)));
    } else {
      ids.push(...filter.values.filter((value) => typeof value === 'string'));
    }
  });

  (group.filterGroups ?? []).forEach((child) => ids.push(...collectFilterGroupIds(child)));

  return ids;
};

/**
 * Parses the filters of a PIR rule, as the API gives them (a JSON string), without ever throwing:
 * a missing value, an invalid JSON or anything else than a filter group gives an empty filter group.
 *
 * @param filters The filters of the rule, a JSON string.
 * @returns The filter group of the rule, empty if it cannot be read.
 */
export const parsePirRuleFilters = (filters: string | null | undefined): FilterGroup => {
  const emptyGroup: FilterGroup = {
    mode: 'and',
    filters: [],
    filterGroups: [],
  };
  if (!filters) return emptyGroup;

  try {
    const parsed = JSON.parse(filters);
    const isFilterGroup = typeof parsed === 'object'
      && parsed !== null
      && Array.isArray(parsed.filters)
      && Array.isArray(parsed.filterGroups);

    return isFilterGroup
      ? parsed as FilterGroup
      : emptyGroup;
  } catch {
    return emptyGroup;
  }
};

/**
 * Tells if a criterion is in the rules shape. A criterion stored before the rules model
 * ({ filters, weight }) has no rules: it cannot be displayed, only reported as unsupported.
 *
 * @param criterion The criterion of a PIR.
 * @returns True if the criterion holds a list of rules.
 */
export const hasPirRules = <R>(
  criterion: { rules?: ReadonlyArray<R> | null },
): criterion is { rules: ReadonlyArray<R> } => Array.isArray(criterion.rules);

/**
 * Collects every entity id referenced by the rules of the criteria of a PIR, whatever the rule
 * kind. Front counterpart of the backend `extractPirReferencedIds`, with the same key list.
 * Criteria without rules (old shape) and rules whose filters cannot be parsed reference nothing.
 *
 * @param criteria Criteria of the PIR, the filters of each rule being a JSON string.
 * @returns The distinct ids referenced by the rules.
 */
export const extractPirReferencedIds = (
  criteria: ReadonlyArray<{ rules?: ReadonlyArray<{ filters: string }> | null }>,
): string[] => {
  const ids = criteria
    .flatMap((criterion) => (hasPirRules(criterion) ? criterion.rules : []))
    .flatMap((rule) => collectFilterGroupIds(parsePirRuleFilters(rule.filters)));

  return [...new Set(ids)];
};
