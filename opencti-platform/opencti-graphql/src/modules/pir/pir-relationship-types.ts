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

import { type Filter, type FilterGroup, FilterMode, FilterOperator } from '../../generated/graphql';
import { TYPE_FILTER } from '../../utils/filtering/filtering-constants';

/**
 * Read the relationship types a positive entity_type filter restricts to.
 *
 * @param filter The filter.
 * @returns The types, or null when the filter does not restrict the relationship type.
 */
const restrictingTypesOfFilter = (filter: Filter): string[] | null => {
  const keys = Array.isArray(filter.key) ? filter.key : [filter.key];
  const isPositiveType = keys.includes(TYPE_FILTER)
    && (!filter.operator || filter.operator === FilterOperator.Eq)
    && filter.values.length > 0;

  return isPositiveType
    ? filter.values as string[]
    : null;
};

/**
 * Read the relationship types a filter group restricts to, nested groups included.
 * - An AND group restricts to what its restricting members have in common.
 * - An OR group restricts only if every member does, to the union of their types.
 *
 * @param group The filter group.
 * @returns The types, or null when the group does not restrict the relationship type.
 */
const restrictingTypesOfGroup = (group: FilterGroup): string[] | null => {
  const members = [
    ...group.filters.map(restrictingTypesOfFilter),
    ...group.filterGroups.map(restrictingTypesOfGroup),
  ];
  if (members.length === 0) {
    return null;
  }

  const isAndLike = group.mode === FilterMode.And || members.length === 1;
  if (isAndLike) {
    const restricting = members.filter((types): types is string[] => types !== null);
    if (restricting.length === 0) {
      return null;
    }
    const common = restricting.reduce((kept, types) => kept.filter((type) => types.includes(type)));

    // Types that cannot all hold leave the rule unsatisfiable: keep the first member's types rather than none.
    return common.length > 0
      ? common
      : restricting[0];
  }

  if (members.some((types) => types === null)) {
    return null;
  }

  return [...new Set((members as string[][]).flat())];
};

/**
 * List the relationship types a relationship rule can only match, read from its positive entity_type filters
 * through the AND / OR structure of the rule. A type inside an OR next to an untyped condition, or a negated type,
 * restricts nothing.
 *
 * @param filters The filters of the relationship rule.
 * @returns The types, empty when the rule can match any relationship type.
 */
export const extractRestrictingRelationshipTypes = (filters: FilterGroup): string[] => {
  return [...new Set(restrictingTypesOfGroup(filters) ?? [])];
};
