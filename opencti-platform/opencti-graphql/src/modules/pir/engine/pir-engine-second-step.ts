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

import { type Filter, type FilterGroup, FilterMode, FilterOperator } from '../../../generated/graphql';
import type { ParsedPirRule, PirSubjectSide } from '../pir-types';
import { extractFiltersFromGroup } from '../../../utils/filtering/filtering-utils';
import {
  ID_SUBFILTER,
  INSTANCE_DYNAMIC_REGARDING_OF,
  INSTANCE_REGARDING_OF,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_SUBFILTER,
  RELATION_DYNAMIC_TO_FILTER,
  RELATION_TYPE_SUBFILTER,
  TYPE_FILTER,
} from '../../../utils/filtering/filtering-constants';

// A relationship of the other end (or of the subject) that changes the answer. Empty arrays mean "any".
export interface SecondStepTrigger {
  relationshipTypes: string[];
  ids: string[];
}

// How a relationship rule reaches its subjects from a related entity, and what of that entity it reads: the related
// entity is the end of the rule opposite the subject side, read by dynamicFrom ('from') or dynamicTo ('to').
// otherEndTypes are the types the related entity may have, null for any type. triggers are its own relationships
// read by the rule.
export interface OtherEndReach {
  kind: 'relationship-rule';
  end: 'from' | 'to';
  otherEndTypes: string[] | null;
  triggers: SecondStepTrigger[];
}

// Keys reading another element through a dynamic filter group.
const DYNAMIC_KEYS = [
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
  INSTANCE_DYNAMIC_REGARDING_OF,
];

// Keys reading the relationships of an entity.
const RELATIONSHIP_KEYS = [INSTANCE_REGARDING_OF, INSTANCE_DYNAMIC_REGARDING_OF];

/**
 * Read the entity types a dynamicFrom / dynamicTo filter accepts on its end, from an entity_type filter of its
 * inner filter groups. Null when it may accept any type: negative operator, or an inner group without an
 * entity_type filter at its top AND level.
 *
 * @param filter The dynamic filter.
 * @returns The accepted types, or null for any type.
 */
export const dynamicFilterEndTypes = (filter: Filter): string[] | null => {
  if (filter.operator && filter.operator !== FilterOperator.Eq) {
    return null;
  }
  const groups = filter.values as FilterGroup[];
  const typesPerGroup = groups.map((group) => {
    const isAndLike = group.mode === FilterMode.And
      || group.filters.length + group.filterGroups.length === 1;
    const typeFilter = group.filters.find((inner) => inner.key[0] === TYPE_FILTER
      && (!inner.operator || inner.operator === FilterOperator.Eq));

    return isAndLike && typeFilter
      ? typeFilter.values as string[]
      : null;
  });
  // AND of the groups: one restricted group is enough (a superset of the exact answer). OR: every group must be.
  if (filter.mode === FilterMode.And && groups.length > 1) {
    return typesPerGroup.find((types) => types !== null) ?? null;
  }

  return typesPerGroup.some((types) => types === null)
    ? null
    : typesPerGroup.flat() as string[];
};

/**
 * Read the keys of a filter, as an array whatever its stored shape.
 *
 * @param filter The filter.
 * @returns The filter keys.
 */
const filterKeys = (filter: Filter): string[] => {
  return Array.isArray(filter.key)
    ? filter.key
    : [filter.key];
};

/**
 * Read the values of a sub-filter of a composite filter (regardingOf, dynamicRegardingOf).
 *
 * @param filter The composite filter.
 * @param subKey The sub-filter key.
 * @returns The values of the sub-filter, empty when it is absent.
 */
const subFilterValues = (filter: Filter, subKey: string): any[] => {
  return filter.values.find((value) => value.key === subKey)?.values ?? [];
};

/**
 * Read the filter groups a dynamic filter reads its element with: the values of dynamicFrom / dynamicTo, the
 * dynamic sub-filter of dynamicRegardingOf.
 *
 * @param filter The dynamic filter.
 * @returns The inner filter groups.
 */
const dynamicGroups = (filter: Filter): FilterGroup[] => {
  return filterKeys(filter).includes(INSTANCE_DYNAMIC_REGARDING_OF)
    ? subFilterValues(filter, RELATION_DYNAMIC_SUBFILTER) as FilterGroup[]
    : filter.values as FilterGroup[];
};

/**
 * Tell if a filter group holds no filter, in itself or in its nested groups.
 *
 * @param group The filter group.
 * @returns True when the group has no condition.
 */
const isGroupEmpty = (group: FilterGroup): boolean => {
  return (group.filters ?? []).length === 0
    && (group.filterGroups ?? []).every(isGroupEmpty);
};

/**
 * Read the second-step triggers of filter groups: the relationships of the element they read, through their
 * regardingOf and dynamicRegardingOf filters at any AND / OR level. Filters inside a nested dynamic group are not
 * read (a condition two steps away, refused at creation). The operator is ignored: a negated condition
 * changes its answer on the same relationships.
 *
 * @param groups The filter groups of the element.
 * @returns The triggers, without duplicates.
 */
const readGroupsTriggers = (groups: FilterGroup[]): SecondStepTrigger[] => {
  const triggers = groups
    .flatMap((group) => extractFiltersFromGroup(group, RELATIONSHIP_KEYS))
    .map((filter) => ({
      relationshipTypes: subFilterValues(filter, RELATION_TYPE_SUBFILTER) as string[],
      ids: filterKeys(filter).includes(INSTANCE_REGARDING_OF)
        ? subFilterValues(filter, ID_SUBFILTER) as string[]
        : [],
    }));
  const uniqueTriggers = new Map(triggers.map((trigger) => [JSON.stringify(trigger), trigger]));

  return [...uniqueTriggers.values()];
};

/**
 * Read the second-step triggers of dynamic filters.
 *
 * @param filters The dynamic filters.
 * @returns The triggers, without duplicates.
 */
const readFiltersTriggers = (filters: Filter[]): SecondStepTrigger[] => {
  return readGroupsTriggers(filters.flatMap(dynamicGroups));
};

/**
 * Get the dynamic filter key reading an end of a relationship rule.
 *
 * @param end The end.
 * @returns dynamicFrom for 'from', dynamicTo for 'to'.
 */
const dynamicEndKey = (end: PirSubjectSide): string => {
  return end === 'from'
    ? RELATION_DYNAMIC_FROM_FILTER
    : RELATION_DYNAMIC_TO_FILTER;
};

/**
 * Read how a relationship rule reaches its subjects from a related entity: the dynamicFrom / dynamicTo filters on the
 * end opposite subjectSide give one reach, even without relationship condition (triggers empty, the other-end types
 * still read). The subject-side group is read by readSubjectTriggers. An entity or container rule reaches no related
 * entity: the relationships of a dynamicRegardingOf are its first step, and a dynamicRegardingOf with a condition on
 * the related entity is refused at creation (a PIR stored before is evaluated without following that entity).
 *
 * @param rule The rule.
 * @param subjectSide The side of the subject in a relationship rule, the rule's subject_side by default.
 * @returns The reaches of the rule, empty when it reads no related entity.
 */
export const readOtherEndReaches = (
  rule: ParsedPirRule,
  subjectSide: PirSubjectSide | undefined = rule.subject_side,
): OtherEndReach[] => {
  if (rule.kind !== 'relationship' || !subjectSide) {
    return [];
  }
  const end = subjectSide === 'from' ? 'to' : 'from';
  const endFilters = extractFiltersFromGroup(rule.filters, [dynamicEndKey(end)]);
  if (endFilters.length === 0) {
    return [];
  }
  const endTypes = endFilters.map(dynamicFilterEndTypes);

  return [{
    kind: 'relationship-rule',
    end,
    otherEndTypes: endTypes.some((types) => types === null)
      ? null
      : [...new Set(endTypes.flat() as string[])],
    triggers: readFiltersTriggers(endFilters),
  }];
};

/**
 * Read the relationships of the subject that a relationship rule reads through its dynamic group on the subject
 * side (dynamicFrom when the subject is the source, dynamicTo when it is the target).
 *
 * @param rule The rule.
 * @returns The triggers, empty for an entity or container rule.
 */
export const readSubjectTriggers = (rule: ParsedPirRule): SecondStepTrigger[] => {
  if (rule.kind !== 'relationship' || !rule.subject_side) {
    return [];
  }

  return readFiltersTriggers(extractFiltersFromGroup(rule.filters, [dynamicEndKey(rule.subject_side)]));
};

/**
 * Find a condition more than one step away from the related entity: inside a dynamic group (dynamicFrom, dynamicTo,
 * dynamicRegardingOf) of the rule, a dynamicFrom / dynamicTo, or a dynamicRegardingOf whose own dynamic group holds
 * a filter. A dynamicRegardingOf with an empty dynamic group only reads the relationships of the related entity:
 * it is allowed.
 *
 * @param rule The rule.
 * @returns The first deeper condition (its key and the key of the dynamic filter holding it), null when none.
 */
export const findDeeperCondition = (rule: ParsedPirRule): { inner: string; outer: string } | null => {
  const outerFilters = extractFiltersFromGroup(rule.filters, DYNAMIC_KEYS);
  for (const outerFilter of outerFilters) {
    const innerFilters = dynamicGroups(outerFilter).flatMap((group) => extractFiltersFromGroup(group, DYNAMIC_KEYS));
    const deeperFilter = innerFilters.find((innerFilter) => {
      return !filterKeys(innerFilter).includes(INSTANCE_DYNAMIC_REGARDING_OF)
        || !dynamicGroups(innerFilter).every(isGroupEmpty);
    });
    if (deeperFilter) {
      return {
        inner: filterKeys(deeperFilter).find((key) => DYNAMIC_KEYS.includes(key)) as string,
        outer: filterKeys(outerFilter).find((key) => DYNAMIC_KEYS.includes(key)) as string,
      };
    }
  }

  return null;
};
