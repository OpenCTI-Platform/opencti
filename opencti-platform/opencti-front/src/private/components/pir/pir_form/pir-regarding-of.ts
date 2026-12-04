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

import { v4 as uuid } from 'uuid';
import type { Filter, FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import type { PirItemFormData, PirRuleFormData } from './pir-form-utils';
import type { PirRelationMapping } from './pir-scoring-rules';

// The filter the user picks to flag entities by a relationship ("In regards of"), and its sub-filters.
const REGARDING_OF = 'regardingOf';
const ID_SUBFILTER = 'id';
const RELATIONSHIP_TYPE_SUBFILTER = 'relationship_type';

// The filters of the relationship rule the "In regards of" filter maps to.
const TYPE_KEY = 'entity_type';
const OTHER_END_KEY: Record<'from' | 'to', string> = { from: 'toId', to: 'fromId' };

type Side = 'from' | 'to';

/**
 * Reads a rule's filters holding only one "In regards of" filter (equals, a relationship type at least, entities or
 * not): the shape a relationship rule says the same as.
 *
 * @param filters The filters of the rule.
 * @returns The relationship types and the entities of the filter, null for any other filters.
 */
export const soleRegardingOf = (filters: FilterGroup | undefined): { relationshipTypes: string[]; ids: string[] } | null => {
  if (!filters || (filters.filterGroups ?? []).length > 0 || (filters.filters ?? []).length !== 1) {
    return null;
  }
  const [filter] = filters.filters;
  if (filter.key !== REGARDING_OF || (filter.operator ?? 'eq') !== 'eq') {
    return null;
  }
  const subFilters = filter.values as { key: string; values: string[] }[];
  // Only the entities and the relationship types: a direction or an inferred sub-filter has no relationship rule twin.
  if (subFilters.some((sub) => ![ID_SUBFILTER, RELATIONSHIP_TYPE_SUBFILTER].includes(sub?.key))) {
    return null;
  }
  const valuesOf = (key: string) => subFilters.filter((sub) => sub.key === key).flatMap((sub) => sub.values ?? []);
  const relationshipTypes = valuesOf(RELATIONSHIP_TYPE_SUBFILTER);
  if (relationshipTypes.length === 0) {
    return null;
  }
  return { relationshipTypes, ids: valuesOf(ID_SUBFILTER) };
};

/**
 * Finds the side of the relationship the flagged entities sit on: the only side the schema allows for every
 * relationship type, flagged type and type of the entities named (any type when the rule names none).
 *
 * @param relationshipTypes The relationship types of the filter.
 * @param subjectTypes The flagged entity types.
 * @param targetTypes The types of the entities the filter names, empty when it names none.
 * @param allTypes The entity types of the platform.
 * @param mapping The relationships the platform allows between two types.
 * @returns The side, null when both sides or none fit.
 */
export const regardingOfSide = (
  relationshipTypes: readonly string[],
  subjectTypes: readonly string[],
  targetTypes: readonly string[],
  allTypes: readonly string[],
  mapping: PirRelationMapping,
): Side | null => {
  if (subjectTypes.length === 0) {
    return null;
  }
  const fits = (relationshipType: string, side: Side) => subjectTypes.every((subjectType) => {
    const allows = (otherType: string) => (side === 'from' ? mapping(subjectType, otherType) : mapping(otherType, subjectType)).includes(relationshipType);
    return targetTypes.length > 0 ? targetTypes.every(allows) : allTypes.some(allows);
  });
  const fromFits = relationshipTypes.every((type) => fits(type, 'from'));
  const toFits = relationshipTypes.every((type) => fits(type, 'to'));
  if (fromFits === toFits) {
    return null;
  }
  return fromFits ? 'from' : 'to';
};

/**
 * Builds a filter of the form.
 *
 * @param key The key.
 * @param values The values.
 * @returns The filter.
 */
const formFilter = (key: string, values: string[]): Filter => ({ id: uuid(), key, values, operator: 'eq', mode: 'or' });

/**
 * Turns a rule holding only an "In regards of" filter into the relationship rule saying the same: the relationships
 * of these types with the flagged entity on the given side, and the entities named on the other end.
 *
 * @param rule The rule (see soleRegardingOf).
 * @param side The side of the flagged entity (see regardingOfSide).
 * @returns The relationship rule, the rule itself when it holds other filters.
 */
export const regardingOfToRelationshipRule = (rule: PirRuleFormData, side: Side): PirRuleFormData => {
  const regarding = soleRegardingOf(rule.filters);
  if (!regarding) {
    return rule;
  }
  const { loaded_side: _, ...rest } = rule;
  return {
    ...rest,
    kind: 'relationship',
    subject_side: side,
    filters: {
      id: rule.filters.id ?? uuid(),
      mode: 'and',
      filterGroups: [],
      filters: [
        formFilter(TYPE_KEY, regarding.relationshipTypes),
        ...(regarding.ids.length > 0 ? [formFilter(OTHER_END_KEY[side], regarding.ids)] : []),
      ],
    },
  };
};

/**
 * Turns a relationship rule of the shape regardingOfToRelationshipRule gives back into the rule with an "In regards
 * of" filter the user wrote, so a stored PIR edits as it was created. Its side is kept (loaded_side), so it saves back
 * as the same relationship rule even when the schema allows both sides.
 *
 * @param rule The rule, as loaded.
 * @returns The entity rule, the rule itself when it has another shape.
 */
export const relationshipRuleToRegardingOf = (rule: PirRuleFormData): PirRuleFormData => {
  const { filters } = rule;
  if (rule.kind !== 'relationship' || !rule.subject_side || !filters || filters.mode !== 'and' || (filters.filterGroups ?? []).length > 0) {
    return rule;
  }
  const otherEndKey = OTHER_END_KEY[rule.subject_side];
  const isPlain = (filter: Filter) => (filter.operator ?? 'eq') === 'eq' && filter.values.every((value) => typeof value === 'string');
  const typeFilters = filters.filters.filter((filter) => filter.key === TYPE_KEY);
  const endFilters = filters.filters.filter((filter) => filter.key === otherEndKey);
  if (typeFilters.length !== 1 || endFilters.length > 1 || typeFilters.length + endFilters.length !== filters.filters.length
    || ![...typeFilters, ...endFilters].every(isPlain) || typeFilters[0].values.length === 0) {
    return rule;
  }
  const { subject_side: side, ...rest } = rule;
  return {
    ...rest,
    kind: 'entity',
    loaded_side: side,
    filters: {
      id: filters.id ?? uuid(),
      mode: 'and',
      filterGroups: [],
      filters: [{
        id: uuid(),
        key: REGARDING_OF,
        operator: 'eq',
        mode: 'and',
        values: [
          { key: ID_SUBFILTER, values: endFilters[0]?.values ?? [] },
          { key: RELATIONSHIP_TYPE_SUBFILTER, values: typeFilters[0].values },
        ],
      }],
    },
  };
};

/**
 * Lists the entities the "In regards of" rules of the items name, so their types can be fetched.
 *
 * @param items The items of the criteria step.
 * @returns The ids, each once.
 */
export const regardingOfIds = (items: readonly PirItemFormData[]): string[] => [...new Set(items
  .flatMap((item) => item.rules)
  .filter((rule) => rule.kind === 'entity')
  .flatMap((rule) => soleRegardingOf(rule.filters)?.ids ?? []))];

/**
 * Turns, before saving, the rules holding only an "In regards of" filter into relationship rules, when the schema
 * gives the flagged entities a single side, or when the rule was loaded from a relationship rule (its side kept). The
 * other rules stay as they are: an entity rule with an "In regards of" filter reads both sides of the relationship.
 *
 * @param items The items of the criteria step.
 * @param subjectTypes The flagged entity types.
 * @param typesById The types of the entities the rules name (see regardingOfIds).
 * @param allTypes The entity types of the platform.
 * @param mapping The relationships the platform allows between two types.
 * @returns The items to save.
 */
export const withRelationshipRules = (
  items: readonly PirItemFormData[],
  subjectTypes: readonly string[],
  typesById: Readonly<Record<string, string>>,
  allTypes: readonly string[],
  mapping: PirRelationMapping,
): PirItemFormData[] => items.map((item) => {
  let changed = false;
  const rules = item.rules.map((rule) => {
    const regarding = rule.kind === 'entity' ? soleRegardingOf(rule.filters) : null;
    if (!regarding) {
      return rule;
    }
    const targetTypes = regarding.ids.map((id) => typesById[id]);
    // An entity of unknown type (deleted, out of reach) gives no side; a rule loaded from a relationship rule keeps its.
    const schemaSide = targetTypes.every((type) => !!type)
      ? regardingOfSide(regarding.relationshipTypes, subjectTypes, targetTypes, allTypes, mapping)
      : null;
    const side = schemaSide ?? rule.loaded_side ?? null;
    if (!side) {
      return rule;
    }
    changed = true;
    return regardingOfToRelationshipRule(rule, side);
  });
  return changed ? { ...item, rules } : item;
});
