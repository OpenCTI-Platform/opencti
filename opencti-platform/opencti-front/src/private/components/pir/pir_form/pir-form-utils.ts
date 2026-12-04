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
import type { FieldOption } from '../../../../utils/field';
import { PirAddInput } from './__generated__/PirCreationMutation.graphql';
import type { PirUpdateInput } from './__generated__/PirEditionUpdateMutation.graphql';
import { criteriaToItems, itemsToCriteria, type PirCriterionData } from './pir-items';
import { relationshipRuleToRegardingOf } from './pir-regarding-of';
import type { PirScoringRuleFormData } from './pir-scoring-rules';
import { criteriaToThreatLandscape, THREAT_LANDSCAPE_SUBJECT_TYPES, threatLandscapeToCriteria } from './pir-threat-landscape';

export interface PirRuleFormData {
  kind: 'entity' | 'relationship' | 'container';
  subject_side?: 'from' | 'to';
  // Hidden: the side of the relationship rule an "In regards of" rule was loaded from, so it saves back the same.
  loaded_side?: 'from' | 'to';
  // The name of a rule of a group, following its filters.
  name?: string;
  filters: FilterGroup;
}

export type { PirScoringRuleFormData } from './pir-scoring-rules';

// The score (stored as the weight of the criterion) and the scoring rules of a criterion, set by the scoring step.
export interface PirCriterionScoringFormData {
  weight: number;
  scoring_rules: PirScoringRuleFormData[];
}

// An item of the criteria step: a named rule, or a group of rules all needed (AND). Each item is a criterion.
export interface PirItemFormData {
  id: string;
  kind: 'rule' | 'group';
  name: string;
  // The user renamed the item: its name no longer follows its rules.
  renamed: boolean;
  weight: number;
  // How the rules combine: AND for the items made here, a stored criterion may be OR.
  mode?: 'and' | 'or';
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
  // Custom PIR: the items of the criteria step.
  items: PirItemFormData[];
  // Threat landscape PIR: the weight and scoring rules of the criterion of each sector and location, by its id
  // (missing: weight 1, no scoring rule).
  tl_scoring: Record<string, PirCriterionScoringFormData>;
  // Threat landscape PIR edited: the id of the stored criterion of each sector and location, by its id (a target added
  // has none).
  tl_ids?: Record<string, string>;
  // The user edited a score (an edited PIR counts as edited): adding or removing a rule no longer splits 100 again.
  scores_edited?: boolean;
}

/**
 * Transforms data of PIR creation form to API input: a threat landscape PIR gets one criterion per targeted sector
 * and location, a custom PIR one criterion per item of its criteria step, flagging the flagged types of the PIR.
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
        data.tl_scoring,
        data.tl_ids,
      )
    : itemsToCriteria(data.items, data.subject_types),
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

// The names and types of entities, by id.
export type PirTargets = Readonly<Record<string, { label: string; type: string }>>;

// A stored PIR, as the edit form reads it (rule filters and PIR filters as JSON strings).
export interface PirStoredData {
  readonly name: string;
  readonly description?: string | null;
  readonly pir_type: string;
  readonly pir_rescan_days: number;
  readonly pir_filters: string;
  readonly pir_criteria: ReadonlyArray<PirCriterionData & {
    readonly subject_types: readonly string[];
    readonly rules: ReadonlyArray<{ readonly kind: string; readonly name?: string | null; readonly subject_side?: string | null; readonly filters: string }>;
  }>;
}

/**
 * Lists the entities a stored PIR names by id: the targeted sectors and locations of a threat landscape PIR, and the
 * entities its scoring rules link to. The edit form resolves their names and types.
 *
 * @param pir The stored PIR.
 * @returns The ids, each once.
 */
export const pirReferencedIds = (pir: PirStoredData): string[] => {
  const landscape = pir.pir_type === 'THREAT_LANDSCAPE'
    ? criteriaToThreatLandscape(pir.pir_criteria)
    : { sectorIds: [], locationIds: [] };
  const scoringTargets = pir.pir_criteria.flatMap((criterion) => (criterion.scoring_rules ?? [])
    .flatMap((rule) => rule.condition.target_ids ?? []));
  return [...new Set([...landscape.sectorIds, ...landscape.locationIds, ...scoringTargets])];
};

/**
 * Reads the minimum confidence back from the stored filters of a PIR.
 *
 * @param pirFilters The stored filters, as a JSON string.
 * @returns The minimum confidence, 0 when the filters hold none.
 */
const storedConfidence = (pirFilters: string): number => {
  try {
    const parsed = JSON.parse(pirFilters) as { filters?: { key: string | string[]; values: unknown[] }[] };
    const filter = (parsed?.filters ?? []).find(({ key }) => [key].flat().includes('confidence'));
    const value = Number(filter?.values?.[0]);
    return Number.isFinite(value) ? value : 0;
  } catch {
    return 0;
  }
};

/**
 * Reads a stored PIR back to the data of the form: the items of a custom PIR (ids kept), the targeted sectors and
 * locations of a threat landscape PIR, their weights and scoring rules.
 *
 * @param pir The stored PIR.
 * @param targets The names and types of the entities it names by id (see pirReferencedIds); an entity left unresolved
 * keeps the name of its criterion, or its id.
 * @returns The form data.
 */
export const pirToFormData = (pir: PirStoredData, targets: PirTargets = {}): PirCreationFormData => {
  const base = {
    name: pir.name,
    description: pir.description ?? '',
    pir_rescan_days: pir.pir_rescan_days,
    confidence: storedConfidence(pir.pir_filters),
  };
  if (pir.pir_type === 'THREAT_LANDSCAPE') {
    const { sectorIds, locationIds, scoring, names, ids } = criteriaToThreatLandscape(pir.pir_criteria, targets);
    // An entity left unresolved (deleted, or out of the user's reach) shows with its criterion's name and target type.
    const option = (id: string, fallbackType: string): FieldOption => ({
      value: id,
      label: targets[id]?.label ?? names[id] ?? id,
      type: targets[id]?.type || fallbackType,
    });
    return {
      ...base,
      pir_type: 'THREAT_LANDSCAPE',
      // Shown, never changed: the flagged types of a threat landscape PIR are fixed.
      subject_types: THREAT_LANDSCAPE_SUBJECT_TYPES,
      sectors: sectorIds.map((id) => option(id, 'Sector')),
      locations: locationIds.map((id) => option(id, 'Location')),
      items: [],
      tl_scoring: scoring,
      tl_ids: ids,
      scores_edited: true,
    };
  }
  return {
    ...base,
    pir_type: 'THREAT_CUSTOM',
    subject_types: [...new Set(pir.pir_criteria.flatMap((criterion) => criterion.subject_types))],
    sectors: [],
    locations: [],
    items: criteriaToItems(pir.pir_criteria, targets),
    tl_scoring: {},
    scores_edited: true,
  };
};

/**
 * The criteria of the form as the API receives them, for comparison: filters without their frontend ids, names as
 * sent.
 *
 * @param data The form data.
 * @returns The criteria input.
 */
const comparableCriteria = (data: PirCreationFormData): string => {
  // A rule saved as a relationship rule reads as the "In regards of" filter the user wrote, as the form loads it.
  const items = data.items.map((item) => ({ ...item, rules: item.rules.map(relationshipRuleToRegardingOf) }));
  return JSON.stringify(pirFormDataToMutationInput({ ...data, items }).pir_criteria);
};

/**
 * Tells if the criteria of the form (flagged types, sectors and locations, weights and scoring rules included)
 * differ from the loaded ones.
 *
 * @param initial The form data of the loaded PIR.
 * @param current The form data now.
 * @returns True when they differ.
 */
const hasCriteriaChanges = (initial: PirCreationFormData, current: PirCreationFormData): boolean => {
  return comparableCriteria(initial) !== comparableCriteria(current);
};

/**
 * Tells if saving the edit of a PIR re-checks its look-back period: its criteria, flagged types or look-back period
 * changed. The name and the description alone do not.
 *
 * @param initial The form data of the loaded PIR.
 * @param current The form data now.
 * @returns True when saving re-checks the look-back period.
 */
export const hasRecheckChanges = (initial: PirCreationFormData, current: PirCreationFormData): boolean => {
  return Number(initial.pir_rescan_days) !== Number(current.pir_rescan_days) || hasCriteriaChanges(initial, current);
};

/**
 * Transforms the data of the edit form to the update input of the API: the name and the description, and the
 * look-back period and the criteria (ids kept) only when they changed, so that a rename does not re-check the PIR.
 *
 * @param initial The form data of the loaded PIR.
 * @param data The form data to save.
 * @returns The update input.
 */
export const pirFormDataToUpdateInput = (initial: PirCreationFormData, data: PirCreationFormData): PirUpdateInput => ({
  name: data.name,
  description: data.description,
  ...(Number(initial.pir_rescan_days) !== Number(data.pir_rescan_days)
    ? { pir_rescan_days: Number(data.pir_rescan_days) }
    : {}),
  ...(hasCriteriaChanges(initial, data)
    ? { pir_criteria: pirFormDataToMutationInput(data).pir_criteria }
    : {}),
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
