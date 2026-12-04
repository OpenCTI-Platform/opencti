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
import { deserializeFilterGroupForFrontend, emptyFilterGroup, isFilterGroupNotEmpty, normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import type { PirCriterionDisplayData } from '../PirCriteriaDisplay';
import type { PirCriterionInput, PirRuleInput } from './__generated__/PirCreationMutation.graphql';
import type { PirItemFormData, PirRuleFormData } from './pir-form-utils';
import { relationshipRuleToRegardingOf } from './pir-regarding-of';
import { inputToScoringRule, type PirScoringRuleData, scoringRuleToInput } from './pir-scoring-rules';

// The longest name of an item, the user's own or the default one.
export const PIR_ITEM_MAX_NAME_LENGTH = 80;

// The most values a filter summary names, the others are counted.
const MAX_SUMMARY_VALUES = 3;

type Translate = (text: string, options?: { values: Record<string, string | number> }) => string;

/**
 * Cuts a name too long for an item, an ellipsis marking the cut.
 *
 * @param name The name.
 * @returns The name, at most PIR_ITEM_MAX_NAME_LENGTH characters long.
 */
export const capItemName = (name: string): string => {
  return name.length > PIR_ITEM_MAX_NAME_LENGTH
    ? `${name.slice(0, PIR_ITEM_MAX_NAME_LENGTH - 1).trimEnd()}…`
    : name;
};

/**
 * Builds a new rule: an entity rule with no filter.
 *
 * @returns The rule.
 */
export const newPirRule = (): PirRuleFormData => ({
  kind: 'entity',
  filters: emptyFilterGroup,
});

/**
 * Builds a new item of the criteria step, holding one empty rule. Its name follows its rules until the user renames
 * it, and its weight is 1 until the scoring step changes it.
 *
 * @param kind A rule, or a group of rules all needed.
 * @returns The item.
 */
export const newPirItem = (kind: PirItemFormData['kind']): PirItemFormData => ({
  id: uuid(),
  kind,
  name: '',
  renamed: false,
  weight: 1,
  rules: [newPirRule()],
  scoring_rules: [],
});

/**
 * Converts a rule of the form to the API input: filters as objects (array keys, no frontend ids), a subject side on
 * a relationship rule only.
 *
 * @param rule The rule of the form.
 * @param name The name the rule is stored with.
 * @returns The rule input of the API.
 */
const ruleToInput = (rule: PirRuleFormData, name: string | undefined): PirRuleInput => ({
  kind: rule.kind,
  ...(name
    ? { name }
    : {}),
  ...(rule.kind === 'relationship'
    ? { subject_side: rule.subject_side }
    : {}),
  filters: normalizeFilterGroupForBackend(rule.filters),
});

/**
 * The name an item is sent with: its own, or, while it has none, its kind and position ("Rule 1", "Group 2").
 *
 * @param item The item.
 * @param index The position of the item.
 * @returns The name, never empty.
 */
export const sentItemName = (item: PirItemFormData, index: number): string => {
  return item.name.trim() || `${item.kind === 'group' ? 'Group' : 'Rule'} ${index + 1}`;
};

/**
 * Converts the items of the criteria step to the criteria of the API: one criterion per item, its rules all needed
 * (AND, or the mode of a stored criterion), flagging the flagged types of the PIR. A rule takes the name of its item,
 * the rules of a group keep their own. No criterion is sent without a name.
 *
 * @param items The items of the criteria step.
 * @param subjectTypes The flagged entity types of the PIR.
 * @returns The criteria input of the API.
 */
export const itemsToCriteria = (
  items: PirItemFormData[],
  subjectTypes: string[],
): PirCriterionInput[] => items.map((item, index) => ({
  id: item.id,
  name: sentItemName(item, index),
  weight: Number(item.weight),
  subject_types: subjectTypes,
  mode: item.mode ?? 'and',
  rules: item.rules.map((rule) => ruleToInput(rule, item.kind === 'rule' ? sentItemName(item, index) : rule.name)),
  ...(item.scoring_rules.length > 0
    ? { scoring_rules: item.scoring_rules.map(scoringRuleToInput) }
    : {}),
}));

// A rule as stored or as sent to the API: filters as a JSON string or as an object.
export interface PirRuleData {
  readonly kind: string;
  readonly name?: string | null;
  readonly subject_side?: string | null;
  readonly filters: unknown;
}

// A criterion as stored or as sent to the API.
export interface PirCriterionData {
  readonly id?: string | null;
  readonly name?: string | null;
  readonly weight: number;
  readonly mode?: string | null;
  readonly rules: readonly PirRuleData[];
  readonly scoring_rules?: readonly PirScoringRuleData[] | null;
}

/**
 * Converts criteria back to the items of the criteria step: a criterion of one rule is a rule, one of several rules a
 * group. A stored name stays as it is: the item counts as renamed.
 *
 * @param criteria The criteria, stored or sent to the API.
 * @param targets The names and types of the entities the scoring rules link to, by id.
 * @returns The items.
 */
export const criteriaToItems = (
  criteria: readonly PirCriterionData[],
  targets: Readonly<Record<string, { label: string; type: string }>> = {},
): PirItemFormData[] => criteria.map((criterion) => ({
  id: criterion.id ?? uuid(),
  kind: criterion.rules.length > 1 ? 'group' : 'rule',
  name: criterion.name ?? '',
  renamed: !!criterion.name,
  weight: criterion.weight,
  mode: criterion.mode === 'or' ? 'or' : 'and',
  // A relationship rule saved from an "In regards of" filter edits as that filter.
  rules: criterion.rules.map((rule) => relationshipRuleToRegardingOf({
    kind: rule.kind as PirRuleFormData['kind'],
    ...(rule.name && criterion.rules.length > 1
      ? { name: rule.name }
      : {}),
    ...(rule.kind === 'relationship'
      ? { subject_side: (rule.subject_side ?? 'from') as PirRuleFormData['subject_side'] }
      : {}),
    filters: deserializeFilterGroupForFrontend(rule.filters as string) ?? emptyFilterGroup,
  })),
  scoring_rules: (criterion.scoring_rules ?? []).map((rule) => inputToScoringRule(rule, targets)),
}));

/**
 * Finds the first filter of a group: its own first filter, or the first one of its nested groups.
 *
 * @param group The filter group.
 * @returns The first filter, undefined when the group holds none.
 */
const firstFilter = (group: FilterGroup | undefined): Filter | undefined => {
  if (!group) {
    return undefined;
  }
  return group.filters?.[0] ?? (group.filterGroups ?? []).map(firstFilter).find((filter) => !!filter);
};

// How a filter summary reads the keys and the values of the filters.
interface PirFilterLabels {
  key: (key: string) => string;
  value: (key: string, value: string) => string;
}

/**
 * Reads the values of a filter as labels: plain values as they are, the sub-filters of a composite filter
 * (regardingOf) by their values, the group of a dynamic filter (dynamicFrom, dynamicTo) by its own summary.
 *
 * @param filter The filter.
 * @param labels How keys and values read.
 * @returns The labels of the values.
 */
const valueLabels = (filter: Filter, labels: PirFilterLabels): string[] => (filter.values ?? []).flatMap((value) => {
  if (typeof value === 'string') {
    return [labels.value(filter.key, value)];
  }
  if (value && typeof value === 'object' && 'filters' in value) {
    const summary = filterSummary(value as FilterGroup, labels);
    return summary ? [summary] : [];
  }
  if (value && typeof value === 'object' && 'key' in value) {
    const sub = value as { key: string; values: unknown[] };
    return (sub.values ?? []).filter((v): v is string => typeof v === 'string').map((v) => labels.value(sub.key, v));
  }
  return [];
});

/**
 * Sums up a rule's filters by their first filter: its key, then its first values ("Malware types: ransomware").
 *
 * @param filters The filters of the rule.
 * @param labels How keys and values read.
 * @returns The summary, empty when the rule has no filter.
 */
export const filterSummary = (filters: FilterGroup | undefined, labels: PirFilterLabels): string => {
  const filter = firstFilter(filters);
  if (!filter) {
    return '';
  }
  const values = valueLabels(filter, labels);
  const shown = values.slice(0, MAX_SUMMARY_VALUES).join(', ');
  const more = values.length > MAX_SUMMARY_VALUES ? ` +${values.length - MAX_SUMMARY_VALUES}` : '';
  return values.length > 0
    ? `${labels.key(filter.key)}: ${shown}${more}`
    : labels.key(filter.key);
};

/**
 * The name an item takes while the user has not renamed it: a rule is named after the summary of its filters, a group
 * after its first rule and its second one, or after its first rule and the count of the others.
 *
 * @param item The item.
 * @param t Translates the words of the name.
 * @param summarize Sums up a rule, see filterSummary.
 * @returns The name, at most PIR_ITEM_MAX_NAME_LENGTH characters long.
 */
export const defaultItemName = (
  item: PirItemFormData,
  t: Translate,
  summarize: (rule: PirRuleFormData) => string,
): string => {
  const summaries = item.rules.map((rule) => summarize(rule) || t('Rule without filters'));
  if (item.kind === 'rule' || summaries.length === 1) {
    return capItemName(summaries[0] ?? t('Rule without filters'));
  }
  if (summaries.length === 0) {
    return t('Empty group');
  }
  if (summaries.length === 2) {
    return capItemName(`${summaries[0]} ${t('and')} ${summaries[1]}`);
  }
  return capItemName(`${summaries[0]} ${t('and')} ${t('{count} more rules', { values: { count: summaries.length - 1 } })}`);
};

/**
 * Checks the items of the criteria step: at least one item, and filters in every rule.
 *
 * @param items The items.
 * @returns The messages (not translated) by Formik path, empty when the items are valid.
 */
export const validateItems = (items: PirItemFormData[]): Record<string, string> => {
  if (items.length === 0) {
    return { items: 'Add at least one rule' };
  }
  const errors: Record<string, string> = {};
  items.forEach((item, itemIndex) => {
    if (item.rules.length === 0) {
      errors[`items.${itemIndex}`] = 'Add at least one rule';
    }
    item.rules.forEach((rule, ruleIndex) => {
      if (!isFilterGroupNotEmpty(rule.filters)) {
        errors[`items.${itemIndex}.rules.${ruleIndex}.filters`] = 'Add filters';
      }
    });
  });
  return errors;
};

/**
 * Collects the keys of a filter group, its nested groups included (the dynamic groups of the filters read another
 * element: their keys are left aside).
 *
 * @param filters The filter group.
 * @returns The keys of its filters.
 */
const groupKeys = (filters: FilterGroup | undefined): string[] => {
  if (!filters) {
    return [];
  }
  return [
    ...(filters.filters ?? []).flatMap((filter) => [filter.key].flat()),
    ...(filters.filterGroups ?? []).flatMap(groupKeys),
  ];
};

/**
 * Finds the entity rules whose filters use a key the flagged types no longer offer (a flagged type was removed).
 * Relationship and container rules are left aside: their keys do not depend on the flagged types.
 *
 * @param items The items of the criteria step.
 * @param availableKeys The filter keys of the flagged types.
 * @returns The Formik paths of the filters of these rules.
 */
export const rulesWithUnavailableKeys = (items: PirItemFormData[], availableKeys: readonly string[]): string[] => {
  return items.flatMap((item, itemIndex) => item.rules.flatMap((rule, ruleIndex) => {
    const unavailable = rule.kind === 'entity' && groupKeys(rule.filters).some((key) => !availableKeys.includes(key));
    return unavailable ? [`items.${itemIndex}.rules.${ruleIndex}.filters`] : [];
  }));
};

/**
 * Converts the criteria of the API input to the shape the read-only criteria display reads (rule filters as JSON
 * strings, as stored), so the review shows exactly what is submitted.
 *
 * @param criteria The criteria input, from itemsToCriteria or threatLandscapeToCriteria.
 * @returns The criteria to display.
 */
export const criteriaInputToDisplay = (criteria: readonly PirCriterionInput[]): PirCriterionDisplayData[] => criteria.map((criterion, index) => ({
  id: criterion.id ?? String(index),
  weight: criterion.weight,
  subject_types: criterion.subject_types,
  mode: criterion.mode,
  rules: criterion.rules.map((rule) => ({
    kind: rule.kind,
    subject_side: rule.subject_side,
    filters: JSON.stringify(rule.filters),
  })),
}));
