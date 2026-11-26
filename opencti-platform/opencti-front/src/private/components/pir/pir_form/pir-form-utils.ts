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
import { PirAddInput } from './__generated__/PirCreationMutation.graphql';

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

export interface PirCreationFormData {
  name: string;
  description: string;
  pir_rescan_days: number;
  confidence: number;
  criteria: PirCriterionFormData[];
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
 * Transforms data of PIR creation form to API input.
 *
 * @param data Form data to convert.
 * @returns Object compatible with API format.
 */
export const pirFormDataToMutationInput = (data: PirCreationFormData): PirAddInput => ({
  name: data.name,
  description: data.description || undefined,
  pir_rescan_days: Number(data.pir_rescan_days),
  pir_criteria: data.criteria.map((criterion) => ({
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
