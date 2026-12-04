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

import { v4 as uuidv4 } from 'uuid';
import {
  type BasicStoreEntityPir,
  type ParsedPir,
  type ParsedPirScoringCondition,
  type PirCriterion,
  type PirExplanation,
  type PirScoringCondition,
  type PirScoringDirection,
} from './pir-types';
import type { AuthContext, AuthUser } from '../../types/user';
import { internalLoadById } from '../../database/middleware-loader';
import { type FilterGroup, type PirAddInput, type PirScoringConditionInput, PirType } from '../../generated/graphql';
import { elUpdate } from '../../database/engine';
import { extractFilterGroupValues } from '../../utils/filtering/filtering-utils';
import {
  IDS_FILTER,
  INSTANCE_REGARDING_OF,
  LABEL_FILTER,
  OBJECT_CONTAINS_FILTER,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
  RELATION_FROM_FILTER,
  RELATION_TO_FILTER,
} from '../../utils/filtering/filtering-constants';

/**
 * Parse the filters of a property scoring condition, saved as string in elastic.
 *
 * @param condition The stored condition.
 * @returns The condition with parsed filters.
 */
const parsePirScoringCondition = (condition: PirScoringCondition): ParsedPirScoringCondition => {
  if (condition.kind === 'property') {
    return { kind: 'property', filters: JSON.parse(condition.filters) as FilterGroup };
  }
  return condition;
};

/**
 * Helper function to parse filters that are saved as string in elastic.
 *
 * @param pir The Pir to parse.
 * @returns Pir with parsed filters.
 */
export const parsePir = (pir: BasicStoreEntityPir): ParsedPir => {
  return {
    ...pir,
    pir_filters: JSON.parse(pir.pir_filters),
    pir_criteria: pir.pir_criteria.map((criterion) => ({
      ...criterion,
      // The criteria stored before names and scoring rules existed have neither.
      name: criterion.name ?? '',
      rules: criterion.rules.map((rule) => ({
        ...rule,
        filters: JSON.parse(rule.filters) as FilterGroup,
      })),
      scoring_rules: (criterion.scoring_rules ?? []).map((scoringRule) => ({
        ...scoringRule,
        condition: parsePirScoringCondition(scoringRule.condition),
      })),
    })),
  };
};

// Filter keys whose values are entity ids, the values found inside dynamicFrom and dynamicTo groups included.
const PIR_ID_FILTER_KEYS = [
  IDS_FILTER,
  RELATION_FROM_FILTER,
  RELATION_TO_FILTER,
  OBJECT_CONTAINS_FILTER,
  LABEL_FILTER,
  INSTANCE_REGARDING_OF,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
];

/**
 * Collect every entity id the rules of a PIR reference, whatever the rule kind: the values of the
 * ids, fromId, toId, objects and objectLabel filters, the ids of the regardingOf filters, and the
 * ones found in the groups of the dynamicFrom and dynamicTo filters, nested groups included.
 *
 * @param pir The parsed PIR.
 * @returns The distinct ids referenced by the rules of the PIR.
 */
export const extractPirReferencedIds = (pir: ParsedPir): string[] => {
  const ids = pir.pir_criteria
    .flatMap((criterion) => criterion.rules)
    .flatMap((rule) => extractFilterGroupValues(rule.filters, PIR_ID_FILTER_KEYS))
    // extractFilterGroupValues marks the presence of a dynamic group with a 'dynamic' placeholder.
    .filter((id) => id !== 'dynamic');

  return [...new Set(ids)];
};

/**
 * Keep the fields of a scoring condition input that its kind uses, the filters of a property
 * condition are saved as string. The input is expected to be validated.
 *
 * @param condition The condition input.
 * @returns The condition ready to be stored.
 */
const serializePirScoringCondition = (condition: PirScoringConditionInput): PirScoringCondition => {
  if (condition.kind === 'property') {
    return { kind: 'property', filters: JSON.stringify(condition.filters) };
  }
  const link = {
    relationship_type: condition.relationship_type ?? '',
    direction: (condition.direction ?? 'either') as PirScoringDirection,
    target_ids: condition.target_ids ?? [],
  };
  if (condition.kind === 'link') {
    return { kind: 'link', ...link };
  }
  return {
    kind: 'path',
    relationship_type: link.relationship_type,
    direction: link.direction,
    intermediate_type: condition.intermediate_type ?? '',
    second_relationship_type: condition.second_relationship_type ?? '',
    target_ids: link.target_ids,
  };
};

/**
 * Helper function to serialize a Pir input before saving it: filters are saved as string,
 * every criterion and scoring rule keeps the id it is given or gets a new one, and the Pir type
 * defaults to THREAT_LANDSCAPE.
 *
 * @param pir The Pir input to serialize.
 * @returns The Pir input ready to be stored.
 */
export const serializePir = (pir: PirAddInput) => {
  const pirCriteria: PirCriterion[] = pir.pir_criteria.map((criterion) => ({
    id: criterion.id ?? uuidv4(),
    name: criterion.name ?? '',
    weight: criterion.weight,
    subject_types: criterion.subject_types,
    mode: criterion.mode,
    rules: criterion.rules.map((rule) => ({
      ...(rule.name ? { name: rule.name } : {}),
      kind: rule.kind,
      ...(rule.subject_side ? { subject_side: rule.subject_side } : {}),
      filters: JSON.stringify(rule.filters),
    })),
    scoring_rules: (criterion.scoring_rules ?? []).map((scoringRule) => ({
      id: scoringRule.id ?? uuidv4(),
      points: scoringRule.points,
      applies_to_type: scoringRule.applies_to_type ?? null,
      condition: serializePirScoringCondition(scoringRule.condition),
    })),
  }));

  return {
    ...pir,
    pir_type: pir.pir_type ?? PirType.ThreatLandscape,
    pir_filters: JSON.stringify(pir.pir_filters),
    pir_criteria: pirCriteria,
  };
};

/**
 * Determines the score of a list of explanations against a PIR: the weights of the distinct
 * criteria explained, divided by the total weight of the criteria of the PIR.
 *
 * @param pir The PIR, parsed or not: only the id and the weight of its criteria are read.
 * @param explanations List of explanations used to compute the score.
 * @returns An integer between 0 and 100.
 */
export const computePirScore = (pir: ParsedPir | BasicStoreEntityPir, explanations: PirExplanation[]): number => {
  const criteria: { id: string; weight: number }[] = pir.pir_criteria;
  // Ids of the criteria explained by at least one explanation.
  const explainedCriteriaIds = new Set(explanations.map((explanation) => explanation.criterion.id));
  const totalWeight = criteria.reduce((acc, criterion) => acc + criterion.weight, 0);
  if (totalWeight <= 0) return 0;
  const explainedWeight = criteria
    .filter((criterion) => explainedCriteriaIds.has(criterion.id))
    .reduce((acc, criterion) => acc + criterion.weight, 0);
  return Math.round((explainedWeight / totalWeight) * 100);
};

// Replaces the PIR information of the PIRs in params.pir_ids by params.new_pir_information.
const PIR_INFORMATION_SCRIPT_SOURCE = `
    if (ctx._source.containsKey('pir_information') && ctx._source['pir_information'] != null) {
        ctx._source['pir_information'].removeIf(item -> params.pir_ids.contains(item.pir_id));
        ctx._source['pir_information'].addAll(params.new_pir_information);
      } else ctx._source['pir_information'] = params.new_pir_information;
    `;

/**
 * Build the painless script replacing the PIR information of an entity for a PIR.
 *
 * @param pirId ID of the PIR whose score should be updated.
 * @param score The new score of the entity for the PIR, 0 to drop the information of the PIR.
 * @returns The script, to send in an update request.
 */
export const buildPirInformationScript = (pirId: string, score: number) => {
  let newInformation: { pir_id: string; pir_score: number; last_pir_score_date: Date }[] = [];
  if (score > 0) {
    newInformation = [{ pir_id: pirId, pir_score: score, last_pir_score_date: new Date() }];
  }
  const params = { new_pir_information: newInformation, pir_ids: [pirId] };

  return { source: PIR_INFORMATION_SCRIPT_SOURCE, lang: 'painless', params };
};

/**
 * Update directly pir_information on a stix domain object via an elastic query
 *
 * @param context
 * @param user
 * @param entityId ID of the stix domain object
 * @param pirId ID of the PIR whose score should be updated
 * @param score The new information of the entity for the PIR
 * @return a Promise object with PIR information on an entity
 */
export const updatePirInformationOnEntity = async (context: AuthContext, user: AuthUser, entityId: string, pirId: string, score: number) => {
  const stixDomainObject = await internalLoadById(context, user, entityId);
  // call elUpdate directly to avoid generating stream events and modifying the updated_at of the entity
  return elUpdate(context, stixDomainObject._index, entityId, { script: buildPirInformationScript(pirId, score) });
};

/**
 * Replace the explanations of some criteria and drop the ones of others. An explanation is
 * replaced whole: the previous dependencies of its criterion do not survive.
 *
 * @param current Explanations currently stored on the in-pir relationship.
 * @param replacing New explanations, each one replaces the explanation of its criterion.
 * @param removedCriterionIds Ids of the criteria whose explanation is dropped.
 * @returns The new explanations, the ones of the other criteria are kept.
 */
export const replacePirExplanations = (
  current: PirExplanation[],
  replacing: PirExplanation[],
  removedCriterionIds: string[],
): PirExplanation[] => {
  const touchedCriterionIds = new Set([
    ...replacing.map((explanation) => explanation.criterion.id),
    ...removedCriterionIds,
  ]);
  const kept = current.filter((explanation) => !touchedCriterionIds.has(explanation.criterion.id));
  return [...kept, ...replacing];
};
