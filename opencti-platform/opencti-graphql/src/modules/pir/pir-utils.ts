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
import { isTypeMatching } from './engine/pir-engine-type-matching';
import { type FilterGroup, type PirAddInput, type PirCriterionInput, type PirScoringConditionInput, PirType } from '../../generated/graphql';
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
 * Serialize criteria inputs to be stored, ids are kept when sent and generated otherwise.
 */
export const serializePirCriteria = (criteria: PirCriterionInput[]): PirCriterion[] => criteria.map((criterion) => ({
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

/**
 * Helper function to serialize a Pir input before saving it: filters are saved as string,
 * every criterion and scoring rule keeps the id it is given or gets a new one, and the Pir type
 * defaults to THREAT_LANDSCAPE.
 *
 * @param pir The Pir input to serialize.
 * @returns The Pir input ready to be stored.
 */
export const serializePir = (pir: PirAddInput) => {
  const pirCriteria = serializePirCriteria(pir.pir_criteria);

  return {
    ...pir,
    pir_type: pir.pir_type ?? PirType.ThreatLandscape,
    pir_filters: JSON.stringify(pir.pir_filters),
    pir_criteria: pirCriteria,
  };
};

// What the score reads of a criterion, stored or parsed.
interface PirScoredCriterion {
  id: string;
  weight: number;
  subject_types: string[];
  scoring_rules?: { id: string; points: number; applies_to_type: string | null }[];
}

/**
 * Tell if a scoring rule applies to an entity type: a rule for any type, or for this type (parent types followed).
 *
 * @param appliesToType The type the rule applies to, null for any type.
 * @param entityType The type of the entity.
 * @returns True if the rule applies.
 */
export const isScoringRuleApplying = (appliesToType: string | null, entityType: string) => {
  return appliesToType === null || isTypeMatching(entityType, [appliesToType]);
};

/**
 * Determines the maximum points an entity of a type can get from criteria: the weights of the criteria
 * whose subject types include the type (parent types followed, as the engine matches them), plus the
 * positive points of their scoring rules applying to the type.
 *
 * @param criteria The criteria of the PIR, parsed or not.
 * @param entityType The type of the entity.
 * @returns The maximum, 0 when no criterion flags the type.
 */
export const computePirTypeMax = (criteria: PirScoredCriterion[], entityType: string): number => {
  return criteria
    .filter((criterion) => isTypeMatching(entityType, criterion.subject_types))
    .reduce((acc, criterion) => {
      const positivePoints = (criterion.scoring_rules ?? [])
        .filter((scoringRule) => scoringRule.points > 0 && isScoringRuleApplying(scoringRule.applies_to_type, entityType))
        .reduce((sum, scoringRule) => sum + scoringRule.points, 0);
      return acc + criterion.weight + positivePoints;
    }, 0);
};

/**
 * Determines the score of an entity for a PIR from its explanations: the weights of the distinct
 * criteria explained plus the points of the scoring rules they applied, floored at 0, out of the
 * maximum of the entity type and capped at 100. Only the criteria flagging the entity type count; a
 * scoring rule counts once, and only if it is still on its criterion and applies to the entity type.
 *
 * @param pir The PIR, parsed or not: only its criteria are read.
 * @param entityType The type of the entity.
 * @param explanations List of explanations used to compute the score.
 * @returns An integer between 0 and 100.
 */
export const computePirScore = (pir: ParsedPir | BasicStoreEntityPir, entityType: string, explanations: PirExplanation[]): number => {
  const criteria: PirScoredCriterion[] = pir.pir_criteria;
  const max = computePirTypeMax(criteria, entityType);
  if (max <= 0) return 0;

  // Ids of the scoring rules applied, by id of the criterion explained. The explanations stored before
  // scoring rules existed have none.
  const appliedRuleIds = new Map<string, Set<string>>();
  explanations.forEach((explanation) => {
    const ruleIds = appliedRuleIds.get(explanation.criterion.id) ?? new Set<string>();
    (explanation.scoring_rule_ids ?? []).forEach((ruleId) => ruleIds.add(ruleId));
    appliedRuleIds.set(explanation.criterion.id, ruleIds);
  });

  const points = criteria
    .filter((criterion) => appliedRuleIds.has(criterion.id) && isTypeMatching(entityType, criterion.subject_types))
    .reduce((acc, criterion) => {
      const ruleIds = appliedRuleIds.get(criterion.id) as Set<string>;
      const rulePoints = (criterion.scoring_rules ?? [])
        .filter((scoringRule) => ruleIds.has(scoringRule.id) && isScoringRuleApplying(scoringRule.applies_to_type, entityType))
        .reduce((sum, scoringRule) => sum + scoringRule.points, 0);
      return acc + criterion.weight + rulePoints;
    }, 0);

  return Math.min(100, Math.round((Math.max(0, points) / max) * 100));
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

/**
 * Keep only the explanations of the criteria still on the PIR, and in them only the scoring rules
 * still on their criterion. A decision computed before an edit of the criteria may be applied after
 * it: what the edit removed must not come back on the in-pir relationship.
 *
 * @param pir The PIR as loaded when the explanations are written, parsed or not.
 * @param explanations The explanations to write.
 * @returns The explanations of the current criteria.
 */
export const keepCurrentPirExplanations = (pir: ParsedPir | BasicStoreEntityPir, explanations: PirExplanation[]): PirExplanation[] => {
  const ruleIdsByCriterion = new Map<string, Set<string>>(
    (pir.pir_criteria as PirScoredCriterion[]).map((criterion) => [
      criterion.id,
      new Set((criterion.scoring_rules ?? []).map((scoringRule) => scoringRule.id)),
    ]),
  );
  return explanations
    .filter((explanation) => ruleIdsByCriterion.has(explanation.criterion.id))
    .map((explanation) => {
      if (!explanation.scoring_rule_ids) return explanation;
      const ruleIds = ruleIdsByCriterion.get(explanation.criterion.id) as Set<string>;
      return { ...explanation, scoring_rule_ids: explanation.scoring_rule_ids.filter((ruleId) => ruleIds.has(ruleId)) };
    });
};
