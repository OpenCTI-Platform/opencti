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

import * as R from 'ramda';
import type { AuthContext } from '../../../types/user';
import type { StixObject } from '../../../types/stix-2-1-common';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../types/store';
import type { FilterGroup } from '../../../generated/graphql';
import type { ParsedPir, ParsedPirCriterion, ParsedPirScoringRule, PirScoringDirection, PirScoringPathCondition } from '../pir-types';
import type { BatchElement, Candidate } from './pir-engine-types';
import { isScoringRuleApplying } from '../pir-utils';
import { isTypeMatching } from './pir-engine-type-matching';
import { PIR_MANAGER_USER, SYSTEM_USER } from '../../../utils/access';
import { isStixMatchFilterGroup } from '../../../utils/filtering/filtering-stix/stix-filtering';
import { getFullFilterKeyTestersMap } from '../../../utils/filtering/filtering-stix/stix-testers';
import { extractFilterGroupValues, extractFilterKeys } from '../../../utils/filtering/filtering-utils';
import { STIX_RESOLUTION_MAP_PATHS } from '../../../utils/filtering/filtering-resolution';
import { getEntitiesMapFromCache } from '../../../database/cache';
import { ENTITY_TYPE_RESOLVED_FILTERS } from '../../../schema/stixDomainObject';
import { fullEntitiesList, fullRelationsList } from '../../../database/middleware-loader';
import { PIR_ENGINE_IDS_CHUNK } from './pir-engine-evaluate';

// An entity matching a criterion, whose scoring rules are evaluated. The payload, when known, answers property rules
// in memory.
export interface ScoringCandidate {
  id: string;
  entity_type: string;
  stix?: StixObject;
}

// A subject linked to an intermediate entity whose second hop of a path rule changed in the batch.
export interface ScoringPathExpansion {
  candidate: Candidate;
  criterionId: string;
  element: BatchElement;
}

/**
 * List the relationships of a type with some entities on a side and, optionally, some entities on the other side
 * or entities of some types on the other side, one query per chunk of the entities.
 *
 * @param context To call internal stuff.
 * @param relationshipType The relationship type.
 * @param side The side of the entities: from = they are the source.
 * @param ids The internal ids of the entities.
 * @param other What the other end must be: internal ids or types.
 * @returns The relationships.
 */
const listSideRelations = async (
  context: AuthContext,
  relationshipType: string,
  side: 'from' | 'to',
  ids: string[],
  other: { ids?: string[]; types?: string[] },
): Promise<BasicStoreRelation[]> => {
  const relations: BasicStoreRelation[] = [];
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, ids)) {
    const args = side === 'from'
      ? { fromId: idsChunk, ...(other.ids ? { toId: other.ids } : {}), ...(other.types ? { toTypes: other.types } : {}) }
      : { toId: idsChunk, ...(other.ids ? { fromId: other.ids } : {}), ...(other.types ? { fromTypes: other.types } : {}) };
    relations.push(...await fullRelationsList<BasicStoreRelation>(context, PIR_MANAGER_USER, relationshipType, { ...args, baseData: true }));
  }

  return relations;
};

/**
 * Give the sides a direction reads the flagged entity on.
 *
 * @param direction The direction of the rule.
 * @returns The sides.
 */
const sidesOf = (direction: PirScoringDirection): Array<'from' | 'to'> => (direction === 'either' ? ['from', 'to'] : [direction]);

/**
 * Property rule: the payload answers it when every filter key has an in-memory tester and every value the payload
 * check resolves through the resolved-filters cache (labels, author, markings...) is in that cache, as for the
 * payload gate of the rules (see canPayloadDecideNo); a missing one would be compared as an internal id with STIX
 * values, and give a false "no". Elasticsearch answers otherwise.
 *
 * @param context To call internal stuff.
 * @param filters The filters of the rule.
 * @param candidates The candidates the rule applies to.
 * @returns The ids of the candidates the rule applies to.
 */
const evaluatePropertyRule = async (context: AuthContext, filters: FilterGroup, candidates: ScoringCandidate[]): Promise<Set<string>> => {
  const applied = new Set<string>();
  const testerKeys = Object.keys(await getFullFilterKeyTestersMap(context, PIR_MANAGER_USER));
  const hasPayload = candidates.some((candidate) => candidate.stix);
  let payloadAnswerable = hasPayload && extractFilterKeys(filters).every((key) => testerKeys.includes(key));
  if (payloadAnswerable) {
    const resolvedValues = extractFilterGroupValues(filters, Object.keys(STIX_RESOLUTION_MAP_PATHS));
    if (resolvedValues.length > 0) {
      const resolvedFilters = await getEntitiesMapFromCache<StixObject>(context, SYSTEM_USER, ENTITY_TYPE_RESOLVED_FILTERS);
      payloadAnswerable = resolvedValues.every((value) => resolvedFilters.has(value));
    }
  }
  const fromPayload = payloadAnswerable ? candidates.filter((candidate) => candidate.stix) : [];
  for (const candidate of fromPayload) {
    if (await isStixMatchFilterGroup(context, PIR_MANAGER_USER, candidate.stix, filters)) {
      applied.add(candidate.id);
    }
  }
  const remaining = candidates.filter((candidate) => !fromPayload.includes(candidate));
  const types = [...new Set(remaining.map((candidate) => candidate.entity_type))];
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, remaining.map((candidate) => candidate.id))) {
    const found = await fullEntitiesList<BasicStoreEntity>(context, PIR_MANAGER_USER, types, {
      ids: idsChunk,
      // The listing may change the filters it is given.
      filters: structuredClone(filters),
      baseData: true,
    });
    found.forEach((entity) => applied.add(entity.internal_id));
  }

  return applied;
};

/**
 * Link rule: one query per side read (and chunk) for all the candidates.
 *
 * @param context To call internal stuff.
 * @param condition The link condition.
 * @param candidates The candidates the rule applies to.
 * @returns The ids of the candidates the rule applies to.
 */
const evaluateLinkRule = async (
  context: AuthContext,
  condition: { relationship_type: string; direction: PirScoringDirection; target_ids: string[] },
  candidates: ScoringCandidate[],
): Promise<Set<string>> => {
  const applied = new Set<string>();
  const ids = candidates.map((candidate) => candidate.id);
  for (const side of sidesOf(condition.direction)) {
    const relations = await listSideRelations(context, condition.relationship_type, side, ids, { ids: condition.target_ids });
    relations.forEach((relation) => applied.add(side === 'from' ? relation.fromId : relation.toId));
  }

  return applied;
};

/**
 * Path rule: the relationships of the first hop from the candidates to entities of the intermediate type, then the
 * second hop, out of those intermediates to the targets. One query per hop and side (and chunk) for all the candidates.
 *
 * @param context To call internal stuff.
 * @param condition The path condition.
 * @param candidates The candidates the rule applies to.
 * @returns The ids of the candidates the rule applies to.
 */
const evaluatePathRule = async (context: AuthContext, condition: PirScoringPathCondition, candidates: ScoringCandidate[]): Promise<Set<string>> => {
  const ids = candidates.map((candidate) => candidate.id);
  // Intermediate id -> the candidates linked to it.
  const linked = new Map<string, Set<string>>();
  for (const side of sidesOf(condition.direction)) {
    const relations = await listSideRelations(context, condition.relationship_type, side, ids, { types: [condition.intermediate_type] });
    relations.forEach((relation) => {
      const [candidateId, intermediateId] = side === 'from' ? [relation.fromId, relation.toId] : [relation.toId, relation.fromId];
      linked.set(intermediateId, (linked.get(intermediateId) ?? new Set()).add(candidateId));
    });
  }
  const applied = new Set<string>();
  if (linked.size === 0) {
    return applied;
  }
  const secondHops = await listSideRelations(context, condition.second_relationship_type, 'from', [...linked.keys()], { ids: condition.target_ids });
  secondHops.forEach((relation) => linked.get(relation.fromId)?.forEach((candidateId) => applied.add(candidateId)));

  return applied;
};

/**
 * Evaluate one scoring rule for the candidates it applies to.
 *
 * @param context To call internal stuff.
 * @param scoringRule The scoring rule.
 * @param candidates The candidates the rule applies to.
 * @returns The ids of the candidates the rule applies to.
 */
const evaluateScoringRule = (context: AuthContext, scoringRule: ParsedPirScoringRule, candidates: ScoringCandidate[]): Promise<Set<string>> => {
  const { condition } = scoringRule;
  if (condition.kind === 'property') {
    return evaluatePropertyRule(context, condition.filters, candidates);
  }
  if (condition.target_ids.length === 0) {
    return Promise.resolve(new Set());
  }

  return condition.kind === 'link'
    ? evaluateLinkRule(context, condition, candidates)
    : evaluatePathRule(context, condition, candidates);
};

/**
 * Decide which scoring rules of a criterion apply to the entities matching it. Each rule is evaluated once for all
 * the candidates of its type (applies_to_type, parent types followed): a property rule from the payload when there
 * is one and every key has an in-memory tester, from Elasticsearch otherwise; a link rule from the relationships of
 * its type between the candidates (on the side of its direction) and its targets; a path rule from the
 * relationships of its type from the candidates to entities of the intermediate type, then the relationships of the
 * second type going out of those intermediates to the targets. A rule counts once per candidate, however many
 * relationships satisfy it.
 *
 * @param context To call internal stuff.
 * @param criterion The criterion, its scoring rules parsed.
 * @param candidates The entities matching the criterion.
 * @returns The ids of the scoring rules applied, in criterion order, by candidate id (every candidate is a key).
 */
export const evaluateScoringRules = async (
  context: AuthContext,
  criterion: ParsedPirCriterion,
  candidates: ScoringCandidate[],
): Promise<Map<string, string[]>> => {
  const applied = new Map<string, string[]>(candidates.map((candidate) => [candidate.id, []]));
  for (const scoringRule of criterion.scoring_rules ?? []) {
    const ruleCandidates = candidates.filter((candidate) => isScoringRuleApplying(scoringRule.applies_to_type, candidate.entity_type));
    if (ruleCandidates.length === 0) {
      continue;
    }
    const appliedIds = await evaluateScoringRule(context, scoringRule, ruleCandidates);
    appliedIds.forEach((candidateId) => applied.get(candidateId)?.push(scoringRule.id));
  }

  return applied;
};

/**
 * Second hop of the path rules (US.6): a relationship of a path rule's second type, from an entity of its
 * intermediate type to one of its targets, created or deleted in the batch, may change the rule for the subjects
 * linked to that intermediate by the rule's first relationship type. Those subjects are listed, one query per rule,
 * hop side and chunk, for their criterion to be re-checked if they are flagged for it.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param elements The batch elements.
 * @returns One expansion per (subject, criterion, element).
 */
export const scoringPathExpansions = async (
  context: AuthContext,
  pir: ParsedPir,
  elements: BatchElement[],
): Promise<ScoringPathExpansion[]> => {
  const relationships = elements.filter((element) => element.kind === 'relationship');
  const expansions: ScoringPathExpansion[] = [];
  if (relationships.length === 0) {
    return expansions;
  }
  for (const criterion of pir.pir_criteria) {
    for (const { condition } of criterion.scoring_rules ?? []) {
      if (condition.kind !== 'path') {
        continue;
      }
      // Intermediate id -> the element that changed its second hop.
      const intermediates = new Map<string, BatchElement>();
      relationships
        .filter((element) => element.relationshipType === condition.second_relationship_type
          && !!element.fromId && !!element.fromType && isTypeMatching(element.fromType, [condition.intermediate_type])
          && !!element.toId && condition.target_ids.includes(element.toId))
        .forEach((element) => intermediates.set(element.fromId as string, element));
      if (intermediates.size === 0) {
        continue;
      }
      for (const side of sidesOf(condition.direction)) {
        // The subject is on the side of the direction, the intermediate on the other one.
        const intermediateSide = side === 'from' ? 'to' : 'from';
        const relations = await listSideRelations(context, condition.relationship_type, intermediateSide, [...intermediates.keys()], {
          types: criterion.subject_types,
        });
        relations.forEach((relation) => {
          const [subjectId, subjectType, intermediateId] = side === 'from'
            ? [relation.fromId, relation.fromType, relation.toId]
            : [relation.toId, relation.toType, relation.fromId];
          if (isTypeMatching(subjectType, criterion.subject_types)) {
            expansions.push({
              candidate: { id: subjectId, entityType: subjectType },
              criterionId: criterion.id,
              element: intermediates.get(intermediateId) as BatchElement,
            });
          }
        });
      }
    }
  }

  return expansions;
};
