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
import type { BasicStoreEntityPir, ParsedPir, PirCriterion, PirExplanation, PirSourceAction } from './pir-types';
import type { AuthContext, AuthUser } from '../../types/user';
import { internalLoadById } from '../../database/middleware-loader';
import type { FilterGroup, PirAddInput } from '../../generated/graphql';
import { elUpdate } from '../../database/engine';
import { extractFilterGroupValues } from '../../utils/filtering/filtering-utils';
import { RESOLUTION_FILTERS } from '../../utils/filtering/filtering-resolution';
import { RELATION_IN_PIR } from '../../schema/internalRelationship';
import { buildRefRelationKey, ID_INTERNAL } from '../../schema/general';
import { CREATOR_FILTER, IDS_FILTER, INSTANCE_DYNAMIC_REGARDING_OF, RELATION_DYNAMIC_FROM_FILTER, RELATION_DYNAMIC_TO_FILTER } from '../../utils/filtering/filtering-constants';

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
      rules: criterion.rules.map((rule) => ({
        ...rule,
        filters: JSON.parse(rule.filters) as FilterGroup,
      })),
    })),
  };
};

// Filter keys whose values are entity ids: the keys the resolved filters cache resolves, plus the ids and
// technical creator filters and the dynamic ones, whose groups are searched too.
const PIR_ID_FILTER_KEYS = [
  ...RESOLUTION_FILTERS,
  IDS_FILTER,
  CREATOR_FILTER,
  INSTANCE_DYNAMIC_REGARDING_OF,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
];

/**
 * Collect every entity id the rules of a PIR reference, whatever the rule kind and the filter key:
 * the values of every filter holding ids (ids, fromId, toId, objects, objectLabel, createdBy, objectMarking,
 * objectAssignee, objectParticipant, creator_id...), the ids of the regardingOf filters, and the ones found in
 * the groups of the dynamic filters, nested groups included. Values of other keys (confidence, name...) are ignored.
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
 * Helper function to serialize a Pir input before saving it: filters are saved as string
 * and every criterion gets an id.
 *
 * @param pir The Pir input to serialize.
 * @returns The Pir input ready to be stored.
 */
export const serializePir = (pir: PirAddInput) => {
  const pirCriteria: PirCriterion[] = pir.pir_criteria.map((criterion) => ({
    id: uuidv4(),
    name: criterion.name.trim(),
    weight: criterion.weight,
    entity_types_to_flag: criterion.entity_types_to_flag,
    mode: criterion.mode,
    rules: criterion.rules.map((rule) => ({
      kind: rule.kind,
      ...(rule.relationship_side ? { relationship_side: rule.relationship_side } : {}),
      filters: JSON.stringify(rule.filters),
    })),
  }));

  return {
    ...pir,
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

// Replaces the PIR information of the PIR by params.new_pir_information (empty to drop it), then sets or removes the
// PIR id in the in-pir refs of the entity. The source never changes: every call compiles to the same script.
const PIR_SOURCE_SCRIPT_SOURCE = `
    if (ctx._source.containsKey('pir_information') && ctx._source['pir_information'] != null) {
      ctx._source['pir_information'].removeIf(item -> params.pir_ids.contains(item.pir_id));
      ctx._source['pir_information'].addAll(params.new_pir_information);
    } else { ctx._source['pir_information'] = params.new_pir_information; }
    if (params.ref_action == 'set' || params.ref_action == 'remove') {
      if (ctx._source[params.ref_field] != null) {
        ctx._source[params.ref_field].removeIf(id -> id == params.pir_id);
      }
      if (params.ref_action == 'set') {
        if (ctx._source[params.ref_field] == null) { ctx._source[params.ref_field] = []; }
        ctx._source[params.ref_field].add(params.pir_id);
      }
    }
  `;

/**
 * Build the painless update of an entity for a PIR: its PIR information is replaced (dropped when the score is 0),
 * and the PIR id is left exactly once in its in-pir refs ('set'), removed from them ('remove') or not touched ('none').
 *
 * @param pirId ID of the PIR.
 * @param score The new score of the entity for the PIR, 0 to drop the information of the PIR.
 * @param refAction What to do with the PIR id in the in-pir refs of the entity.
 * @returns The script, to send in an update request.
 */
export const buildPirSourceScript = (pirId: string, score: number, refAction: PirSourceAction) => {
  const newInformation: { pir_id: string; pir_score: number; last_pir_score_date: Date }[] = score > 0
    ? [{
        pir_id: pirId,
        pir_score: score,
        last_pir_score_date: new Date(),
      }]
    : [];
  const params = {
    new_pir_information: newInformation,
    pir_ids: [pirId],
    pir_id: pirId,
    ref_field: buildRefRelationKey(RELATION_IN_PIR, ID_INTERNAL),
    ref_action: refAction,
  };

  return {
    source: PIR_SOURCE_SCRIPT_SOURCE,
    lang: 'painless',
    params,
  };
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
  return elUpdate(context, stixDomainObject._index, entityId, { script: buildPirSourceScript(pirId, score, 'none') });
};

/**
 * Tell if two explanations of a criterion hold the same dependencies (elements and authors), in any order.
 *
 * @param explanation The new explanation.
 * @param current The current explanation.
 * @returns True if nothing changed.
 */
export const isSameExplanation = (explanation: PirExplanation, current: PirExplanation) => {
  /**
   * Turn the dependencies of an explanation into comparable keys.
   *
   * @param item The explanation.
   * @returns The keys, as a set.
   */
  const keysOf = (item: PirExplanation) => new Set(item.dependencies.map((dependency) => {
    return `${dependency.element_id}|${dependency.author_id ?? ''}`;
  }));
  const keys = keysOf(explanation);
  const currentKeys = keysOf(current);

  return keys.size === currentKeys.size
    && [...keys].every((key) => currentKeys.has(key));
};

/**
 * Tell if two lists of explanations hold the same criteria with the same dependencies, whatever their order.
 *
 * @param current Explanations currently stored.
 * @param next Explanations about to be stored.
 * @returns True when storing next would change nothing.
 */
export const arePirExplanationsUnchanged = (current: PirExplanation[], next: PirExplanation[]): boolean => {
  return current.length === next.length
    && next.every((explanation) => {
      const currentExplanation = current.find((item) => item.criterion.id === explanation.criterion.id);

      return !!currentExplanation && isSameExplanation(explanation, currentExplanation);
    });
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
