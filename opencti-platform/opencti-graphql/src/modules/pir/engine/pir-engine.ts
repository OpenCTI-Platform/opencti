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
import { GraphQLError } from 'graphql';
import type { AuthContext } from '../../../types/user';
import type { DataEvent, SseEvent } from '../../../types/event';
import type { StixObject } from '../../../types/stix-2-1-common';
import type { BasicStoreObject, BasicStoreRelation } from '../../../types/store';
import { FilterMode } from '../../../generated/graphql';
import type { BasicStoreRelationPir, ParsedPir, ParsedPirCriterion, ParsedPirRule, PirExplanation, PirRelationshipSide } from '../pir-types';
import { extractRestrictingRelationshipTypes } from '../pir-relationship-types';
import type { BatchElement, Candidate, RuleProfile } from './pir-engine-types';
import { countElastic, type PirEngineMetrics } from './pir-engine-metrics';
import { collectCandidates, containerChangedObjectIds, containerMembershipChangedObjectIds, prepareBatch } from './pir-engine-batch';
import { getRuleProfile, rulesToRecheck } from './pir-engine-rules';
import { isTypeMatching } from './pir-engine-type-matching';
import { changedOtherEndSources, isContainerTrigger, type OtherEndReach } from './pir-engine-second-step';
import { type Evidence, evaluateRule, isRelationshipPayloadAnswerable, PIR_ENGINE_IDS_CHUNK, RELATIONSHIP_QUERY_TYPES, type RuleResult } from './pir-engine-evaluate';
import { PIR_MANAGER_USER, SYSTEM_USER } from '../../../utils/access';
import { STIX_RESOLUTION_MAP_PATHS } from '../../../utils/filtering/filtering-resolution';
import { extractFilterGroupValues } from '../../../utils/filtering/filtering-utils';
import { fullRelationsList, internalFindByIds } from '../../../database/middleware-loader';
import { elTimed } from '../../../database/engine';
import { getEntitiesMapFromCache } from '../../../database/cache';
import { ENTITY_TYPE_RESOLVED_FILTERS } from '../../../schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../schema/internalRelationship';
import { DATABASE_ERROR } from '../../../config/errors';
import { logApp } from '../../../config/conf';

// What the manager sends for one entity after a batch: the explanation of each re-checked criterion that matches,
// changed or not, and the re-checked criteria that do not match and are not eligible for the payload gate.
export interface PirDecision {
  sourceId: string;
  flag: PirExplanation[];
  unflagCriterionIds: string[];
}

// Why a candidate is one: the entity's own event, a relationship or sighting touching it, a container holding it,
// or an entity on the other end of one of its relationships, read by dynamicFrom / dynamicTo.
type CandidateSourceKind = 'self' | 'relationship' | 'container' | 'other-end';

interface CandidateSource {
  element: BatchElement;
  via: CandidateSourceKind;
}

// A candidate of the batch, what made it one, and the criteria to re-check for it.
interface CandidateEntry {
  candidate: Candidate;
  sources: CandidateSource[];
  criterionIds: Set<string>;
}

// Rule evaluation order inside a criterion, cheapest first: from the candidate alone, then from the payload, then
// from Elasticsearch.
const RANK_CANDIDATE = 0;
const RANK_PAYLOAD = 1;
const RANK_ELASTIC = 2;

// Filter keys whose values the payload check resolves through the resolved-filters cache.
const CACHE_RESOLVED_KEYS = Object.keys(STIX_RESOLUTION_MAP_PATHS);

/**
 * Read one end of a relationship or sighting element.
 *
 * @param element The element.
 * @param side The end.
 * @returns The internal id of that end.
 */
const elementEndId = (element: BatchElement, side: PirRelationshipSide) => (side === 'from' ? element.fromId : element.toId);

/**
 * Step 1: resolve the objects of the containers of the batch, collected as standard ids, one query per chunk.
 *
 * @param context To call internal stuff.
 * @param standardIds The standard ids of the objects.
 * @param metrics The metrics of the batch.
 * @returns The objects by standard id, whatever their type.
 */
const resolveContainerObjects = async (
  context: AuthContext,
  standardIds: string[],
  metrics: PirEngineMetrics,
): Promise<Map<string, Candidate>> => {
  const resolved = new Map<string, Candidate>();
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, standardIds)) {
    const found = await elTimed(
      () => internalFindByIds<BasicStoreObject>(
        context,
        PIR_MANAGER_USER,
        idsChunk,
        { baseData: true },
      ),
      countElastic(metrics),
    ) as BasicStoreObject[];
    found
      .forEach((object) => resolved.set(object.standard_id, {
        id: object.internal_id,
        entityType: object.entity_type,
        standardId: object.standard_id,
      }));
  }

  return resolved;
};

/**
 * Step 1: collect the candidates of the batch and why each one is a candidate. Entities deleted in the batch are left
 * out: deleting an entity deletes its in-pir relationships. The changed objects of a container are candidates when some
 * criterion has a container rule (see containerChangedObjectIds), or else the objects whose membership changed when the
 * container fires a trigger on the entity to flag (second step: a relationship rule reading the membership of its
 * entity to flag in that container, see containerMembershipChangedObjectIds). The objects of the containers are
 * resolved once for the whole batch: those candidates, and the objects whose membership changed in the containers
 * firing a trigger of an other-end reach (second step, see changedOtherEndSources).
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param profiles The rule profiles.
 * @param elements The batch elements.
 * @param metrics The metrics of the batch.
 * @returns The candidate entries by candidate id, a function adding a source to an entry, and the resolved objects of
 * the containers by standard id.
 */
const collectBatchCandidates = async (
  context: AuthContext,
  pir: ParsedPir,
  profiles: Map<string, RuleProfile>,
  elements: BatchElement[],
  metrics: PirEngineMetrics,
) => {
  const {
    direct,
    containerObjectStandardIds,
  } = collectCandidates(elements, pir);
  const hasContainerRule = pir.pir_criteria.some((criterion) => criterion.rules.some((rule) => rule.kind === 'container'));
  const entityToFlagTriggers = [...profiles.values()].flatMap((profile) => profile.entityToFlagTriggers);
  const reachTriggers = [...profiles.values()]
    .flatMap((profile) => profile.otherEndReaches)
    .flatMap((reach) => reach.triggers);
  const containers = elements.filter((element) => element.kind === 'container');
  const candidateContainers = containers.filter((container) => {
    return hasContainerRule
      || entityToFlagTriggers.some((trigger) => isContainerTrigger(trigger, container));
  });
  const otherEndContainers = containers.filter((container) => {
    return reachTriggers.some((trigger) => isContainerTrigger(trigger, container));
  });
  const deletedIds = new Set(elements
    .filter((element) => (element.kind === 'entity' || element.kind === 'container') && element.deleted)
    .map((element) => element.id));
  const entries = new Map<string, CandidateEntry>();

  /**
   * Record that an element makes an entity a candidate.
   *
   * @param candidate The candidate.
   * @param source The element and how it touches the candidate.
   * @returns The entry of the candidate, undefined if it was deleted in the batch.
   */
  const addSource = (candidate: Candidate, source: CandidateSource): CandidateEntry | undefined => {
    if (deletedIds.has(candidate.id)) {
      return undefined;
    }
    const entry = entries.get(candidate.id) ?? {
      candidate,
      sources: [],
      criterionIds: new Set<string>(),
    };
    if (!entry.candidate.standardId && candidate.standardId) {
      entry.candidate = candidate;
    }
    entry.sources.push(source);
    entries.set(candidate.id, entry);

    return entry;
  };

  elements.forEach((element) => {
    if (element.kind === 'relationship' || element.kind === 'sighting') {
      [...new Set([element.fromId, element.toId])].forEach((endId) => {
        const candidate = endId ? direct.get(endId) : undefined;
        if (candidate) {
          addSource(candidate, {
            element,
            via: 'relationship',
          });
        }
      });

      return;
    }
    const candidate = direct.get(element.id);
    if (candidate && !element.deleted) {
      addSource(candidate, {
        element,
        via: 'self',
      });
    }
  });

  // With a container rule, collectCandidates already collected the objects of every container, prefiltered on the
  // entity types to flag: all its objects when an attribute changed, since container rules read the container's
  // attributes. Without one, only the triggers read the containers, and they read membership only.
  const candidateContainerObjectIds = hasContainerRule
    ? containerChangedObjectIds
    : containerMembershipChangedObjectIds;
  const candidateObjectIds = hasContainerRule
    ? [...containerObjectStandardIds]
    : candidateContainers.flatMap(containerMembershipChangedObjectIds);
  const objectStandardIds = new Set([
    ...candidateObjectIds,
    ...otherEndContainers.flatMap(containerMembershipChangedObjectIds),
  ]);
  const containerObjects = objectStandardIds.size > 0
    ? await resolveContainerObjects(context, [...objectStandardIds], metrics)
    : new Map<string, Candidate>();
  const entityTypesToFlag = [...new Set(pir.pir_criteria.flatMap((criterion) => criterion.entity_types_to_flag))];
  candidateContainers.forEach((container) => {
    candidateContainerObjectIds(container).forEach((standardId) => {
      const candidate = containerObjects.get(standardId);
      if (candidate && candidate.id !== container.id && isTypeMatching(candidate.entityType, entityTypesToFlag)) {
        addSource(candidate, {
          element: container,
          via: 'container',
        });
      }
    });
  });

  return {
    entries,
    addSource,
    containerObjects,
  };
};

/**
 * Read the relationship types a relationship rule can match, to list its relationships: the types the rule is
 * restricted to (see extractRestrictingRelationshipTypes), otherwise every STIX core relationship and sighting.
 *
 * @param rule The relationship rule.
 * @returns The relationship types to query.
 */
const ruleQueryTypes = (rule: ParsedPirRule): string[] => {
  const types = extractRestrictingRelationshipTypes(rule.filters);

  return types.length > 0
    ? types
    : RELATIONSHIP_QUERY_TYPES;
};

/**
 * Step 2, expansion of one reach of a rule (first and second step): the related entities the rule reads may change its
 * answer for the entities to flag linked to them. Those related entities (the ends) are:
 * - the entities of the batch (not deleted) whose type fits the other-end types of the reach: their own attributes
 *   and references changed (first step);
 * - the changed other ends of the reach (second step, see changedOtherEndSources): one of their relationships the
 *   rule reads was created, updated or deleted, or their membership in a container it reads changed.
 * One query per chunk of those ends (both sets united, each end once) lists the relationships of queryTypes with an end
 * on the side opposite the relationship side, typed as an entity to flag on that side. Their ends on the relationship
 * side become candidates, and the rule's criterion is re-checked for them. The source of an entity to flag is the
 * entity element of its end, or else the element that changed its end.
 *
 * @param context To call internal stuff.
 * @param criterion The criterion of the rule.
 * @param reach The reach.
 * @param relationshipSide The side of the entity to flag in the listed relationships.
 * @param queryTypes The relationship types linking the entity to flag to the related entity.
 * @param elements The batch elements.
 * @param containerObjects The resolved objects of the containers of the batch, by standard id.
 * @param addSource Adds a source to a candidate entry.
 * @param metrics The metrics of the batch.
 */
const expandReach = async (
  context: AuthContext,
  criterion: ParsedPirCriterion,
  reach: OtherEndReach,
  relationshipSide: PirRelationshipSide,
  queryTypes: string[],
  elements: BatchElement[],
  containerObjects: Map<string, Candidate>,
  addSource: (candidate: Candidate, source: CandidateSource) => CandidateEntry | undefined,
  metrics: PirEngineMetrics,
) => {
  const changedEnds = changedOtherEndSources(reach, elements, containerObjects);
  const endSources = new Map<string, BatchElement>();
  elements
    .filter((element) => {
      return (element.kind === 'entity' || element.kind === 'container')
        && !element.deleted
        && (!reach.otherEndTypes || isTypeMatching(element.entityType, reach.otherEndTypes));
    })
    .forEach((element) => endSources.set(element.id, element));
  changedEnds.forEach(({ element }, endId) => {
    if (!endSources.has(endId)) {
      endSources.set(endId, element);
    }
  });

  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, [...endSources.keys()])) {
    const args = {
      ...(reach.end === 'from' ? { fromId: idsChunk } : { toId: idsChunk }),
      ...(relationshipSide === 'from' ? { fromTypes: criterion.entity_types_to_flag } : { toTypes: criterion.entity_types_to_flag }),
      baseData: true,
    };
    const relationships = await elTimed(
      () => fullRelationsList<BasicStoreRelation>(
        context,
        PIR_MANAGER_USER,
        queryTypes,
        args,
      ),
      countElastic(metrics),
    );
    relationships.forEach((relationship) => {
      const entityToFlag: Candidate = relationshipSide === 'from'
        ? { id: relationship.fromId, entityType: relationship.fromType }
        : { id: relationship.toId, entityType: relationship.toType };
      const endElement = endSources.get(relationshipSide === 'from' ? relationship.toId : relationship.fromId);
      if (!endElement || !isTypeMatching(entityToFlag.entityType, criterion.entity_types_to_flag)) {
        return;
      }
      const entry = addSource(entityToFlag, {
        element: endElement,
        via: 'other-end',
      });
      entry?.criterionIds.add(criterion.id);
    });
  }
};

/**
 * Step 2, other-end expansion of relationship rules (first and second step): the related entity is the end of a
 * relationship rule read by dynamicFrom / dynamicTo, opposite the relationship side. The rule's relationships are
 * listed (see expandReach), the entity to flag on its relationship side.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param profiles The rule profiles.
 * @param elements The batch elements.
 * @param containerObjects The resolved objects of the containers of the batch, by standard id.
 * @param addSource Adds a source to a candidate entry.
 * @param metrics The metrics of the batch.
 */
const expandOtherEnds = async (
  context: AuthContext,
  pir: ParsedPir,
  profiles: Map<string, RuleProfile>,
  elements: BatchElement[],
  containerObjects: Map<string, Candidate>,
  addSource: (candidate: Candidate, source: CandidateSource) => CandidateEntry | undefined,
  metrics: PirEngineMetrics,
) => {
  for (const criterion of pir.pir_criteria) {
    for (const [ruleIndex, rule] of criterion.rules.entries()) {
      const relationshipSide = rule.relationship_side;
      const [reach] = getRuleProfile(profiles, criterion.id, ruleIndex).otherEndReaches;
      if (rule.kind !== 'relationship' || !relationshipSide || !reach) {
        continue;
      }
      await expandReach(
        context,
        criterion,
        reach,
        relationshipSide,
        ruleQueryTypes(rule),
        elements,
        containerObjects,
        addSource,
        metrics,
      );
    }
  }
};

/**
 * Step 3: select the criteria to re-check per candidate. A criterion is re-checked when the batch can affect at
 * least one of its rules for the candidate. All its rules are then evaluated, so that its explanation, replaced as
 * a whole, is complete. Other-end sources already selected their criterion (step 2).
 *
 * @param pir The PIR.
 * @param profiles The rule profiles.
 * @param entries The candidate entries, completed in place.
 */
const selectCriteria = (pir: ParsedPir, profiles: Map<string, RuleProfile>, entries: Map<string, CandidateEntry>) => {
  entries.forEach((entry) => {
    entry.sources
      .filter(({ via }) => via !== 'other-end')
      .forEach(({ element }) => {
        rulesToRecheck(element, entry.candidate, pir, profiles).forEach(({ criterionId }) => entry.criterionIds.add(criterionId));
      });
  });
};

/**
 * Step 4: read the current explanations of the candidates, from their in-pir relationships with the PIR, one query
 * per chunk.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param candidateIds The candidate ids.
 * @param metrics The metrics of the batch.
 * @returns The current explanations by candidate id, for the flagged candidates only.
 */
export const loadCurrentExplanations = async (
  context: AuthContext,
  pir: ParsedPir,
  candidateIds: string[],
  metrics: PirEngineMetrics,
): Promise<Map<string, PirExplanation[]>> => {
  const current = new Map<string, PirExplanation[]>();
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, candidateIds)) {
    const inPirs = await elTimed(
      () => fullRelationsList<BasicStoreRelationPir>(
        context,
        PIR_MANAGER_USER,
        RELATION_IN_PIR,
        {
          fromId: idsChunk,
          toId: pir.id,
        },
      ),
      countElastic(metrics),
    );
    inPirs.forEach((inPir) => current.set(inPir.fromId, inPir.pir_explanation ?? []));
  }

  return current;
};

/**
 * Tell where a rule runs in the cheap-first order: from the candidate alone (ids-only entity rule), from the
 * payload (every key has an in-memory tester, dynamic keys of a relationship rule aside), or from Elasticsearch.
 * The order only depends on the rule.
 *
 * @param context To call internal stuff.
 * @param rule The rule.
 * @param profile The profile of the rule.
 * @returns The rank of the rule.
 */
const ruleRank = async (context: AuthContext, rule: ParsedPirRule, profile: RuleProfile) => {
  if (profile.idsOnly) {
    return RANK_CANDIDATE;
  }
  const payloadAnswerable = rule.kind === 'relationship'
    ? await isRelationshipPayloadAnswerable(context, profile)
    : profile.payloadAnswerable;

  return payloadAnswerable
    ? RANK_PAYLOAD
    : RANK_ELASTIC;
};

/**
 * Order the rules of a criterion cheap-first, ties kept in rule order.
 *
 * @param context To call internal stuff.
 * @param criterion The criterion.
 * @param profiles The rule profiles.
 * @returns The rule indexes, in evaluation order.
 */
const ruleOrderOf = async (
  context: AuthContext,
  criterion: ParsedPirCriterion,
  profiles: Map<string, RuleProfile>,
): Promise<number[]> => {
  const ranks = await Promise.all(criterion.rules.map((rule, ruleIndex) => {
    return ruleRank(context, rule, getRuleProfile(profiles, criterion.id, ruleIndex));
  }));

  return criterion.rules
    .map((_, ruleIndex) => ruleIndex)
    .sort((a, b) => ranks[a] - ranks[b] || a - b);
};

/**
 * Tell if a rule's payload check can decide "not satisfied" for a criterion without an Elasticsearch query, apart
 * from the candidate's own state:
 * - it is a relationship or container rule (an entity payload answers exactly anyway);
 * - neither the rule nor, in an AND criterion, another rule reads relationships of the entity to flag through its
 *   dynamic group on the relationship side (triggers on the entity to flag, second step): a relationship or container
 *   of the batch can then change the answer of that rule for the older relationships of the entity to flag, which the
 *   payload does not hold;
 * - every value the payload check resolves through the resolved-filters cache (fromId, toId, objects, labels,
 *   markings, author... of the rule and of pir_filters, outside dynamic filters) is in that cache: a missing one would
 *   be compared as an internal id with STIX ids, and give a false "no";
 * - in an AND criterion, no other rule can be changed by this rule's objects: no other rule of the same kind (on the
 *   same relationship side for relationship rules), and no entity rule using regardingOf / dynamicRegardingOf.
 *   Otherwise the batch could make another rule true while this rule holds through an older relationship or container.
 *
 * @param pir The PIR.
 * @param criterion The criterion.
 * @param ruleIndex The position of the rule in the criterion.
 * @param profiles The rule profiles.
 * @param resolvedFilters The resolved-filters cache.
 * @returns True if the gate can be used for this rule.
 */
const canPayloadDecideNo = (
  pir: ParsedPir,
  criterion: ParsedPirCriterion,
  ruleIndex: number,
  profiles: Map<string, RuleProfile>,
  resolvedFilters: ReadonlyMap<string, StixObject>,
) => {
  const rule = criterion.rules[ruleIndex];
  if (rule.kind === 'entity') {
    return false;
  }
  const hasEntityToFlagTriggers = criterion.rules.some((_, index) => {
    return (index === ruleIndex || criterion.mode === 'and')
      && getRuleProfile(profiles, criterion.id, index).entityToFlagTriggers.length > 0;
  });
  if (hasEntityToFlagTriggers) {
    return false;
  }
  const resolvedValues = extractFilterGroupValues(
    {
      mode: FilterMode.And,
      filters: [],
      filterGroups: [rule.filters, pir.pir_filters],
    },
    CACHE_RESOLVED_KEYS,
  );
  if (!resolvedValues.every((value) => resolvedFilters.has(value))) {
    return false;
  }
  if (criterion.mode === 'or') {
    return true;
  }

  return criterion.rules.every((other, otherIndex) => {
    if (otherIndex === ruleIndex) {
      return true;
    }
    if (other.kind === 'entity') {
      return getRuleProfile(profiles, criterion.id, otherIndex).regardingOfTypes.length === 0;
    }

    return other.kind !== rule.kind
      || (rule.kind === 'relationship' && other.relationship_side !== rule.relationship_side);
  });
};

/**
 * Tell if a source of a candidate is one of a rule's own objects in the batch: a relationship or sighting with the
 * candidate on the rule's relationship side for a relationship rule, a container holding the candidate for a container
 * rule.
 *
 * @param rule The rule.
 * @param candidateId The candidate id.
 * @param source The source.
 * @returns True for an own object of the rule.
 */
const isOwnObjectOf = (rule: ParsedPirRule, candidateId: string, source: CandidateSource) => {
  if (rule.kind === 'relationship') {
    return source.via === 'relationship'
      && !!rule.relationship_side
      && elementEndId(source.element, rule.relationship_side) === candidateId;
  }

  return rule.kind === 'container'
    && source.via === 'container';
};

/**
 * Build the explanation of a matched criterion from the evidence of its rules, dependencies deduplicated by element.
 *
 * @param criterionId The criterion id.
 * @param evidence The evidence of its satisfied rules.
 * @returns The explanation.
 */
export const toExplanation = (criterionId: string, evidence: Evidence[]): PirExplanation => ({
  criterion: { id: criterionId },
  dependencies: R.uniqBy((dependency) => dependency.element_id, evidence.map((item) => ({
    element_id: item.elementId,
    author_id: item.authorId ?? null,
  }))),
});

/**
 * Step 5: evaluate one criterion for its candidates, its rules in cheap-first order.
 * - Under AND (short-circuit): each rule only runs for the candidates every previous rule satisfied, so a candidate
 *   failing a cheap rule is not sent to Elasticsearch for the others. A matched candidate has the evidence of all
 *   the rules.
 * - Under OR: every rule runs for every candidate, and the evidence of all the satisfied rules is merged. The
 *   explanation is rebuilt whole on each check, whichever rules the batch affected and whichever path answered
 *   them, so it does not change from one batch to the next when the data does not.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param criterion The criterion.
 * @param ruleOrder The rule indexes, in evaluation order.
 * @param candidates The candidates.
 * @param elements The batch elements.
 * @param profiles The rule profiles.
 * @param payloadDecidesNo The candidates a failed payload check decides, per rule index.
 * @param metrics The metrics of the batch.
 * @returns The evidence of each candidate matching the criterion.
 */
const evaluateCriterion = async (
  context: AuthContext,
  pir: ParsedPir,
  criterion: ParsedPirCriterion,
  ruleOrder: number[],
  candidates: Candidate[],
  elements: BatchElement[],
  profiles: Map<string, RuleProfile>,
  payloadDecidesNo: Map<number, Set<string>>,
  metrics: PirEngineMetrics,
): Promise<RuleResult> => {
  const matched: RuleResult = new Map();
  let pending = candidates;
  for (const ruleIndex of ruleOrder) {
    if (pending.length === 0) {
      break;
    }
    const result = await evaluateRule(
      context,
      pir,
      criterion,
      ruleIndex,
      getRuleProfile(profiles, criterion.id, ruleIndex),
      pending,
      elements,
      metrics,
      { payloadDecidesNo: payloadDecidesNo.get(ruleIndex) },
    );

    if (criterion.mode === 'and') {
      pending = pending.filter((candidate) => result.has(candidate.id));
      pending.forEach((candidate) => {
        matched.set(candidate.id, [
          ...(matched.get(candidate.id) ?? []),
          ...(result.get(candidate.id) as Evidence[]),
        ]);
      });
    } else {
      result.forEach((evidence, candidateId) => {
        matched.set(candidateId, [
          ...(matched.get(candidateId) ?? []),
          ...evidence,
        ]);
      });
    }
  }

  if (criterion.mode === 'and') {
    const alive = new Set(pending.map((candidate) => candidate.id));

    return new Map([...matched].filter(([candidateId]) => alive.has(candidateId)));
  }

  return matched;
};

/**
 * Tell if an evaluation error concerns the whole batch: an Elasticsearch failure. The batch must then be retried,
 * so the PIR cursor must not move.
 *
 * @param err The error.
 * @returns True for a batch-wide error.
 */
const isBatchWideError = (err: unknown) => err instanceof GraphQLError && err.extensions.code === DATABASE_ERROR;

/**
 * Step 5, with errors isolated per candidate: when the evaluation of a criterion fails for another reason than
 * Elasticsearch, it is run again candidate by candidate, and the candidates that still fail are logged, counted and
 * skipped (no decision for that criterion). An Elasticsearch failure fails the whole batch, and so does a failure
 * of every candidate: a deterministic error must not silently drop the decisions of the whole batch.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param criterion The criterion.
 * @param ruleOrder The rule indexes, in evaluation order.
 * @param candidates The candidates.
 * @param elements The batch elements.
 * @param profiles The rule profiles.
 * @param payloadDecidesNo The candidates a failed payload check decides, per rule index.
 * @param metrics The metrics of the batch.
 * @returns The evidence of each candidate matching the criterion, and the candidates that failed.
 */
const evaluateCriterionIsolatingErrors = async (
  context: AuthContext,
  pir: ParsedPir,
  criterion: ParsedPirCriterion,
  ruleOrder: number[],
  candidates: Candidate[],
  elements: BatchElement[],
  profiles: Map<string, RuleProfile>,
  payloadDecidesNo: Map<number, Set<string>>,
  metrics: PirEngineMetrics,
): Promise<{ matched: RuleResult; failedIds: Set<string> }> => {
  /**
   * Evaluate the criterion for some candidates.
   *
   * @param subset The candidates.
   * @returns The evidence of each candidate matching the criterion.
   */
  const run = (subset: Candidate[]) => evaluateCriterion(
    context,
    pir,
    criterion,
    ruleOrder,
    subset,
    elements,
    profiles,
    payloadDecidesNo,
    metrics,
  );
  try {
    return {
      matched: await run(candidates),
      failedIds: new Set(),
    };
  } catch (err) {
    if (isBatchWideError(err)) {
      throw err;
    }
  }

  const matched: RuleResult = new Map();
  const failures: Array<{ candidateId: string; cause: unknown }> = [];
  for (const candidate of candidates) {
    try {
      (await run([candidate])).forEach((evidence, candidateId) => matched.set(candidateId, evidence));
    } catch (err) {
      if (isBatchWideError(err)) {
        throw err;
      }
      failures.push({
        candidateId: candidate.id,
        cause: err,
      });
    }
  }
  metrics.candidateErrors += failures.length;
  if (failures.length > 0 && failures.length === candidates.length) {
    throw failures[0].cause;
  }
  failures.forEach(({ candidateId, cause }) => {
    logApp.error('[OPENCTI-MODULE] PIR candidate evaluation failed, candidate skipped', {
      cause,
      pirId: pir.id,
      criterionId: criterion.id,
      candidateId,
    });
  });

  return {
    matched,
    failedIds: new Set(failures.map(({ candidateId }) => candidateId)),
  };
};

/**
 * Evaluate a batch of stream events for a PIR, and decide what to flag and unflag.
 * 1. Prepare the batch and collect the candidates; resolve the container objects.
 * 2. Other-end expansion (first and second step): the entities to flag linked, through a relationship rule reading that
 *    end with dynamicFrom / dynamicTo, to an entity of the batch or to an end whose relationships the rule reads
 *    changed in the batch, become candidates for that rule's criterion.
 * 3. Select the criteria to re-check per candidate; all rules of a selected criterion are evaluated.
 * 4. Read the explanations of the candidates stored in Elasticsearch. They feed the payload gate of step 5 only,
 *    never the decisions: they lag behind the messages still in the queue of the PIR.
 * 5. Evaluate each criterion once over all its candidates, rules in cheap-first order (short-circuit under AND only,
 *    every rule under OR), and build one explanation per matched (candidate, criterion) from the evidence of all its
 *    satisfied rules, dependencies deduplicated by element.
 * 6. Decide per candidate the full state of each re-checked criterion, whatever is stored: a matched criterion is
 *    flagged with its explanation, a criterion that does not match is unflagged, unless the pair is eligible for the
 *    payload gate (see below): then nothing is sent. The apply writes nothing when the state does not change.
 *    Nothing is sent either for a criterion whose evaluation failed for the candidate.
 *
 * The payload gate: payloadDecidesNo is set for a (criterion, rule, candidate) when the rule allows it (see
 * canPayloadDecideNo), the candidate is not flagged for the criterion in Elasticsearch, and every source of the
 * candidate is one of the rule's own objects whose only event in the batch is its create. Such a pair is eligible
 * for the gate: a failed payload check decides "no" without querying Elasticsearch, and a "no" for that pair is not
 * sent. A flag of the pair still in the queue may rest on objects Elasticsearch held when an earlier batch was
 * evaluated, including ones whose create comes later in the stream (Elasticsearch is written before the stream
 * event). The payload of such a source is its creation state: if the earlier batch saw it in that state, the flag
 * still holds and an unflag would wrongly undo it; if it saw a later state, the event producing that state comes in
 * a later batch, where the source is not eligible. An own object updated or deleted in the batch, created in it or
 * not, may explain such a flag: its pair is not eligible, it is evaluated through the normal path, and a "no" is
 * sent.
 * Accepted limit, as on master: messages applied out of order (several workers on one PIR queue) can leave a wrong
 * flag until the next event re-checking that criterion on the entity.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param profiles The profiles of the rules of the PIR (see buildPirRuleProfiles), built once per run of the manager,
 * not on each batch.
 * @param events The stream events of the batch, in stream order.
 * @param metrics The metrics of the batch, completed in place.
 * @returns One decision per candidate having something to flag or unflag.
 */
export const evaluatePirBatch = async (
  context: AuthContext,
  pir: ParsedPir,
  profiles: Map<string, RuleProfile>,
  events: SseEvent<DataEvent>[],
  metrics: PirEngineMetrics,
): Promise<PirDecision[]> => {
  metrics.events += events.length;
  const elements = prepareBatch(events);
  if (elements.length === 0) {
    return [];
  }
  // 1, 2 and 3: candidates and criteria to re-check.
  const {
    entries,
    addSource,
    containerObjects,
  } = await collectBatchCandidates(
    context,
    pir,
    profiles,
    elements,
    metrics,
  );
  await expandOtherEnds(
    context,
    pir,
    profiles,
    elements,
    containerObjects,
    addSource,
    metrics,
  );
  selectCriteria(pir, profiles, entries);
  const rechecked = [...entries.values()].filter((entry) => entry.criterionIds.size > 0);
  if (rechecked.length === 0) {
    return [];
  }

  // 4: stored flags, read by the payload gate only.
  const storedExplanations = await loadCurrentExplanations(
    context,
    pir,
    rechecked.map((entry) => entry.candidate.id),
    metrics,
  );
  const resolvedFilters = await getEntitiesMapFromCache<StixObject>(context, SYSTEM_USER, ENTITY_TYPE_RESOLVED_FILTERS);

  // 5: evaluate each criterion over its candidates.
  const results = new Map<string, RuleResult>();
  const failed = new Set<string>();
  // The (criterion, candidate) pairs eligible for the payload gate: a "no" for them is not sent.
  const gated = new Set<string>();
  for (const criterion of pir.pir_criteria) {
    const criterionEntries = rechecked.filter((entry) => entry.criterionIds.has(criterion.id));
    if (criterionEntries.length === 0) {
      continue;
    }
    const ruleOrder = await ruleOrderOf(context, criterion, profiles);

    const payloadDecidesNo = new Map<number, Set<string>>();
    criterion.rules.forEach((rule, ruleIndex) => {
      if (!canPayloadDecideNo(pir, criterion, ruleIndex, profiles, resolvedFilters)) {
        return;
      }
      payloadDecidesNo.set(ruleIndex, new Set(criterionEntries
        .filter((entry) => {
          const isFlagged = (storedExplanations.get(entry.candidate.id) ?? [])
            .some((explanation) => explanation.criterion.id === criterion.id);

          // Only own objects whose only event is their create: an updated or deleted one may explain a flag still in
          // the queue.
          return !isFlagged
            && entry.sources.every((source) => source.element.created && isOwnObjectOf(rule, entry.candidate.id, source));
        })
        .map((entry) => entry.candidate.id)));
    });
    payloadDecidesNo.forEach((candidateIds) => candidateIds.forEach((candidateId) => gated.add(`${criterion.id}:${candidateId}`)));

    const {
      matched,
      failedIds,
    } = await evaluateCriterionIsolatingErrors(
      context,
      pir,
      criterion,
      ruleOrder,
      criterionEntries.map((entry) => entry.candidate),
      elements,
      profiles,
      payloadDecidesNo,
      metrics,
    );
    results.set(criterion.id, matched);
    failedIds.forEach((candidateId) => failed.add(`${criterion.id}:${candidateId}`));
  }

  // 6: decide the full state of each re-checked pair.
  const decisions: PirDecision[] = [];
  rechecked.forEach((entry) => {
    const candidateId = entry.candidate.id;
    const decision: PirDecision = {
      sourceId: candidateId,
      flag: [],
      unflagCriterionIds: [],
    };
    pir.pir_criteria
      .filter((criterion) => entry.criterionIds.has(criterion.id) && !failed.has(`${criterion.id}:${candidateId}`))
      .forEach((criterion) => {
        const evidence = results.get(criterion.id)?.get(candidateId);
        if (evidence) {
          const explanation = toExplanation(criterion.id, evidence);
          decision.flag.push(explanation);
          metrics.flags += 1;
        } else if (!gated.has(`${criterion.id}:${candidateId}`)) {
          decision.unflagCriterionIds.push(criterion.id);
          metrics.unflags += 1;
        }
      });
    if (decision.flag.length > 0 || decision.unflagCriterionIds.length > 0) {
      decisions.push(decision);
    }
  });

  return decisions;
};

/**
 * Evaluate every criterion of a PIR for some entities to flag, without stream events: each entity to flag of a
 * criterion's entity types to flag is checked against all its rules, from Elasticsearch (ids-only rules aside). It is
 * the core of the rescan, which sweeps every entity to flag. It only reads: nothing is flagged.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param profiles The profiles of the rules of the PIR (see buildPirRuleProfiles), built once per scan.
 * @param entitiesToFlag The entities to flag, of any type (a criterion only checks those of its entity types to flag).
 * @param metrics The metrics, completed in place.
 * @returns The evidence of each entity to flag matching a criterion, per criterion id, and the (criterion, entity to
 * flag) pairs whose evaluation failed, as `${criterionId}:${entityToFlagId}`: nothing can be decided for them.
 */
export const evaluatePirEntitiesToFlag = async (
  context: AuthContext,
  pir: ParsedPir,
  profiles: Map<string, RuleProfile>,
  entitiesToFlag: Candidate[],
  metrics: PirEngineMetrics,
): Promise<{ results: Map<string, RuleResult>; failed: Set<string> }> => {
  const results = new Map<string, RuleResult>();
  const failed = new Set<string>();

  for (const criterion of pir.pir_criteria) {
    const candidates = entitiesToFlag.filter((entityToFlag) => isTypeMatching(entityToFlag.entityType, criterion.entity_types_to_flag));
    if (candidates.length === 0) {
      continue;
    }
    const ruleOrder = await ruleOrderOf(context, criterion, profiles);
    const {
      matched,
      failedIds,
    } = await evaluateCriterionIsolatingErrors(
      context,
      pir,
      criterion,
      ruleOrder,
      candidates,
      [],
      profiles,
      new Map(),
      metrics,
    );
    results.set(criterion.id, matched);
    failedIds.forEach((entityToFlagId) => failed.add(`${criterion.id}:${entityToFlagId}`));
  }

  return {
    results,
    failed,
  };
};
