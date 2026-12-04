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
import { FilterMode, FilterOperator, type PirFlagElementInput, type PirUnflagElementInput } from '../../../generated/graphql';
import type { BasicStoreRelationPir, ParsedPir, ParsedPirCriterion, ParsedPirRule, PirExplanation, PirSubjectSide } from '../pir-types';
import { extractRestrictingRelationshipTypes } from '../pir-relationship-types';
import type { BatchElement, Candidate, RuleProfile } from './pir-engine-types';
import { type PirEngineMetrics, setAsideRuleCounters, snapshotRuleCounters, timeElastic } from './pir-engine-metrics';
import { collectCandidates, containerChangedObjectIds, containerMembershipChangedObjectIds, prepareBatch } from './pir-engine-batch';
import { buildPirRuleProfiles, ruleProfileKey, rulesToRecheck, scoringCriteriaToRecheck } from './pir-engine-rules';
import { isTypeMatching } from './pir-engine-type-matching';
import { changedOtherEndSources, isContainerTrigger, type OtherEndReach } from './pir-engine-second-step';
import { mergePendingExplanations, type PendingDecisions } from './pir-engine-pending';
import { evaluateScoringRules, scoringPathExpansions } from './pir-engine-scoring';
import { type Evidence, evaluateRule, isRelationshipPayloadAnswerable, PIR_ENGINE_IDS_CHUNK, type RuleResult } from './pir-engine-evaluate';
import { PIR_MANAGER_USER, SYSTEM_USER } from '../../../utils/access';
import { getFullFilterKeyTestersMap } from '../../../utils/filtering/filtering-stix/stix-testers';
import { STIX_RESOLUTION_MAP_PATHS } from '../../../utils/filtering/filtering-resolution';
import { extractFilterGroupValues } from '../../../utils/filtering/filtering-utils';
import { RELATION_FROM_FILTER, RELATION_FROM_TYPES_FILTER, RELATION_TO_FILTER, RELATION_TO_TYPES_FILTER } from '../../../utils/filtering/filtering-constants';
import { fullRelationsList, internalFindByIds } from '../../../database/middleware-loader';
import { getEntitiesMapFromCache } from '../../../database/cache';
import { ENTITY_TYPE_RESOLVED_FILTERS } from '../../../schema/stixDomainObject';
import { ABSTRACT_STIX_CORE_RELATIONSHIP } from '../../../schema/general';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../schema/stixSightingRelationship';
import { RELATION_IN_PIR } from '../../../schema/internalRelationship';
import { DATABASE_ERROR } from '../../../config/errors';
import { logApp } from '../../../config/conf';

// What the manager sends for one entity after a batch: the new explanation of each re-checked criterion that matches
// with a different explanation, and the re-checked criteria that no longer match.
export interface PirDecision {
  sourceId: string;
  flag: PirExplanation[];
  unflagCriterionIds: string[];
}

// Why a candidate is one: the entity's own event, a relationship or sighting touching it, a container holding it,
// or an entity on the other end of one of its relationships, read by dynamicFrom / dynamicTo (D24).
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
  // Criteria whose scoring rules the batch can change for the candidate (US.6): re-checked only if it is flagged for
  // them.
  scoringCriterionIds: Set<string>;
}

// Rule evaluation order inside a criterion (spec §2.3.1): from the candidate alone, then from the payload, then
// from Elasticsearch.
const RANK_CANDIDATE = 0;
const RANK_PAYLOAD = 1;
const RANK_ELASTIC = 2;

// Relationship rules read STIX core relationships and sightings.
const RELATIONSHIP_QUERY_TYPES = [ABSTRACT_STIX_CORE_RELATIONSHIP, STIX_SIGHTING_RELATIONSHIP];

// Filter keys whose values the payload check resolves through the resolved-filters cache.
const CACHE_RESOLVED_KEYS = Object.keys(STIX_RESOLUTION_MAP_PATHS);

/**
 * Turn a decision into the input of the flag mutation.
 *
 * @param decision The decision.
 * @returns The input of pirFlagElement.
 */
export const toPirFlagElementInput = (decision: PirDecision): PirFlagElementInput => ({
  sourceId: decision.sourceId,
  explanations: decision.flag.map((explanation) => ({
    criterion_id: explanation.criterion.id,
    dependencies: explanation.dependencies,
    scoring_rule_ids: explanation.scoring_rule_ids,
  })),
});

/**
 * Turn a decision into the input of the unflag mutation.
 *
 * @param decision The decision.
 * @returns The input of pirUnflagElement.
 */
export const toPirUnflagElementInput = (decision: PirDecision): PirUnflagElementInput => ({
  sourceId: decision.sourceId,
  criterionIds: decision.unflagCriterionIds,
});

/**
 * Read one end of a relationship or sighting element.
 *
 * @param element The element.
 * @param side The end.
 * @returns The internal id of that end.
 */
const elementEndId = (element: BatchElement, side: PirSubjectSide) => (side === 'from' ? element.fromId : element.toId);

/**
 * Get the profile of a rule, built for the PIR of the batch.
 *
 * @param profiles The profiles by rule key.
 * @param criterion The criterion.
 * @param ruleIndex The position of the rule in the criterion.
 * @returns The profile.
 */
const profileOf = (profiles: Map<string, RuleProfile>, criterion: ParsedPirCriterion, ruleIndex: number) => {
  return profiles.get(ruleProfileKey(criterion.id, ruleIndex)) as RuleProfile;
};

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
    const found = await timeElastic(metrics, () => internalFindByIds<BasicStoreObject>(
      context,
      PIR_MANAGER_USER,
      idsChunk,
      { baseData: true },
    )) as BasicStoreObject[];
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
 * Step 1: collect the candidates of the batch and why each one is a candidate. Entities deleted in the batch are
 * left out: deleting an entity deletes its in-pir relationships (spec §2.3.2).
 * The changed objects of a container are candidates when some criterion has a container rule (see
 * containerChangedObjectIds), or else the objects whose membership changed when the container fires a subject trigger
 * (second step: a relationship rule reading the membership of its subject in that container, see
 * containerMembershipChangedObjectIds).
 * The objects of the containers are resolved once for the whole batch: those candidates, and the objects whose
 * membership changed in the containers firing a trigger of an other-end reach (second step, see
 * changedOtherEndSources).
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
  const { direct, containerObjectStandardIds } = collectCandidates(elements, pir);
  const hasContainerRule = pir.pir_criteria.some((criterion) => criterion.rules.some((rule) => rule.kind === 'container'));
  const subjectTriggers = [...profiles.values()].flatMap((profile) => profile.subjectTriggers);
  const reachTriggers = [...profiles.values()]
    .flatMap((profile) => profile.otherEndReaches)
    .flatMap((reach) => reach.triggers);
  const containers = elements.filter((element) => element.kind === 'container');
  const subjectContainers = containers.filter((container) => {
    return hasContainerRule
      || subjectTriggers.some((trigger) => isContainerTrigger(trigger, container));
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
      scoringCriterionIds: new Set<string>(),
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
  // subject types: all its objects when an attribute changed, since container rules read the container's attributes.
  // Without one, only the triggers read the containers, and they read membership only.
  const subjectContainerObjectIds = hasContainerRule
    ? containerChangedObjectIds
    : containerMembershipChangedObjectIds;
  const subjectObjectIds = hasContainerRule
    ? [...containerObjectStandardIds]
    : subjectContainers.flatMap(containerMembershipChangedObjectIds);
  const objectStandardIds = new Set([
    ...subjectObjectIds,
    ...otherEndContainers.flatMap(containerMembershipChangedObjectIds),
  ]);
  const containerObjects = objectStandardIds.size > 0
    ? await resolveContainerObjects(context, [...objectStandardIds], metrics)
    : new Map<string, Candidate>();
  const subjectTypes = [...new Set(pir.pir_criteria.flatMap((criterion) => criterion.subject_types))];
  subjectContainers.forEach((container) => {
    subjectContainerObjectIds(container).forEach((standardId) => {
      const candidate = containerObjects.get(standardId);
      if (candidate && candidate.id !== container.id && isTypeMatching(candidate.entityType, subjectTypes)) {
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
 * List, in one query, the relationships of some types between related entities and the subjects of a criterion: the
 * subject on the given side, the related entity on the opposite side.
 *
 * @param context To call internal stuff.
 * @param queryTypes The relationship types to list.
 * @param subjectSide The side of the subject.
 * @param endIds The internal ids of the related entities.
 * @param subjectTypes The subject types of the criterion.
 * @param metrics The metrics of the batch.
 * @returns The relationships.
 */
const listSubjectRelationships = (
  context: AuthContext,
  queryTypes: string[],
  subjectSide: PirSubjectSide,
  endIds: string[],
  subjectTypes: string[],
  metrics: PirEngineMetrics,
) => {
  return timeElastic(metrics, () => fullRelationsList<BasicStoreRelation>(
    context,
    PIR_MANAGER_USER,
    queryTypes,
    {
      filters: {
        mode: FilterMode.And,
        filters: [
          {
            key: [subjectSide === 'from' ? RELATION_TO_FILTER : RELATION_FROM_FILTER],
            values: endIds,
            operator: FilterOperator.Eq,
            mode: FilterMode.Or,
          },
          {
            key: [subjectSide === 'from' ? RELATION_FROM_TYPES_FILTER : RELATION_TO_TYPES_FILTER],
            values: subjectTypes,
            operator: FilterOperator.Eq,
            mode: FilterMode.Or,
          },
        ],
        filterGroups: [],
      },
      baseData: true,
    },
  ));
};

/**
 * Step 2, expansion of one reach of a rule (D24 and second step): the related entities the rule reads may change its
 * answer for the subjects linked to them. Those related entities (the ends) are:
 * - the entities of the batch (not deleted) whose type fits the other-end types of the reach: their own attributes
 *   and references changed (first step);
 * - the changed other ends of the reach (second step, see changedOtherEndSources): one of their relationships the
 *   rule reads was created, updated or deleted, or their membership in a container it reads changed.
 * One query per chunk of those ends (both sets united, each end once) lists the relationships of queryTypes with an
 * end on the side opposite the subject side, typed as a subject on that side. Their subject ends become candidates,
 * and the rule's criterion is re-checked for them. The source of a subject is the entity element of its end, or else
 * the element that changed its end.
 *
 * @param context To call internal stuff.
 * @param criterion The criterion of the rule.
 * @param reach The reach.
 * @param subjectSide The side of the subject in the listed relationships.
 * @param queryTypes The relationship types linking the subject to the related entity.
 * @param elements The batch elements.
 * @param containerObjects The resolved objects of the containers of the batch, by standard id.
 * @param addSource Adds a source to a candidate entry.
 * @param metrics The metrics of the batch.
 */
const expandReach = async (
  context: AuthContext,
  criterion: ParsedPirCriterion,
  reach: OtherEndReach,
  subjectSide: PirSubjectSide,
  queryTypes: string[],
  elements: BatchElement[],
  containerObjects: Map<string, Candidate>,
  addSource: (candidate: Candidate, source: CandidateSource) => CandidateEntry | undefined,
  metrics: PirEngineMetrics,
) => {
  const changedEnds = changedOtherEndSources(reach, elements, containerObjects);
  metrics.secondStepTriggers += changedEnds.size;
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
    const relationships = await listSubjectRelationships(
      context,
      queryTypes,
      subjectSide,
      idsChunk,
      criterion.subject_types,
      metrics,
    );
    metrics.otherEndExpansions += 1;
    if (idsChunk.some((endId) => changedEnds.has(endId))) {
      metrics.secondStepExpansions += 1;
    }
    relationships.forEach((relationship) => {
      const subject: Candidate = subjectSide === 'from'
        ? { id: relationship.fromId, entityType: relationship.fromType }
        : { id: relationship.toId, entityType: relationship.toType };
      const endElement = endSources.get(subjectSide === 'from' ? relationship.toId : relationship.fromId);
      if (!endElement || !isTypeMatching(subject.entityType, criterion.subject_types)) {
        return;
      }
      const entry = addSource(subject, {
        element: endElement,
        via: 'other-end',
      });
      entry?.criterionIds.add(criterion.id);
    });
  }
};

/**
 * Step 2, other-end expansion of relationship rules (D24 and second step): the related entity is the end of a
 * relationship rule read by dynamicFrom / dynamicTo, opposite the subject side. The rule's relationships are listed
 * (see expandReach), the subject on its subject side.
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
      const subjectSide = rule.subject_side;
      const reach = profileOf(profiles, criterion, ruleIndex).otherEndReaches
        .find((item): item is Extract<OtherEndReach, { kind: 'relationship-rule' }> => item.kind === 'relationship-rule');
      if (rule.kind !== 'relationship' || !subjectSide || !reach) {
        continue;
      }
      await expandReach(
        context,
        criterion,
        reach,
        subjectSide,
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
 * least one of its rules for the candidate (spec §2.3.2). All its rules are then evaluated, so that its explanation
 * is complete (D7). Other-end sources already selected their criterion (step 2).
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
        scoringCriteriaToRecheck(element, entry.candidate, pir).forEach((criterionId) => entry.scoringCriterionIds.add(criterionId));
      });
  });
};

/**
 * Step 5: read the current explanations of the candidates, from their in-pir relationships with the PIR, one query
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
    const inPirs = await timeElastic(metrics, () => fullRelationsList<BasicStoreRelationPir>(
      context,
      PIR_MANAGER_USER,
      RELATION_IN_PIR,
      {
        fromId: idsChunk,
        toId: pir.id,
      },
    ));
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
 * Order the rules of a criterion cheap-first (spec §2.3.1), ties kept in rule order.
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
    return ruleRank(context, rule, profileOf(profiles, criterion, ruleIndex));
  }));

  return criterion.rules
    .map((_, ruleIndex) => ruleIndex)
    .sort((a, b) => ranks[a] - ranks[b] || a - b);
};

/**
 * Tell if a rule's payload check can decide "not satisfied" for a criterion (ruling R-T4-2), apart from the
 * candidate's own state:
 * - it is a relationship or container rule (an entity payload answers exactly anyway);
 * - neither the rule nor, in an AND criterion, another rule reads relationships of the subject through its dynamic
 *   group on the subject side (subject triggers, second step): a relationship or container of the batch can then
 *   change the answer of that rule for the older relationships of the subject, which the payload does not hold;
 * - every value the payload check resolves through the resolved-filters cache (fromId, toId, objects, labels,
 *   markings, author... of the rule and of pir_filters, outside dynamic filters) is in that cache: a missing one would
 *   be compared as an internal id with STIX ids, and give a false "no";
 * - in an AND criterion, no other rule can be changed by this rule's objects: no other rule of the same kind (on the
 *   same subject side for relationship rules), and no entity rule using regardingOf / dynamicRegardingOf. Otherwise
 *   the batch could make another rule true while this rule holds through an older relationship or container.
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
  const hasSubjectTriggers = criterion.rules.some((_, index) => {
    return (index === ruleIndex || criterion.mode === 'and')
      && profileOf(profiles, criterion, index).subjectTriggers.length > 0;
  });
  if (hasSubjectTriggers) {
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
      return profileOf(profiles, criterion, otherIndex).regardingOfTypes.length === 0;
    }

    return other.kind !== rule.kind
      || (rule.kind === 'relationship' && other.subject_side !== rule.subject_side);
  });
};

/**
 * Tell if a source of a candidate is one of a rule's own objects in the batch: a relationship or sighting with the
 * candidate on the rule's subject side for a relationship rule, a container holding the candidate for a container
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
      && !!rule.subject_side
      && elementEndId(source.element, rule.subject_side) === candidateId;
  }

  return rule.kind === 'container'
    && source.via === 'container';
};

/**
 * Build the explanation of a matched criterion from the evidence of its rules, dependencies deduplicated by element,
 * with the scoring rules of the criterion that apply to the entity.
 *
 * @param criterionId The criterion id.
 * @param evidence The evidence of its satisfied rules.
 * @param scoringRuleIds The ids of the scoring rules applied.
 * @returns The explanation.
 */
export const toExplanation = (criterionId: string, evidence: Evidence[], scoringRuleIds: string[] = []): PirExplanation => ({
  criterion: { id: criterionId },
  scoring_rule_ids: scoringRuleIds,
  dependencies: R.uniqBy((dependency) => dependency.element_id, evidence.map((item) => ({
    element_id: item.elementId,
    author_id: item.authorId ?? null,
  }))),
});

/**
 * Tell if two explanations of a criterion hold the same dependencies (elements and authors) and the same applied
 * scoring rules, in any order. An explanation stored before scoring rules existed has none applied.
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
  const ruleIds = new Set(explanation.scoring_rule_ids ?? []);
  const currentRuleIds = new Set(current.scoring_rule_ids ?? []);

  return keys.size === currentKeys.size
    && [...keys].every((key) => currentKeys.has(key))
    && ruleIds.size === currentRuleIds.size
    && [...ruleIds].every((ruleId) => currentRuleIds.has(ruleId));
};

/**
 * Decide the scoring rules applied to the candidates matching each criterion (see evaluateScoringRules), one
 * evaluation per criterion holding scoring rules. A candidate's own payload in the batch, when not deleted, answers
 * its property rules.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param results The evidence of each candidate matching a criterion, per criterion id.
 * @param typeOf Gives the type of a candidate.
 * @param elements The batch elements, empty without stream events.
 * @returns The ids of the scoring rules applied, by candidate id, per criterion id.
 */
export const decideScoringRules = async (
  context: AuthContext,
  pir: ParsedPir,
  results: Map<string, RuleResult>,
  typeOf: (candidateId: string) => string,
  elements: BatchElement[],
): Promise<Map<string, Map<string, string[]>>> => {
  const payloads = new Map(elements
    .filter((element) => (element.kind === 'entity' || element.kind === 'container') && !element.deleted)
    .map((element) => [element.id, element.stix]));
  const applied = new Map<string, Map<string, string[]>>();
  for (const criterion of pir.pir_criteria) {
    const matched = results.get(criterion.id);
    if (!matched || matched.size === 0 || (criterion.scoring_rules ?? []).length === 0) {
      continue;
    }
    applied.set(criterion.id, await evaluateScoringRules(context, criterion, [...matched.keys()].map((candidateId) => ({
      id: candidateId,
      entity_type: typeOf(candidateId),
      stix: payloads.get(candidateId),
    }))));
  }

  return applied;
};

/**
 * Step 4: evaluate one criterion for its candidates, its rules in cheap-first order (spec §2.3.1).
 * - Under AND (short-circuit): each rule only runs for the candidates every previous rule satisfied, so a candidate
 *   failing a cheap rule is not sent to Elasticsearch for the others. A matched candidate has the evidence of all
 *   the rules.
 * - Under OR: every rule runs for every candidate, and the evidence of all the satisfied rules is merged. The
 *   explanation is rebuilt whole on each check (D7), whichever rules the batch affected and whichever path answered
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
      profileOf(profiles, criterion, ruleIndex),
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
 * Step 4, with errors isolated per candidate: when the evaluation of a criterion fails for another reason than
 * Elasticsearch, it is run again candidate by candidate (the rule evaluations of the failed run are set aside in
 * metrics.retriedRuleEvaluations, not counted twice), and the candidates that still fail are logged, counted and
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
  const countersBeforeRun = snapshotRuleCounters(metrics);
  try {
    return {
      matched: await run(candidates),
      failedIds: new Set(),
    };
  } catch (err) {
    if (isBatchWideError(err)) {
      throw err;
    }
    setAsideRuleCounters(metrics, countersBeforeRun);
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
    logApp.error('[PIR-POC] Candidate evaluation failed, candidate skipped', {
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
 * Evaluate a batch of stream events for a PIR, and decide what to flag and unflag (spec §2.3.1).
 * 1. Prepare the batch and collect the candidates; resolve the container objects.
 * 2. Other-end expansion (D24 and second step): the subjects linked, through a relationship rule reading that end
 *    with dynamicFrom / dynamicTo, to an entity of the batch or to an end whose relationships the rule reads changed
 *    in the batch, become candidates for that rule's criterion.
 * 3. Select the criteria to re-check per candidate (spec §2.3.2); all rules of a selected criterion are evaluated.
 *    The criteria whose scoring rules the batch can change (US.6, see scoringCriteriaToRecheck and, for the second
 *    hop of a path rule, scoringPathExpansions) are re-checked for the candidates already flagged for them.
 * 5. Read the current explanations of the candidates (before step 4, which uses them to gate payload checks): those
 *    stored in Elasticsearch, with the decisions already pushed to the queue and maybe not applied yet on top
 *    (options.pending, ruling R-T5-2). Both the decisions and the gate read this merged view.
 * 4. Evaluate each criterion once over all its candidates, rules in cheap-first order (short-circuit under AND only,
 *    every rule under OR), and build one explanation per matched (candidate, criterion) from the evidence of all its
 *    satisfied rules, dependencies deduplicated by element.
 *    The scoring rules of each criterion are then decided for the candidates matching it (see evaluateScoringRules)
 *    and carried in its explanation.
 * 6. Decide per candidate: flag a matched criterion whose explanation changed (unchanged ones are only counted),
 *    unflag a criterion that no longer matches and is in the current explanations.
 *
 * payloadDecidesNo (ruling R-T4-2) is set for a (criterion, rule, candidate) when the rule allows it (see
 * canPayloadDecideNo), the candidate is not currently flagged for the criterion, and every source of the candidate
 * is one of the rule's own objects in the batch.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param events The stream events of the batch, in stream order.
 * @param metrics The metrics of the batch, completed in place.
 * @param options options.pending: the decisions pushed to the queue of the PIR and maybe not applied yet.
 * @returns One decision per candidate having something to flag or unflag.
 */
export const evaluatePirBatch = async (
  context: AuthContext,
  pir: ParsedPir,
  events: SseEvent<DataEvent>[],
  metrics: PirEngineMetrics,
  options: { pending?: PendingDecisions } = {},
): Promise<PirDecision[]> => {
  metrics.events += events.length;
  const elements = prepareBatch(events);
  metrics.elements += elements.length;
  if (elements.length === 0) {
    return [];
  }
  const testerKeys = new Set(Object.keys(await getFullFilterKeyTestersMap(context, PIR_MANAGER_USER)));
  const profiles = buildPirRuleProfiles(pir, testerKeys);

  // 1, 2 and 3: candidates and criteria to re-check.
  const { entries, addSource, containerObjects } = await collectBatchCandidates(context, pir, profiles, elements, metrics);
  await expandOtherEnds(context, pir, profiles, elements, containerObjects, addSource, metrics);
  const pathExpansions = await scoringPathExpansions(context, pir, elements);
  pathExpansions.forEach(({ candidate, criterionId, element }) => {
    addSource(candidate, { element, via: 'other-end' })?.scoringCriterionIds.add(criterionId);
  });
  selectCriteria(pir, profiles, entries);
  metrics.candidates += entries.size;
  const touched = [...entries.values()].filter((entry) => entry.criterionIds.size > 0 || entry.scoringCriterionIds.size > 0);
  if (touched.length === 0) {
    return [];
  }

  // 5: current flags, needed by the payload gate and by the scoring re-checks.
  const storedExplanations = await loadCurrentExplanations(
    context,
    pir,
    touched.map((entry) => entry.candidate.id),
    metrics,
  );
  const currentExplanations = mergePendingExplanations(storedExplanations, options.pending);
  touched.forEach((entry) => {
    const flaggedCriterionIds = new Set((currentExplanations.get(entry.candidate.id) ?? []).map((explanation) => explanation.criterion.id));
    entry.scoringCriterionIds.forEach((criterionId) => {
      if (flaggedCriterionIds.has(criterionId)) {
        entry.criterionIds.add(criterionId);
      }
    });
  });
  const rechecked = touched.filter((entry) => entry.criterionIds.size > 0);
  metrics.criteriaRechecked += rechecked.reduce((total, entry) => total + entry.criterionIds.size, 0);
  if (rechecked.length === 0) {
    return [];
  }
  const resolvedFilters = await getEntitiesMapFromCache<StixObject>(context, SYSTEM_USER, ENTITY_TYPE_RESOLVED_FILTERS);

  // 4: evaluate each criterion over its candidates.
  const results = new Map<string, RuleResult>();
  const failed = new Set<string>();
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
          const isFlagged = (currentExplanations.get(entry.candidate.id) ?? [])
            .some((explanation) => explanation.criterion.id === criterion.id);

          return !isFlagged
            && entry.sources.every((source) => isOwnObjectOf(rule, entry.candidate.id, source));
        })
        .map((entry) => entry.candidate.id)));
    });

    const { matched, failedIds } = await evaluateCriterionIsolatingErrors(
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

  // 4, scoring: the scoring rules applied to the matched candidates.
  const entityTypes = new Map(rechecked.map((entry) => [entry.candidate.id, entry.candidate.entityType]));
  const scoring = await decideScoringRules(
    context,
    pir,
    results,
    (candidateId) => entityTypes.get(candidateId) as string,
    elements,
  );

  // 6: decide.
  const decisions: PirDecision[] = [];
  rechecked.forEach((entry) => {
    const candidateId = entry.candidate.id;
    const current = currentExplanations.get(candidateId) ?? [];
    const decision: PirDecision = {
      sourceId: candidateId,
      flag: [],
      unflagCriterionIds: [],
    };
    pir.pir_criteria
      .filter((criterion) => entry.criterionIds.has(criterion.id) && !failed.has(`${criterion.id}:${candidateId}`))
      .forEach((criterion) => {
        const evidence = results.get(criterion.id)?.get(candidateId);
        const currentExplanation = current.find((explanation) => explanation.criterion.id === criterion.id);
        if (evidence) {
          const explanation = toExplanation(criterion.id, evidence, scoring.get(criterion.id)?.get(candidateId));
          if (currentExplanation && isSameExplanation(explanation, currentExplanation)) {
            metrics.unchanged += 1;
          } else {
            decision.flag.push(explanation);
            metrics.flags += 1;
          }
        } else if (currentExplanation) {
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
 * Evaluate every criterion of a PIR for some subjects, without stream events: each subject of a criterion's
 * subject types is checked against all its rules, from Elasticsearch (ids-only rules aside). It is the core of
 * a rescan that sweeps every subject (approach B of the rescan design), used by the bench to measure it. It only
 * reads: nothing is flagged.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param subjects The subjects, of any type (a criterion only checks those of its subject types).
 * @param metrics The metrics, completed in place.
 * @returns The evidence of each subject matching a criterion, per criterion id.
 */
export const evaluatePirSubjects = async (
  context: AuthContext,
  pir: ParsedPir,
  subjects: Candidate[],
  metrics: PirEngineMetrics,
): Promise<Map<string, RuleResult>> => {
  const testerKeys = new Set(Object.keys(await getFullFilterKeyTestersMap(context, PIR_MANAGER_USER)));
  const profiles = buildPirRuleProfiles(pir, testerKeys);
  const results = new Map<string, RuleResult>();
  metrics.candidates += subjects.length;

  for (const criterion of pir.pir_criteria) {
    const candidates = subjects.filter((subject) => isTypeMatching(subject.entityType, criterion.subject_types));
    if (candidates.length === 0) {
      continue;
    }
    metrics.criteriaRechecked += candidates.length;
    const ruleOrder = await ruleOrderOf(context, criterion, profiles);
    const { matched } = await evaluateCriterionIsolatingErrors(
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
  }

  return results;
};
