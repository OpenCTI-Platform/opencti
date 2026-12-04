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

import type { FilterGroup } from '../../../generated/graphql';
import type { ParsedPir, ParsedPirCriterion, ParsedPirRule, PirSubjectSide } from '../pir-types';
import type { BatchElement, Candidate, RuleProfile, RuleRef } from './pir-engine-types';
import { isTypeMatching } from './pir-engine-type-matching';
import { extractFilterKeys, extractFiltersFromGroup } from '../../../utils/filtering/filtering-utils';
import { extractRestrictingRelationshipTypes } from '../pir-relationship-types';
import { isContainerTrigger, readOtherEndReaches, readSubjectTriggers, type SecondStepTrigger, triggeredEnds } from './pir-engine-second-step';
import {
  IDS_FILTER,
  INSTANCE_DYNAMIC_REGARDING_OF,
  INSTANCE_REGARDING_OF,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
  TYPE_FILTER,
} from '../../../utils/filtering/filtering-constants';
import { ABSTRACT_STIX_RELATIONSHIP } from '../../../schema/general';
import { UnknownError } from '../../../config/errors';

// Keys never answered from a payload: they read other elements (other end, relationships of the entity).
const NOT_PAYLOAD_KEYS = [
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
  INSTANCE_REGARDING_OF,
  INSTANCE_DYNAMIC_REGARDING_OF,
];

// Keys answered by the id and the type of a candidate alone (D19).
const IDS_ONLY_KEYS = [IDS_FILTER, TYPE_FILTER];

/**
 * Build the key of a rule in the profiles map.
 *
 * @param criterionId The id of the criterion holding the rule.
 * @param ruleIndex The position of the rule in the criterion.
 * @returns The key of the rule profile.
 */
export const ruleProfileKey = (criterionId: string, ruleIndex: number) => `${criterionId}:${ruleIndex}`;

/**
 * List the relationship types read by the regardingOf and dynamicRegardingOf filters of a filter group.
 * A filter without relationship_type reads every relationship: it gives the abstract stix-relationship type.
 *
 * @param filters The filter group.
 * @returns The relationship types, without duplicates.
 */
const extractRegardingOfTypes = (filters: FilterGroup): string[] => {
  const regardingOfFilters = extractFiltersFromGroup(
    filters,
    [INSTANCE_REGARDING_OF, INSTANCE_DYNAMIC_REGARDING_OF],
  );
  const types = regardingOfFilters.flatMap((filter) => {
    const relationshipTypes: string[] = filter.values.find((value) => value.key === 'relationship_type')?.values ?? [];

    return relationshipTypes.length > 0
      ? relationshipTypes
      : [ABSTRACT_STIX_RELATIONSHIP];
  });

  return [...new Set(types)];
};

/**
 * Describe a rule for the engine: its keys, how it can be answered, and which events can affect it.
 * dynamicEnds lists every end a relationship rule reads through dynamicFrom ('from') or dynamicTo ('to'),
 * both when the rule holds both keys, on the subject side or not (D24). otherEndReaches and subjectTriggers give the
 * second step of a relationship rule: the related entity the rule reads, and the relationships of that entity or of
 * the subject it reads.
 *
 * @param rule The rule.
 * @param testerKeys The filter keys having an in-memory STIX tester (from getFullFilterKeyTestersMap).
 * @returns The profile of the rule.
 */
export const buildRuleProfile = (rule: ParsedPirRule, testerKeys: Set<string>): RuleProfile => {
  const keys = [...new Set(extractFilterKeys(rule.filters))];

  const payloadAnswerable = keys.length > 0
    && keys.every((key) => testerKeys.has(key) && !NOT_PAYLOAD_KEYS.includes(key));
  const idsOnly = rule.kind === 'entity'
    && keys.length > 0
    && keys.every((key) => IDS_ONLY_KEYS.includes(key));

  // Every end read by a dynamic key, whatever the subject side: a key on the subject side is looked up on the subject end.
  const dynamicEnds: RuleProfile['dynamicEnds'] = rule.kind === 'relationship'
    ? [
        ...(keys.includes(RELATION_DYNAMIC_FROM_FILTER) ? ['from' as const] : []),
        ...(keys.includes(RELATION_DYNAMIC_TO_FILTER) ? ['to' as const] : []),
      ]
    : [];

  return {
    keys,
    payloadAnswerable,
    idsOnly,
    relationshipTypes: rule.kind === 'relationship'
      ? extractRestrictingRelationshipTypes(rule.filters)
      : [],
    dynamicEnds,
    regardingOfTypes: rule.kind === 'entity'
      ? extractRegardingOfTypes(rule.filters)
      : [],
    otherEndReaches: readOtherEndReaches(rule),
    subjectTriggers: readSubjectTriggers(rule),
  };
};

/**
 * Build the profiles of every rule of a PIR, keyed by ruleProfileKey.
 *
 * @param pir The PIR.
 * @param testerKeys The filter keys having an in-memory STIX tester.
 * @returns The profiles by rule key.
 */
export const buildPirRuleProfiles = (pir: ParsedPir, testerKeys: Set<string>): Map<string, RuleProfile> => {
  const profiles = new Map<string, RuleProfile>();
  pir.pir_criteria.forEach((criterion) => {
    criterion.rules.forEach((rule, ruleIndex) => {
      profiles.set(ruleProfileKey(criterion.id, ruleIndex), buildRuleProfile(rule, testerKeys));
    });
  });

  return profiles;
};

/**
 * Get the profile of a rule, throws if the profiles were not built for this PIR.
 *
 * @param profiles The profiles by rule key.
 * @param criterionId The id of the criterion holding the rule.
 * @param ruleIndex The position of the rule in the criterion.
 * @returns The profile of the rule.
 */
const getRuleProfile = (profiles: Map<string, RuleProfile>, criterionId: string, ruleIndex: number): RuleProfile => {
  const profile = profiles.get(ruleProfileKey(criterionId, ruleIndex));
  if (!profile) {
    throw UnknownError('Missing PIR rule profile', { criterion_id: criterionId, rule_index: ruleIndex });
  }

  return profile;
};

/**
 * List the indexes of the rules of a criterion that are of a given kind.
 *
 * @param criterion The criterion.
 * @param kind The rule kind.
 * @returns The rule indexes.
 */
const ruleIndexesOfKind = (criterion: ParsedPirCriterion, kind: ParsedPirRule['kind']): number[] => {
  return criterion.rules.flatMap((rule, ruleIndex) => (rule.kind === kind ? [ruleIndex] : []));
};

/**
 * Rows "Entity create / update" and "Container ..., candidate among its objects" of spec §2.3.2:
 * the event affects the rules of one kind; if the criterion has some, an AND criterion re-checks
 * all its rules (the candidate may now satisfy the missing part), an OR criterion only those.
 *
 * @param criterion The criterion.
 * @param affectedKind The kind of rule the event is about.
 * @returns The rule indexes to re-check.
 */
const rulesOfAffectedKind = (criterion: ParsedPirCriterion, affectedKind: ParsedPirRule['kind']): number[] => {
  const affected = ruleIndexesOfKind(criterion, affectedKind);
  if (affected.length === 0) {
    return [];
  }

  return criterion.mode === 'and'
    ? criterion.rules.map((_, ruleIndex) => ruleIndex)
    : affected;
};

/**
 * List the relationship rules of a criterion reading, through their dynamic group on the subject side, a relationship
 * of the subject that an element changes (second step, see readSubjectTriggers).
 *
 * @param criterion The criterion.
 * @param profiles The profiles by rule key.
 * @param isFired Tells if a subject trigger of a rule is fired by the element for the candidate.
 * @returns The rule indexes.
 */
const rulesOfSubjectTriggers = (
  criterion: ParsedPirCriterion,
  profiles: Map<string, RuleProfile>,
  isFired: (trigger: SecondStepTrigger) => boolean,
): number[] => {
  return ruleIndexesOfKind(criterion, 'relationship').filter((ruleIndex) => {
    return getRuleProfile(profiles, criterion.id, ruleIndex).subjectTriggers.some(isFired);
  });
};

/**
 * Rows "Relationship or sighting ..., candidate on that rule's side" and "Other relationship events
 * touching the candidate" of spec §2.3.2.
 * - A relationship rule is re-checked when the relationship type is one of its types (or it names none)
 *   and the candidate sits on its subject_side end, or when the relationship is one of the candidate's own
 *   relationships its dynamic group on the subject side reads (a subject trigger with the candidate among the
 *   triggered ends). If one is, an AND criterion also re-checks its entity and container rules.
 * - An entity rule using regardingOf / dynamicRegardingOf on the relationship type is always re-checked.
 *
 * @param criterion The criterion.
 * @param element The relationship or sighting element.
 * @param candidate The candidate.
 * @param candidateSides The ends of the relationship where the candidate sits.
 * @param profiles The profiles by rule key.
 * @returns The rule indexes to re-check.
 */
const rulesOfRelationshipEvent = (
  criterion: ParsedPirCriterion,
  element: BatchElement,
  candidate: Candidate,
  candidateSides: PirSubjectSide[],
  profiles: Map<string, RuleProfile>,
): number[] => {
  const relationshipType = element.relationshipType ?? element.entityType;

  const typeRules = criterion.rules.flatMap((rule, ruleIndex) => {
    if (rule.kind !== 'relationship' || !rule.subject_side || !candidateSides.includes(rule.subject_side)) {
      return [];
    }
    const { relationshipTypes } = getRuleProfile(profiles, criterion.id, ruleIndex);

    return relationshipTypes.length === 0 || isTypeMatching(relationshipType, relationshipTypes)
      ? [ruleIndex]
      : [];
  });
  const subjectTriggerRules = rulesOfSubjectTriggers(criterion, profiles, (trigger) => {
    return triggeredEnds(trigger, element).some((end) => end.id === candidate.id);
  });
  const sideRules = [...typeRules, ...subjectTriggerRules];

  const regardingOfRules = ruleIndexesOfKind(criterion, 'entity').filter((ruleIndex) => {
    const { regardingOfTypes } = getRuleProfile(profiles, criterion.id, ruleIndex);

    return regardingOfTypes.length > 0
      && isTypeMatching(relationshipType, regardingOfTypes);
  });

  const andRules = sideRules.length > 0 && criterion.mode === 'and'
    ? [
        ...ruleIndexesOfKind(criterion, 'entity'),
        ...ruleIndexesOfKind(criterion, 'container'),
      ]
    : [];

  return [...new Set([...sideRules, ...regardingOfRules, ...andRules])].sort((a, b) => a - b);
};

/**
 * Row "Container ..., candidate among its objects" of spec §2.3.2, with the second step: the container rules (see
 * rulesOfAffectedKind), and the relationship rules whose dynamic group on the subject side reads the membership of
 * the container (a subject trigger fired by the container). An AND criterion re-checks all its rules when one of
 * these is.
 *
 * @param criterion The criterion.
 * @param container The container element.
 * @param profiles The profiles by rule key.
 * @returns The rule indexes to re-check.
 */
const rulesOfContainerEvent = (
  criterion: ParsedPirCriterion,
  container: BatchElement,
  profiles: Map<string, RuleProfile>,
): number[] => {
  const subjectTriggerRules = rulesOfSubjectTriggers(criterion, profiles, (trigger) => isContainerTrigger(trigger, container));
  const andRules = subjectTriggerRules.length > 0 && criterion.mode === 'and'
    ? criterion.rules.map((_, ruleIndex) => ruleIndex)
    : [];

  return [...new Set([
    ...rulesOfAffectedKind(criterion, 'container'),
    ...subjectTriggerRules,
    ...andRules,
  ])].sort((a, b) => a - b);
};

/**
 * List the rules a batch element can affect for one candidate, per spec §2.3.2. Only the criteria whose
 * subject_types include the candidate's type (parent types followed) are considered.
 *
 * The candidate is the entity considered, the element is the batch element that made it a candidate:
 * - element is the candidate itself (entity or container event): entity rules, plus every rule of an AND
 *   criterion holding an entity rule; nothing when the element is deleted (its in-pir goes with it);
 * - element is a relationship or sighting: see rulesOfRelationshipEvent. A candidate on the other end of
 *   a relationship rule gets nothing from it (Review Focus 1);
 * - element is a container, candidate among its (added or removed) objects: see rulesOfContainerEvent.
 *
 * The row "Entity create / update, entity on the other end of a relationship rule with dynamicFrom /
 * dynamicTo" (D24) is not handled here: the entity is not the subject of that rule, so this function returns
 * nothing for it. The batch engine expands it (the subject ends of the entity's relationships of the rule's
 * type become candidates, re-checked through their relationship rule).
 *
 * @param element The batch element.
 * @param candidate The candidate.
 * @param pir The PIR.
 * @param profiles The profiles of the PIR rules, keyed by ruleProfileKey.
 * @returns The rules to re-check, in criterion then rule order.
 */
export const rulesToRecheck = (
  element: BatchElement,
  candidate: Candidate,
  pir: ParsedPir,
  profiles: Map<string, RuleProfile>,
): RuleRef[] => {
  const criteria = pir.pir_criteria.filter((criterion) => isTypeMatching(candidate.entityType, criterion.subject_types));

  return criteria.flatMap((criterion) => {
    let ruleIndexes: number[] = [];
    if (element.id === candidate.id) {
      ruleIndexes = element.deleted
        ? []
        : rulesOfAffectedKind(criterion, 'entity');
    } else if (element.kind === 'relationship' || element.kind === 'sighting') {
      const candidateSides: PirSubjectSide[] = [
        ...(element.fromId === candidate.id ? ['from' as const] : []),
        ...(element.toId === candidate.id ? ['to' as const] : []),
      ];
      ruleIndexes = candidateSides.length > 0
        ? rulesOfRelationshipEvent(criterion, element, candidate, candidateSides, profiles)
        : [];
    } else if (element.kind === 'container') {
      ruleIndexes = rulesOfContainerEvent(criterion, element, profiles);
    }

    return ruleIndexes.map((ruleIndex) => ({
      criterionId: criterion.id,
      ruleIndex,
    }));
  });
};

/**
 * List the criteria whose scoring rules a batch element can change for a candidate (US.6). The engine re-checks
 * them only for a candidate already flagged for the criterion, since scoring rules only score matched entities:
 * - element is the candidate itself, not deleted, with changed attributes: the criteria holding a property rule;
 * - element is a relationship, created, updated or deleted, with the candidate on the side of a link or path rule's
 *   direction: the criteria holding a link rule of that relationship type whose other end is one of its targets, or
 *   a path rule of that (first) relationship type whose other end is of its intermediate type.
 * The second hop of a path rule does not touch the candidate: see scoringPathExpansions.
 * Only the criteria whose subject_types include the candidate's type (parent types followed) are considered.
 *
 * @param element The batch element.
 * @param candidate The candidate.
 * @param pir The PIR.
 * @returns The criterion ids, in criterion order.
 */
export const scoringCriteriaToRecheck = (element: BatchElement, candidate: Candidate, pir: ParsedPir): string[] => {
  const criteria = pir.pir_criteria.filter((criterion) => (criterion.scoring_rules ?? []).length > 0
    && isTypeMatching(candidate.entityType, criterion.subject_types));

  return criteria
    .filter((criterion) => criterion.scoring_rules.some(({ condition }) => {
      if (element.id === candidate.id) {
        return condition.kind === 'property' && !element.deleted && element.attributesChanged;
      }
      if (element.kind !== 'relationship' || condition.kind === 'property' || element.relationshipType !== condition.relationship_type) {
        return false;
      }
      const sides: PirSubjectSide[] = condition.direction === 'either' ? ['from', 'to'] : [condition.direction];
      return sides.some((side) => {
        const [candidateEndId, otherEndId, otherEndType] = side === 'from'
          ? [element.fromId, element.toId, element.toType]
          : [element.toId, element.fromId, element.fromType];
        if (candidateEndId !== candidate.id || !otherEndId) {
          return false;
        }
        return condition.kind === 'link'
          ? condition.target_ids.includes(otherEndId)
          : !!otherEndType && isTypeMatching(otherEndType, [condition.intermediate_type]);
      });
    }))
    .map((criterion) => criterion.id);
};
