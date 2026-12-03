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

import { type Filter, type FilterGroup, FilterMode, FilterOperator } from '../../../generated/graphql';
import type { ParsedPirRule, PirSubjectSide } from '../pir-types';
import type { StixRelation, StixSighting } from '../../../types/stix-2-1-sro';
import type { BatchElement, Candidate } from './pir-engine-types';
import { containerMembershipChangedObjectIds } from './pir-engine-batch';
import { isTypeMatching } from './pir-engine-type-matching';
import { extractFiltersFromGroup } from '../../../utils/filtering/filtering-utils';
import { RELATION_OBJECT } from '../../../schema/stixRefRelationship';
import {
  ID_SUBFILTER,
  INSTANCE_DYNAMIC_REGARDING_OF,
  INSTANCE_REGARDING_OF,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_SUBFILTER,
  RELATION_DYNAMIC_TO_FILTER,
  RELATION_TYPE_SUBFILTER,
  TYPE_FILTER,
} from '../../../utils/filtering/filtering-constants';

// A relationship of the other end (or of the subject) that changes the answer. Empty arrays mean "any".
export interface SecondStepTrigger {
  relationshipTypes: string[];
  ids: string[];
}

// How a relationship rule reaches its subjects from a related entity, and what of that entity it reads: the related
// entity is the end of the rule opposite the subject side, read by dynamicFrom ('from') or dynamicTo ('to').
// otherEndTypes are the types the related entity may have, null for any type. triggers are its own relationships
// read by the rule.
export interface OtherEndReach {
  kind: 'relationship-rule';
  end: 'from' | 'to';
  otherEndTypes: string[] | null;
  triggers: SecondStepTrigger[];
}

// Keys reading another element through a dynamic filter group.
const DYNAMIC_KEYS = [
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
  INSTANCE_DYNAMIC_REGARDING_OF,
];

// Keys reading the relationships of an entity.
const RELATIONSHIP_KEYS = [INSTANCE_REGARDING_OF, INSTANCE_DYNAMIC_REGARDING_OF];

// Keys reading an end of a relationship through a dynamic filter group.
const DYNAMIC_END_KEYS = [RELATION_DYNAMIC_FROM_FILTER, RELATION_DYNAMIC_TO_FILTER];

/**
 * Read the entity types a dynamicFrom / dynamicTo filter accepts on its end, from an entity_type filter of its
 * inner filter groups. Null when it may accept any type: negative operator, or an inner group without an
 * entity_type filter at its top level.
 *
 * @param filter The dynamic filter.
 * @returns The accepted types, or null for any type.
 */
export const dynamicFilterEndTypes = (filter: Filter): string[] | null => {
  if (filter.operator && filter.operator !== FilterOperator.Eq) {
    return null;
  }
  const groups = filter.values as FilterGroup[];
  const typesPerGroup = groups.map((group) => {
    // A filter group stored through the API may omit its lists.
    const {
      filters = [],
      filterGroups = [],
    } = group;
    const isAndLike = group.mode === FilterMode.And
      || filters.length + filterGroups.length === 1;
    const typeFilter = filters.find((inner) => inner.key[0] === TYPE_FILTER
      && (!inner.operator || inner.operator === FilterOperator.Eq));

    return isAndLike && typeFilter
      ? typeFilter.values as string[]
      : null;
  });
  // AND of the groups: one restricted group is enough (a superset of the exact answer). OR: every group must be.
  if (filter.mode === FilterMode.And && groups.length > 1) {
    return typesPerGroup.find((types) => types !== null) ?? null;
  }

  return typesPerGroup.some((types) => types === null)
    ? null
    : typesPerGroup.flat() as string[];
};

/**
 * Read the keys of a filter, as an array whatever its stored shape.
 *
 * @param filter The filter.
 * @returns The filter keys.
 */
const filterKeys = (filter: Filter): string[] => {
  return Array.isArray(filter.key)
    ? filter.key
    : [filter.key];
};

/**
 * Read the values of a sub-filter of a composite filter (regardingOf, dynamicRegardingOf).
 *
 * @param filter The composite filter.
 * @param subKey The sub-filter key.
 * @returns The values of the sub-filter, empty when it is absent.
 */
const subFilterValues = (filter: Filter, subKey: string): any[] => {
  return filter.values.find((value) => value.key === subKey)?.values ?? [];
};

/**
 * Read the filter groups a dynamic filter reads its element with: the values of dynamicFrom / dynamicTo, the
 * dynamic sub-filter of dynamicRegardingOf.
 *
 * @param filter The dynamic filter.
 * @returns The inner filter groups.
 */
const dynamicGroups = (filter: Filter): FilterGroup[] => {
  return filterKeys(filter).includes(INSTANCE_DYNAMIC_REGARDING_OF)
    ? subFilterValues(filter, RELATION_DYNAMIC_SUBFILTER) as FilterGroup[]
    : filter.values as FilterGroup[];
};

/**
 * Tell if a filter group holds no filter, in itself or in its nested groups.
 *
 * @param group The filter group.
 * @returns True when the group has no condition.
 */
const isGroupEmpty = (group: FilterGroup): boolean => {
  return (group.filters ?? []).length === 0
    && (group.filterGroups ?? []).every(isGroupEmpty);
};

/**
 * Read the second-step triggers of filter groups: the relationships of the element they read, through their
 * regardingOf and dynamicRegardingOf filters at any AND / OR level. Filters inside a nested dynamic group are not
 * read (a condition two steps away, refused at creation). The operator is ignored: a negated condition
 * changes its answer on the same relationships.
 *
 * @param groups The filter groups of the element.
 * @returns The triggers, without duplicates.
 */
const readGroupsTriggers = (groups: FilterGroup[]): SecondStepTrigger[] => {
  const triggers = groups
    .flatMap((group) => extractFiltersFromGroup(group, RELATIONSHIP_KEYS))
    .map((filter) => ({
      relationshipTypes: subFilterValues(filter, RELATION_TYPE_SUBFILTER) as string[],
      ids: filterKeys(filter).includes(INSTANCE_REGARDING_OF)
        ? subFilterValues(filter, ID_SUBFILTER) as string[]
        : [],
    }));
  const uniqueTriggers = new Map(triggers.map((trigger) => [JSON.stringify(trigger), trigger]));

  return [...uniqueTriggers.values()];
};

/**
 * Read the second-step triggers of dynamic filters.
 *
 * @param filters The dynamic filters.
 * @returns The triggers, without duplicates.
 */
const readFiltersTriggers = (filters: Filter[]): SecondStepTrigger[] => {
  return readGroupsTriggers(filters.flatMap(dynamicGroups));
};

/**
 * Get the dynamic filter key reading an end of a relationship rule.
 *
 * @param end The end.
 * @returns dynamicFrom for 'from', dynamicTo for 'to'.
 */
const dynamicEndKey = (end: PirSubjectSide): string => {
  return end === 'from'
    ? RELATION_DYNAMIC_FROM_FILTER
    : RELATION_DYNAMIC_TO_FILTER;
};

/**
 * Read how a relationship rule reaches its subjects from a related entity: the dynamicFrom / dynamicTo filters on the
 * end opposite subjectSide give one reach, even without relationship condition (triggers empty, the other-end types
 * still read). The subject-side group is read by readSubjectTriggers. An entity or container rule reaches no related
 * entity: the relationships of a dynamicRegardingOf are its first step, and a dynamicRegardingOf with a condition on
 * the related entity is refused at creation (a PIR stored before is evaluated without following that entity).
 *
 * @param rule The rule.
 * @param subjectSide The side of the subject in a relationship rule, the rule's subject_side by default.
 * @returns The reaches of the rule, empty when it reads no related entity.
 */
export const readOtherEndReaches = (
  rule: ParsedPirRule,
  subjectSide: PirSubjectSide | undefined = rule.subject_side,
): OtherEndReach[] => {
  if (rule.kind !== 'relationship' || !subjectSide) {
    return [];
  }
  const end = subjectSide === 'from' ? 'to' : 'from';
  const endFilters = extractFiltersFromGroup(rule.filters, [dynamicEndKey(end)]);
  if (endFilters.length === 0) {
    return [];
  }
  const endTypes = endFilters.map(dynamicFilterEndTypes);

  return [{
    kind: 'relationship-rule',
    end,
    otherEndTypes: endTypes.some((types) => types === null)
      ? null
      : [...new Set(endTypes.flat() as string[])],
    triggers: readFiltersTriggers(endFilters),
  }];
};

/**
 * Read the relationships of the subject that a relationship rule reads through its dynamic group on the subject
 * side (dynamicFrom when the subject is the source, dynamicTo when it is the target).
 *
 * @param rule The rule.
 * @returns The triggers, empty for an entity or container rule.
 */
export const readSubjectTriggers = (rule: ParsedPirRule): SecondStepTrigger[] => {
  if (rule.kind !== 'relationship' || !rule.subject_side) {
    return [];
  }

  return readFiltersTriggers(extractFiltersFromGroup(rule.filters, [dynamicEndKey(rule.subject_side)]));
};

/**
 * Tell if a filter group holds, at any depth (nested groups and dynamic groups included), a filter of a key whose
 * dynamic sub-filter holds a condition on the related entity.
 *
 * @param group The filter group.
 * @param key The filter key: regardingOf or dynamicRegardingOf.
 * @returns True when such a filter is found.
 */
const hasRelatedEntityCondition = (group: FilterGroup, key: string): boolean => {
  const hasCondition = extractFiltersFromGroup(group, [key])
    .some((filter) => !(subFilterValues(filter, RELATION_DYNAMIC_SUBFILTER) as FilterGroup[]).every(isGroupEmpty));

  return hasCondition
    || extractFiltersFromGroup(group, DYNAMIC_KEYS)
      .some((filter) => dynamicGroups(filter).some((dynamicGroup) => hasRelatedEntityCondition(dynamicGroup, key)));
};

/**
 * Tell if a filter group holds, at any depth (nested groups and dynamic groups included), a regardingOf filter
 * carrying a non-empty dynamic sub-value: an API-only shape (the form cannot build it), written as a relationship rule
 * reading the related entity with dynamicFrom / dynamicTo.
 *
 * @param group The filter group.
 * @returns True when such a regardingOf is found.
 */
export const hasRegardingOfWithCondition = (group: FilterGroup): boolean => {
  return hasRelatedEntityCondition(group, INSTANCE_REGARDING_OF);
};

/**
 * Tell if a filter group holds, at any depth (nested groups and dynamic groups included), a dynamicRegardingOf filter
 * whose dynamic group holds a condition on the related entity. The same condition is written as a relationship rule
 * reading the related entity with dynamicFrom / dynamicTo, which the PIR keeps up to date. A dynamicRegardingOf with an
 * empty or missing dynamic group only reads the relationships of its element: it is allowed.
 *
 * The form applies the same rule with hasDynamicRegardingOfWithCondition (opencti-front,
 * src/private/components/pir/pir_form/pir-form-utils.ts): keep the two in step.
 *
 * @param group The filter group.
 * @returns True when such a dynamicRegardingOf is found.
 */
export const hasDynamicRegardingOfWithCondition = (group: FilterGroup): boolean => {
  return hasRelatedEntityCondition(group, INSTANCE_DYNAMIC_REGARDING_OF);
};

/**
 * Find a condition more than one step away from the related entity that the two other refusals of pir-validation.ts
 * leave (see hasRegardingOfWithCondition and hasDynamicRegardingOfWithCondition, checked first): a dynamicFrom /
 * dynamicTo inside the group of a dynamicFrom / dynamicTo, at any AND / OR level of either group. Every other dynamic
 * group holding a condition is a regardingOf or dynamicRegardingOf one, refused by those two.
 *
 * The form applies the same rule with findDeeperPirCondition (opencti-front,
 * src/private/components/pir/pir_form/pir-form-utils.ts): keep the two in step. The refusal of a regardingOf carrying a
 * dynamic condition (see hasRegardingOfWithCondition) has no front mirror: the form cannot build that shape (it puts a
 * dynamic sub-filter on dynamicRegardingOf only).
 *
 * @param rule The rule.
 * @returns The first deeper condition (its key and the key of the dynamic filter holding it), null when none.
 */
export const findDeeperCondition = (rule: ParsedPirRule): { inner: string; outer: string } | null => {
  const outerFilters = extractFiltersFromGroup(rule.filters, DYNAMIC_END_KEYS);
  for (const outerFilter of outerFilters) {
    const [deeperFilter] = dynamicGroups(outerFilter)
      .flatMap((group) => extractFiltersFromGroup(group, DYNAMIC_END_KEYS));
    if (deeperFilter) {
      return {
        inner: filterKeys(deeperFilter).find((key) => DYNAMIC_END_KEYS.includes(key)) as string,
        outer: filterKeys(outerFilter).find((key) => DYNAMIC_END_KEYS.includes(key)) as string,
      };
    }
  }

  return null;
};

// A changed other end, and the batch element that changed it.
export interface ChangedOtherEnd {
  candidate: Candidate;
  element: BatchElement;
}

/**
 * Tell if a trigger reads relationships of a type: any type when it names none.
 *
 * @param trigger The trigger.
 * @param relationshipType The relationship type.
 * @returns True when the trigger reads that type.
 */
const isTriggerType = (trigger: SecondStepTrigger, relationshipType: string): boolean => {
  return trigger.relationshipTypes.length === 0
    || isTypeMatching(relationshipType, trigger.relationshipTypes);
};

/**
 * Tell if an entity is among the ids of a trigger, by internal or standard id.
 *
 * @param trigger The trigger.
 * @param entity The entity.
 * @returns True when the trigger names the entity.
 */
const isTriggerId = (trigger: SecondStepTrigger, entity: Candidate): boolean => {
  return trigger.ids.includes(entity.id)
    || (!!entity.standardId && trigger.ids.includes(entity.standardId));
};

/**
 * Read both ends of a relationship or sighting element, with their standard ids from the payload.
 *
 * @param element The relationship or sighting element.
 * @returns The source and the target, null when an end is unknown.
 */
const relationshipEnds = (element: BatchElement): [Candidate, Candidate] | null => {
  if (!element.fromId || !element.fromType || !element.toId || !element.toType) {
    return null;
  }
  const sighting = element.stix as StixSighting;
  const relation = element.stix as StixRelation;
  const [fromStandardId, toStandardId] = element.kind === 'sighting'
    ? [sighting.sighting_of_ref, sighting.where_sighted_refs?.[0]]
    : [relation.source_ref, relation.target_ref];

  return [
    {
      id: element.fromId,
      entityType: element.fromType,
      standardId: fromStandardId,
    },
    {
      id: element.toId,
      entityType: element.toType,
      standardId: toStandardId,
    },
  ];
};

/**
 * Read the ends of a relationship or sighting element (created, updated or deleted) whose relationships a trigger
 * reads: none when the type does not fit the trigger; both ends when the trigger names no id; otherwise the end
 * opposite each end the trigger names.
 *
 * @param trigger The trigger.
 * @param element The relationship or sighting element.
 * @returns The ends the element changes for the trigger.
 */
export const triggeredEnds = (trigger: SecondStepTrigger, element: BatchElement): Candidate[] => {
  const ends = relationshipEnds(element);
  if (!ends || !isTriggerType(trigger, element.relationshipType ?? element.entityType)) {
    return [];
  }
  const [from, to] = ends;
  if (trigger.ids.length === 0) {
    return [from, to];
  }

  return [
    ...(isTriggerId(trigger, to) ? [from] : []),
    ...(isTriggerId(trigger, from) ? [to] : []),
  ];
};

/**
 * Tell if a trigger reads the membership of a container: it reads the object relationship type (or any type) and
 * names the container (or no id).
 *
 * @param trigger The trigger.
 * @param container The container element.
 * @returns True when the changed objects of the container are changed for the trigger.
 */
export const isContainerTrigger = (trigger: SecondStepTrigger, container: BatchElement): boolean => {
  const containerEnd: Candidate = {
    id: container.id,
    entityType: container.entityType,
    standardId: container.stix.id,
  };

  return isTriggerType(trigger, RELATION_OBJECT)
    && (trigger.ids.length === 0 || isTriggerId(trigger, containerEnd));
};

/**
 * List the changed other ends of a reach in a batch, each with the element that changed it (the first one found):
 * - the ends of the relationship and sighting elements a trigger reads (see triggeredEnds);
 * - the objects whose membership changed in the container elements a trigger reads (see isContainerTrigger and
 *   containerMembershipChangedObjectIds: an attribute-only update of the container changes none), resolved through
 *   containerObjects (objects left unresolved are skipped).
 * Only the ends whose type fits the other-end types of the reach are kept.
 *
 * @param reach The reach.
 * @param elements The batch elements.
 * @param containerObjects The objects of the containers of the batch, by standard id.
 * @returns The changed other ends, by internal id.
 */
export const changedOtherEndSources = (
  reach: OtherEndReach,
  elements: BatchElement[],
  containerObjects: Map<string, Candidate>,
): Map<string, ChangedOtherEnd> => {
  const changed = new Map<string, ChangedOtherEnd>();

  /**
   * Keep a changed end if its type fits the reach and it was not found yet.
   *
   * @param candidate The end.
   * @param element The element that changed it.
   */
  const addEnd = (candidate: Candidate, element: BatchElement) => {
    const fitsType = !reach.otherEndTypes
      || isTypeMatching(candidate.entityType, reach.otherEndTypes);
    if (fitsType && !changed.has(candidate.id)) {
      changed.set(candidate.id, {
        candidate,
        element,
      });
    }
  };

  elements.forEach((element) => {
    reach.triggers.forEach((trigger) => {
      if (element.kind === 'relationship' || element.kind === 'sighting') {
        triggeredEnds(trigger, element).forEach((end) => addEnd(end, element));
      } else if (element.kind === 'container' && isContainerTrigger(trigger, element)) {
        containerMembershipChangedObjectIds(element)
          .map((standardId) => containerObjects.get(standardId))
          .filter((object): object is Candidate => !!object && object.id !== element.id)
          .forEach((object) => addEnd(object, element));
      }
    });
  });

  return changed;
};

/**
 * List the changed other ends of a reach in a batch (see changedOtherEndSources).
 *
 * @param reach The reach.
 * @param elements The batch elements.
 * @param containerObjects The objects of the containers of the batch, by standard id.
 * @returns The changed other ends, without duplicates.
 */
export const changedOtherEnds = (
  reach: OtherEndReach,
  elements: BatchElement[],
  containerObjects: Map<string, Candidate>,
): Candidate[] => {
  return [...changedOtherEndSources(reach, elements, containerObjects).values()].map(({ candidate }) => candidate);
};
