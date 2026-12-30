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
import type { StixRelation, StixSighting } from '../../../types/stix-2-1-sro';
import type { BasicStoreEntity, BasicStoreObject, BasicStoreRelation } from '../../../types/store';
import { STIX_EXT_OCTI } from '../../../types/stix-2-1-extensions';
import { type Filter, type FilterGroup, FilterMode, FilterOperator } from '../../../generated/graphql';
import type { ParsedPir, ParsedPirCriterion, ParsedPirRule, PirRelationshipSide } from '../pir-types';
import type { BatchElement, Candidate, RuleProfile } from './pir-engine-types';
import { countElastic, type PirEngineMetrics } from './pir-engine-metrics';
import { hasTextOperator } from './pir-engine-rules';
import { isTypeMatching } from './pir-engine-type-matching';
import { listObjectRefs } from './pir-engine-batch';
import { PIR_MANAGER_USER, SYSTEM_USER } from '../../../utils/access';
import { isStixMatchFilterGroup } from '../../../utils/filtering/filtering-stix/stix-filtering';
import { getFullFilterKeyTestersMap, testEntityType, testIds } from '../../../utils/filtering/filtering-stix/stix-testers';
import { testFilterGroup } from '../../../utils/filtering/boolean-logic-engine';
import { extractFilterGroupValues, isFilterGroupNotEmpty } from '../../../utils/filtering/filtering-utils';
import { RESOLUTION_FILTERS, STIX_RESOLUTION_MAP_PATHS } from '../../../utils/filtering/filtering-resolution';
import { pushAll } from '../../../utils/arrayUtil';
import {
  IDS_FILTER,
  INSTANCE_DYNAMIC_REGARDING_OF,
  INSTANCE_REGARDING_OF,
  OBJECT_CONTAINS_FILTER,
  RELATION_DYNAMIC_FROM_FILTER,
  RELATION_DYNAMIC_TO_FILTER,
  RELATION_FROM_FILTER,
  RELATION_TO_FILTER,
  TYPE_FILTER,
} from '../../../utils/filtering/filtering-constants';
import { fullEntitiesList, fullRelationsList, internalFindByIds } from '../../../database/middleware-loader';
import { elTimed } from '../../../database/engine';
import { getEntitiesMapFromCache } from '../../../database/cache';
import { ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_CORE_RELATIONSHIP, ENTITY_TYPE_CONTAINER } from '../../../schema/general';
import { ENTITY_TYPE_RESOLVED_FILTERS } from '../../../schema/stixDomainObject';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../schema/stixSightingRelationship';
import { RELATION_CREATED_BY, RELATION_OBJECT } from '../../../schema/stixRefRelationship';
import { UnknownError } from '../../../config/errors';

// What satisfied a rule for an entity to flag: the entity to flag itself (entity rule), or a relationship, sighting or
// container.
export interface Evidence {
  // Internal id of the element.
  elementId: string;
  // Internal id of the author of the relationship or container.
  authorId?: string | null;
  // Last update (ISO date) of the relationship, sighting or container, when read from Elasticsearch. Absent on the
  // entity to flag itself (entity rule) and on evidence taken from a payload.
  updatedAt?: string;
}

// Candidate id → evidence. A candidate absent from the map does not satisfy the rule.
export type RuleResult = Map<string, Evidence[]>;

// Ids sent in one Elasticsearch query.
export const PIR_ENGINE_IDS_CHUNK = 1000;

// A value no element has: a filter on it matches nothing, its negation matches everything.
const NO_MATCH_VALUE = '<pir-engine-no-match>';

// Keys reading the entity at one end of a relationship.
const DYNAMIC_END_KEYS = [RELATION_DYNAMIC_FROM_FILTER, RELATION_DYNAMIC_TO_FILTER];
const REGARDING_OF_KEYS = [INSTANCE_REGARDING_OF, INSTANCE_DYNAMIC_REGARDING_OF];

// Filter keys whose values are ids the payload check resolves through the resolved-filters cache.
const CACHE_RESOLVED_KEYS = RESOLUTION_FILTERS.filter((key) => key in STIX_RESOLUTION_MAP_PATHS);

/**
 * Tell if every value the payload check resolves through the resolved-filters cache (fromId, toId, objects, labels,
 * markings, author... outside dynamic filters) is in that cache. A missing one, for instance while the cache is not
 * refreshed yet after the creation of a PIR, would be compared as an internal id with STIX values: a false "no".
 *
 * @param filterGroups The filter groups to check.
 * @param resolvedFilters The resolved-filters cache.
 * @returns True if a payload can be tested on these filters.
 */
export const areFilterValuesResolved = (
  filterGroups: FilterGroup[],
  resolvedFilters: ReadonlyMap<string, StixObject>,
): boolean => {
  return filterGroups
    .flatMap((group) => extractFilterGroupValues(group, CACHE_RESOLVED_KEYS))
    .every((value) => resolvedFilters.has(value));
};

// Relationship rules read STIX core relationships and sightings: the rule's entity_type filter narrows them.
export const RELATIONSHIP_QUERY_TYPES = [ABSTRACT_STIX_CORE_RELATIONSHIP, STIX_SIGHTING_RELATIONSHIP];

// False-positive sightings are never evidence. The field does not exist on other relationships.
const NOT_NEGATIVE_FILTERS: FilterGroup = {
  mode: FilterMode.And,
  filters: [{
    key: ['x_opencti_negative'],
    values: ['true'],
    operator: FilterOperator.NotEq,
    mode: FilterMode.Or,
  }],
  filterGroups: [],
};

// A relationship or sighting, read from its payload or from Elasticsearch.
interface RelationshipRecord {
  id: string;
  fromId: string;
  toId: string;
  authorId: string | null;
  // Last update (ISO date), absent for a record built from a payload.
  updatedAt?: string;
}

// A dynamicFrom / dynamicTo filter of a relationship rule: a condition on the entity at one end of the relationship.
interface DynamicFilter {
  filter: Filter;
  // The end the filter reads: 'from' for dynamicFrom, 'to' for dynamicTo.
  end: PirRelationshipSide;
  // True when the filter is reached from the root through AND groups only (or groups with a single member):
  // the rule is then the filter AND the rest, and can be checked by intersecting the lookup.
  conjunctive: boolean;
}

// What the lookups of a dynamic filter already did in this evaluation: the end ids looked up, and those found.
// Shared by the payload check and the Elasticsearch path, so that no end id is looked up twice.
interface DynamicLookup {
  checked: Set<string>;
  found: Set<string>;
}

type DynamicLookups = Map<Filter, DynamicLookup>;

// Options of evaluateRule, set by the caller.
export interface EvaluateRuleOptions {
  // Candidate ids whose relationship or container rule is decided "not satisfied" when the payload check fails,
  // without querying Elasticsearch. See evaluateRule for when a caller may put a candidate here.
  payloadDecidesNo?: ReadonlySet<string>;
}

/**
 * AND some filter groups together, ignoring the missing and empty ones.
 *
 * @param groups The filter groups.
 * @returns A filter group, empty when no group is given.
 */
const andFilterGroups = (...groups: Array<FilterGroup | null | undefined>): FilterGroup => ({
  mode: FilterMode.And,
  filters: [],
  filterGroups: groups.filter((group): group is FilterGroup => !!group && !!isFilterGroupNotEmpty(group)),
});

/**
 * Build a filter group holding one filter.
 *
 * @param key The filter key.
 * @param values The filter values.
 * @returns A filter group.
 */
const singleFilterGroup = (key: string, values: string[]): FilterGroup => ({
  mode: FilterMode.And,
  filters: [{
    key: [key],
    values,
    operator: FilterOperator.Eq,
    mode: FilterMode.Or,
  }],
  filterGroups: [],
});

/**
 * Tell if a filter is a dynamicFrom / dynamicTo filter.
 *
 * @param filter The filter.
 * @returns True for a dynamic filter.
 */
const isDynamicFilter = (filter: Filter) => DYNAMIC_END_KEYS.includes(filter.key[0]);

/**
 * List the dynamicFrom / dynamicTo filters of a filter group, nested groups included.
 *
 * @param group The filter group.
 * @param conjunctive Whether the group itself is reached through AND groups only.
 * @returns The dynamic filters.
 */
const listDynamicFilters = (group: FilterGroup, conjunctive = true): DynamicFilter[] => {
  const isAndLike = group.mode === FilterMode.And
    || group.filters.length + group.filterGroups.length === 1;
  const membersConjunctive = conjunctive && isAndLike;

  return [
    ...group.filters
      .filter(isDynamicFilter)
      .map((filter) => ({
        filter,
        end: filter.key[0] === RELATION_DYNAMIC_FROM_FILTER ? 'from' as const : 'to' as const,
        conjunctive: membersConjunctive,
      })),
    ...group.filterGroups.flatMap((child) => listDynamicFilters(child, membersConjunctive)),
  ];
};

/**
 * Replace every dynamic filter of a filter group by "true": the result keeps every element the group keeps,
 * and more. In an AND group the filter is dropped, an OR group holding it becomes true.
 *
 * @param group The filter group.
 * @returns The relaxed filter group, or null if it is always true.
 */
const relaxDynamicFilters = (group: FilterGroup): FilterGroup | null => {
  const children = group.filterGroups.map(relaxDynamicFilters);
  const hasTrueMember = group.filters.some(isDynamicFilter)
    || children.some((child) => child === null);
  if (group.mode === FilterMode.Or && hasTrueMember) {
    return null;
  }

  const filters = group.filters.filter((filter) => !isDynamicFilter(filter));
  const filterGroups = children.filter((child): child is FilterGroup => child !== null);
  if (filters.length === 0 && filterGroups.length === 0) {
    return null;
  }

  return {
    ...group,
    filters,
    filterGroups,
  };
};

/**
 * Replace every dynamic filter of a filter group, nested groups included.
 *
 * @param group The filter group.
 * @param replace Gives the filter replacing a dynamic filter.
 * @returns The filter group with the dynamic filters replaced.
 */
const replaceDynamicFilters = (group: FilterGroup, replace: (filter: Filter) => Filter): FilterGroup => ({
  ...group,
  filters: group.filters.map((filter) => (isDynamicFilter(filter) ? replace(filter) : filter)),
  filterGroups: group.filterGroups.map((child) => replaceDynamicFilters(child, replace)),
});

/**
 * Build the filter group a payload is matched with in memory for a relationship rule once its dynamic filters are
 * looked up (see gateRelationshipPayloads): every dynamicFrom / dynamicTo filter replaced by a filter on the entity
 * type. It holds every filter of the rule that stix matching reads, the relaxed check included, so stix matching
 * must accept it.
 *
 * @param filters The filters of the rule.
 * @returns The filter group matched in memory.
 */
export const payloadMatchedFilters = (filters: FilterGroup): FilterGroup => {
  return replaceDynamicFilters(filters, (filter) => ({
    key: [TYPE_FILTER],
    values: [NO_MATCH_VALUE],
    operator: filter.operator ?? FilterOperator.Eq,
    mode: FilterMode.Or,
  }));
};

/**
 * Tell if an end id passes a dynamic filter, given the ids its lookup found.
 *
 * @param filter The dynamic filter.
 * @param found The ids found by its lookup.
 * @param endId The id of the end the filter reads.
 * @returns True if the end passes the filter.
 */
const passesDynamicFilter = (filter: Filter, found: Set<string>, endId: string) => {
  return filter.operator === FilterOperator.NotEq
    ? !found.has(endId)
    : found.has(endId);
};

/**
 * Read the end of a relationship.
 *
 * @param relationship The relationship.
 * @param end The end.
 * @returns The internal id of that end.
 */
const endIdOf = (relationship: RelationshipRecord, end: PirRelationshipSide) => {
  return end === 'from'
    ? relationship.fromId
    : relationship.toId;
};

/**
 * Look up the ends read by each dynamic filter, one query per filter and chunk of end ids, with the filter's
 * inner filter group (its values, combined with the filter mode). The lookup is bounded by the relationships of
 * the batch, so it has no 5,000 cap. End ids already looked up in this evaluation are not looked up again.
 *
 * @param context To call internal stuff.
 * @param dynamicFilters The dynamic filters of the rule.
 * @param relationships The relationships to check.
 * @param lookups The lookups already done in this evaluation, completed in place.
 * @param metrics The metrics of the batch.
 */
const lookupDynamicFilters = async (
  context: AuthContext,
  dynamicFilters: DynamicFilter[],
  relationships: RelationshipRecord[],
  lookups: DynamicLookups,
  metrics: PirEngineMetrics,
) => {
  for (const {
    filter,
    end,
  } of dynamicFilters) {
    const lookup = lookups.get(filter) ?? {
      checked: new Set<string>(),
      found: new Set<string>(),
    };
    lookups.set(filter, lookup);
    const innerFilters: FilterGroup = filter.values.length === 1
      ? filter.values[0]
      : {
          mode: filter.mode ?? FilterMode.Or,
          filters: [],
          filterGroups: filter.values,
        };
    const endIds = [...new Set(relationships.map((relationship) => endIdOf(relationship, end)))]
      .filter((endId) => !lookup.checked.has(endId));
    endIds.forEach((endId) => lookup.checked.add(endId));
    for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, endIds)) {
      const entities = await elTimed(
        () => fullEntitiesList<BasicStoreEntity>(
          context,
          PIR_MANAGER_USER,
          [ABSTRACT_STIX_CORE_OBJECT],
          {
            ids: idsChunk,
            filters: innerFilters,
            baseData: true,
          },
        ),
        countElastic(metrics),
      );
      entities.forEach((entity) => lookup.found.add(entity.internal_id));
    }
  }
};

/**
 * Add evidence to a rule result. An element found twice is kept twice: toExplanation removes the duplicates, once for
 * all the rules of the criterion.
 *
 * @param result The rule result.
 * @param candidateId The candidate the evidence is about.
 * @param evidence The evidence.
 */
const addEvidence = (result: RuleResult, candidateId: string, evidence: Evidence) => {
  const current = result.get(candidateId);
  if (current) {
    current.push(evidence);
  } else {
    result.set(candidateId, [evidence]);
  }
};

/**
 * Map the internal ids of the batch elements and relationship ends to their STIX standard ids, from the payloads.
 *
 * @param elements The batch elements.
 * @returns The standard id by internal id.
 */
const standardIdsFromBatch = (elements: BatchElement[]): Map<string, string> => {
  const standardIds = new Map<string, string>();
  elements.forEach((element) => {
    if (element.kind === 'relationship') {
      const stix = element.stix as StixRelation;
      if (element.fromId && stix.source_ref) standardIds.set(element.fromId, stix.source_ref);
      if (element.toId && stix.target_ref) standardIds.set(element.toId, stix.target_ref);
    } else if (element.kind === 'sighting') {
      const stix = element.stix as StixSighting;
      if (element.fromId && stix.sighting_of_ref) standardIds.set(element.fromId, stix.sighting_of_ref);
      if (element.toId && stix.where_sighted_refs?.[0]) standardIds.set(element.toId, stix.where_sighted_refs[0]);
    } else {
      standardIds.set(element.id, element.stix.id);
    }
  });

  return standardIds;
};

/**
 * Read the author of a payload, as an internal id.
 *
 * @param stix The payload.
 * @returns The internal id of its author, or null.
 */
const authorOfPayload = (stix: StixObject): string | null => {
  const extension = stix.extensions[STIX_EXT_OCTI] as { created_by_ref_id?: string };

  return extension.created_by_ref_id ?? null;
};

/**
 * Turn the updated_at of a stored element into an ISO date. The store types say Date, Elasticsearch returns an ISO
 * string: both are converted.
 *
 * @param updatedAt The updated_at of the element.
 * @returns The ISO date, undefined when the element has none.
 */
const toIsoDate = (updatedAt: Date | string | undefined | null): string | undefined => {
  return updatedAt
    ? new Date(updatedAt).toISOString()
    : undefined;
};

/**
 * Turn a relationship read from Elasticsearch into a record. Its author is there even though list queries leave
 * out the rel_* fields by default (withoutRels): created-by is always fetched as a docvalue field (REL_DEFAULT_FETCH).
 *
 * @param relationship The relationship.
 * @returns The record.
 */
const toRelationshipRecord = (relationship: BasicStoreRelation): RelationshipRecord => ({
  id: relationship.internal_id,
  fromId: relationship.fromId,
  toId: relationship.toId,
  authorId: relationship[RELATION_CREATED_BY] ?? null,
  updatedAt: toIsoDate(relationship.updated_at),
});

/**
 * Turn a relationship or sighting element into a record.
 *
 * @param element The element.
 * @returns The record.
 */
const elementToRelationshipRecord = (element: BatchElement): RelationshipRecord => ({
  id: element.id,
  fromId: element.fromId ?? '',
  toId: element.toId ?? '',
  authorId: authorOfPayload(element.stix),
});

/**
 * Entity rule answered from the candidate alone: its ids and entity_type filters are tested on the
 * candidate's ids and type. ids values are compared with the internal id, and with the standard id when the
 * batch holds it.
 *
 * @param rule The rule.
 * @param entitiesToFlag The candidates whose type fits the criterion.
 * @param elements The batch elements.
 * @returns The rule result.
 */
const evaluateFromCandidate = (rule: ParsedPirRule, entitiesToFlag: Candidate[], elements: BatchElement[]): RuleResult => {
  const standardIds = standardIdsFromBatch(elements);
  const testers = {
    [IDS_FILTER]: testIds,
    [TYPE_FILTER]: testEntityType,
  };
  const result: RuleResult = new Map();
  entitiesToFlag.forEach((entityToFlag) => {
    const candidateStix = {
      id: standardIds.get(entityToFlag.id) ?? entityToFlag.standardId ?? entityToFlag.id,
      extensions: {
        [STIX_EXT_OCTI]: {
          id: entityToFlag.id,
          type: entityToFlag.entityType,
        },
      },
    };
    if (testFilterGroup(candidateStix, rule.filters, testers)) {
      addEvidence(result, entityToFlag.id, { elementId: entityToFlag.id });
    }
  });

  return result;
};

/**
 * Entity rule: answered from the candidate alone for an ids-only rule, from the own payload of the entity to flag when
 * the batch holds it (exact, its last event is its latest state) and the values of the rule are resolved (see
 * areFilterValuesResolved), from Elasticsearch otherwise.
 *
 * @param context To call internal stuff.
 * @param criterion The criterion.
 * @param rule The rule.
 * @param profile The profile of the rule.
 * @param entitiesToFlag The candidates whose type fits the criterion.
 * @param elements The batch elements.
 * @param metrics The metrics of the batch.
 * @returns The rule result.
 */
const evaluateEntityRule = async (
  context: AuthContext,
  criterion: ParsedPirCriterion,
  rule: ParsedPirRule,
  profile: RuleProfile,
  entitiesToFlag: Candidate[],
  elements: BatchElement[],
  metrics: PirEngineMetrics,
): Promise<RuleResult> => {
  if (profile.idsOnly) {
    return evaluateFromCandidate(rule, entitiesToFlag, elements);
  }

  const result: RuleResult = new Map();
  let remaining = entitiesToFlag;
  const canReadPayload = profile.payloadAnswerable && areFilterValuesResolved(
    [rule.filters],
    await getEntitiesMapFromCache<StixObject>(context, SYSTEM_USER, ENTITY_TYPE_RESOLVED_FILTERS),
  );
  if (canReadPayload) {
    const ownElements = new Map(elements
      .filter((element) => (element.kind === 'entity' || element.kind === 'container') && !element.deleted)
      .map((element) => [element.id, element]));
    const fromPayload = entitiesToFlag.filter((entityToFlag) => ownElements.has(entityToFlag.id));
    for (const entityToFlag of fromPayload) {
      const element = ownElements.get(entityToFlag.id) as BatchElement;
      if (await isStixMatchFilterGroup(context, PIR_MANAGER_USER, element.stix, rule.filters)) {
        addEvidence(result, entityToFlag.id, { elementId: entityToFlag.id });
      }
    }
    remaining = entitiesToFlag.filter((entityToFlag) => !ownElements.has(entityToFlag.id));
  }

  if (remaining.length > 0) {
    for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, remaining.map((entityToFlag) => entityToFlag.id))) {
      const entities = await elTimed(
        () => fullEntitiesList<BasicStoreEntity>(
          context,
          PIR_MANAGER_USER,
          criterion.entity_types_to_flag,
          {
            ids: idsChunk,
            filters: rule.filters,
            baseData: true,
          },
        ),
        countElastic(metrics),
      );
      entities.forEach((entity) => addEvidence(result, entity.internal_id, { elementId: entity.internal_id }));
    }
  }

  return result;
};

/**
 * Tell if a relationship rule can be answered from the payload once its dynamic filters are left aside: every
 * other key has an in-memory tester, none reads other elements and no condition is a text operator.
 *
 * @param context To call internal stuff.
 * @param profile The profile of the rule.
 * @returns True if the payload can answer the rule (with a lookup for its dynamic filters).
 */
export const isRelationshipPayloadAnswerable = async (context: AuthContext, profile: RuleProfile) => {
  if (profile.hasTextOperator) {
    return false;
  }
  if (profile.dynamicEnds.length === 0) {
    return profile.payloadAnswerable;
  }
  const testerKeys = Object.keys(await getFullFilterKeyTestersMap(context, PIR_MANAGER_USER));

  return profile.keys.every((key) => DYNAMIC_END_KEYS.includes(key)
    || (testerKeys.includes(key) && !REGARDING_OF_KEYS.includes(key)));
};

/**
 * Relationship rule, payload gate: test the relationships of the batch whose relationship_side end is an entity to
 * flag. Without dynamic filter, the rule (AND pir_filters) is tested on each payload. With dynamic filters, the rule
 * without them is tested first, the ends of the survivors are looked up, then the whole rule is tested with each
 * dynamic filter replaced by a filter known to be true or false for that payload (entity_type equal to its own type, or
 * to a value no element has). The gate only tells which entities to flag a payload satisfies: a payload that does not
 * satisfy the rule (or a deleted relationship) says nothing about the other relationships of the entity to flag, and
 * one that satisfies it does not list them either, so it never gives complete evidence.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param rule The rule.
 * @param relationshipSide The relationship side of the rule.
 * @param dynamicFilters The dynamic filters of the rule.
 * @param entitiesToFlag The candidates whose type fits the criterion.
 * @param elements The batch elements.
 * @param lookups The lookups of the dynamic filter ends in this evaluation, shared with the Elasticsearch path.
 * @param metrics The metrics of the batch.
 * @returns The ids of the entities to flag a payload of the batch satisfies.
 */
const gateRelationshipPayloads = async (
  context: AuthContext,
  pir: ParsedPir,
  rule: ParsedPirRule,
  relationshipSide: PirRelationshipSide,
  dynamicFilters: DynamicFilter[],
  entitiesToFlag: Candidate[],
  elements: BatchElement[],
  lookups: DynamicLookups,
  metrics: PirEngineMetrics,
): Promise<Set<string>> => {
  const entityToFlagIds = new Set(entitiesToFlag.map((entityToFlag) => entityToFlag.id));
  const payloads = elements.filter((element) => (element.kind === 'relationship' || element.kind === 'sighting')
    && !element.deleted
    && entityToFlagIds.has(endIdOf(elementToRelationshipRecord(element), relationshipSide)));

  const relaxedFilters = andFilterGroups(relaxDynamicFilters(rule.filters), pir.pir_filters);
  const survivors: BatchElement[] = [];
  for (const payload of payloads) {
    if (await isStixMatchFilterGroup(context, PIR_MANAGER_USER, payload.stix, relaxedFilters)) {
      survivors.push(payload);
    }
  }

  let matched = survivors;
  if (dynamicFilters.length > 0 && survivors.length > 0) {
    await lookupDynamicFilters(context, dynamicFilters, survivors.map(elementToRelationshipRecord), lookups, metrics);
    matched = [];
    for (const survivor of survivors) {
      const record = elementToRelationshipRecord(survivor);
      const resolvedFilters = replaceDynamicFilters(rule.filters, (filter) => {
        const { end } = dynamicFilters.find((dynamic) => dynamic.filter === filter) as DynamicFilter;
        const { found } = lookups.get(filter) as DynamicLookup;

        return {
          key: [TYPE_FILTER],
          values: [found.has(endIdOf(record, end)) ? survivor.entityType : NO_MATCH_VALUE],
          operator: filter.operator ?? FilterOperator.Eq,
          mode: FilterMode.Or,
        };
      });
      if (await isStixMatchFilterGroup(context, PIR_MANAGER_USER, survivor.stix, andFilterGroups(resolvedFilters, pir.pir_filters))) {
        matched.push(survivor);
      }
    }
  }

  const passed = new Set(matched.map((element) => endIdOf(elementToRelationshipRecord(element), relationshipSide)));

  return passed;
};

/**
 * Relationship rule, Elasticsearch path: list the relationships whose relationship_side end is an entity to flag, typed
 * as one of the entity types to flag, matching the rule (dynamic filters left aside), pir_filters and not negative.
 * With dynamic filters, the ends of those relationships are looked up, then the relationships are kept when their ends
 * pass the filters: in memory when every dynamic filter is AND-ed with the rest, otherwise by querying the
 * relationships again with each dynamic filter replaced by fromId / toId in the lookup result.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param criterion The criterion.
 * @param rule The rule.
 * @param relationshipSide The relationship side of the rule.
 * @param dynamicFilters The dynamic filters of the rule.
 * @param entitiesToFlag The candidates to query.
 * @param lookups The lookups of the dynamic filter ends in this evaluation, shared with the payload check.
 * @param metrics The metrics of the batch.
 * @returns The relationships satisfying the rule.
 */
const listMatchingRelationships = async (
  context: AuthContext,
  pir: ParsedPir,
  criterion: ParsedPirCriterion,
  rule: ParsedPirRule,
  relationshipSide: PirRelationshipSide,
  dynamicFilters: DynamicFilter[],
  entitiesToFlag: Candidate[],
  lookups: DynamicLookups,
  metrics: PirEngineMetrics,
): Promise<RelationshipRecord[]> => {
  const relaxedFilters = andFilterGroups(relaxDynamicFilters(rule.filters), pir.pir_filters, NOT_NEGATIVE_FILTERS);
  const relationships: RelationshipRecord[] = [];
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, entitiesToFlag.map((entityToFlag) => entityToFlag.id))) {
    const sideArgs = relationshipSide === 'from'
      ? { fromId: idsChunk, fromTypes: criterion.entity_types_to_flag }
      : { toId: idsChunk, toTypes: criterion.entity_types_to_flag };
    const found = await elTimed(
      () => fullRelationsList<BasicStoreRelation>(
        context,
        PIR_MANAGER_USER,
        RELATIONSHIP_QUERY_TYPES,
        {
          ...sideArgs,
          filters: relaxedFilters,
        },
      ),
      countElastic(metrics),
    );
    pushAll(relationships, found.map(toRelationshipRecord));
  }
  if (dynamicFilters.length === 0 || relationships.length === 0) {
    return relationships;
  }

  await lookupDynamicFilters(context, dynamicFilters, relationships, lookups, metrics);
  if (dynamicFilters.every(({ conjunctive }) => conjunctive)) {
    return relationships.filter((relationship) => dynamicFilters.every(({ filter, end }) => {
      return passesDynamicFilter(filter, (lookups.get(filter) as DynamicLookup).found, endIdOf(relationship, end));
    }));
  }

  const resolvedFilters = replaceDynamicFilters(rule.filters, (filter) => {
    const found = [...(lookups.get(filter) as DynamicLookup).found];

    return {
      key: [filter.key[0] === RELATION_DYNAMIC_FROM_FILTER ? RELATION_FROM_FILTER : RELATION_TO_FILTER],
      values: found.length > 0 ? found : [NO_MATCH_VALUE],
      operator: filter.operator ?? FilterOperator.Eq,
      mode: FilterMode.Or,
    };
  });
  const matched: RelationshipRecord[] = [];
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, relationships.map((relationship) => relationship.id))) {
    const found = await elTimed(
      () => fullRelationsList<BasicStoreRelation>(
        context,
        PIR_MANAGER_USER,
        RELATIONSHIP_QUERY_TYPES,
        {
          filters: andFilterGroups(singleFilterGroup(IDS_FILTER, idsChunk), resolvedFilters, pir.pir_filters, NOT_NEGATIVE_FILTERS),
        },
      ),
      countElastic(metrics),
    );
    pushAll(matched, found.map(toRelationshipRecord));
  }

  return matched;
};

/**
 * After a payload check, keep the entities to flag Elasticsearch must answer: those the check passed (for their
 * complete evidence) and those it does not decide. An entity to flag in payloadDecidesNo that the check did not pass is
 * decided "not satisfied".
 *
 * @param entitiesToFlag The entities to flag.
 * @param passed The ids of the entities to flag the payload check passed.
 * @param payloadDecidesNo The entities to flag a failed payload check decides.
 * @returns The entities to flag to query.
 */
const entitiesToQuery = (entitiesToFlag: Candidate[], passed: Set<string>, payloadDecidesNo: ReadonlySet<string>) => {
  return entitiesToFlag.filter((entityToFlag) => passed.has(entityToFlag.id) || !payloadDecidesNo.has(entityToFlag.id));
};

/**
 * Relationship rule: an entity to flag satisfies it when one of its relationships has the entity to flag on
 * relationship_side and matches the rule. An entity to flag on the other end of a relationship gets nothing from it.
 * The payloads of the batch are a gate only (gateRelationshipPayloads). The explanation of a criterion is replaced as a
 * whole on each check, so the evidence must list every matching relationship of the entity to flag, older ones
 * included: the entities to flag the gate passes are sent to Elasticsearch to collect them, together with the entities
 * to flag it could not answer, in one query per chunk. An entity to flag in payloadDecidesNo that the gate does not
 * pass is not satisfied, without query.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param criterion The criterion.
 * @param rule The rule.
 * @param profile The profile of the rule.
 * @param entitiesToFlag The candidates whose type fits the criterion.
 * @param elements The batch elements.
 * @param metrics The metrics of the batch.
 * @param payloadDecidesNo The entities to flag a failed payload check decides (see evaluateRule).
 * @returns The rule result.
 */
const evaluateRelationshipRule = async (
  context: AuthContext,
  pir: ParsedPir,
  criterion: ParsedPirCriterion,
  rule: ParsedPirRule,
  profile: RuleProfile,
  entitiesToFlag: Candidate[],
  elements: BatchElement[],
  metrics: PirEngineMetrics,
  payloadDecidesNo: ReadonlySet<string>,
): Promise<RuleResult> => {
  const relationshipSide = rule.relationship_side;
  if (!relationshipSide) {
    throw UnknownError('PIR relationship rule without relationship_side', { criterion_id: criterion.id });
  }
  const dynamicFilters = listDynamicFilters(rule.filters);

  const lookups: DynamicLookups = new Map();
  let toQuery = entitiesToFlag;
  // A text operator in pir_filters is tested on the payload too: it is never answered from a payload.
  if (!hasTextOperator(pir.pir_filters) && await isRelationshipPayloadAnswerable(context, profile)) {
    const passed = await gateRelationshipPayloads(context, pir, rule, relationshipSide, dynamicFilters, entitiesToFlag, elements, lookups, metrics);
    toQuery = entitiesToQuery(entitiesToFlag, passed, payloadDecidesNo);
  }

  const result: RuleResult = new Map();
  if (toQuery.length === 0) {
    return result;
  }
  const relationships = await listMatchingRelationships(context, pir, criterion, rule, relationshipSide, dynamicFilters, toQuery, lookups, metrics);
  relationships.forEach((relationship) => {
    addEvidence(result, endIdOf(relationship, relationshipSide), {
      elementId: relationship.id,
      authorId: relationship.authorId,
      updatedAt: relationship.updatedAt,
    });
  });

  return result;
};

/**
 * Find the STIX standard ids of the entities to flag: from the payloads of the batch or the candidates themselves, then
 * from Elasticsearch for the others.
 *
 * @param context To call internal stuff.
 * @param entitiesToFlag The entities to flag.
 * @param elements The batch elements.
 * @param metrics The metrics of the batch.
 * @returns The standard id by internal id.
 */
const resolveStandardIds = async (
  context: AuthContext,
  entitiesToFlag: Candidate[],
  elements: BatchElement[],
  metrics: PirEngineMetrics,
): Promise<Map<string, string>> => {
  const standardIds = standardIdsFromBatch(elements);
  entitiesToFlag
    .filter((entityToFlag) => entityToFlag.standardId && !standardIds.has(entityToFlag.id))
    .forEach((entityToFlag) => standardIds.set(entityToFlag.id, entityToFlag.standardId as string));
  const missing = entitiesToFlag.filter((entityToFlag) => !standardIds.has(entityToFlag.id)).map((entityToFlag) => entityToFlag.id);
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, missing)) {
    const found = await elTimed(
      () => internalFindByIds<BasicStoreObject>(
        context,
        PIR_MANAGER_USER,
        idsChunk,
        { baseData: true },
      ),
      countElastic(metrics),
    ) as BasicStoreObject[];
    found.forEach((element) => standardIds.set(element.internal_id, element.standard_id));
  }

  return standardIds;
};

/**
 * Container rule: an entity to flag satisfies it when a container holding it (inferred references included) matches the
 * rule and pir_filters. The containers of the batch are a gate only: those matching are attributed to the entities to
 * flag among their objects. The explanation is replaced as a whole on each check, so every entity to flag, passed by
 * the gate or not, is sent to Elasticsearch to collect all its containers, older ones included, in one query per chunk.
 * An entity to flag in payloadDecidesNo that the gate does not pass is not satisfied, without query.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param rule The rule.
 * @param profile The profile of the rule.
 * @param entitiesToFlag The candidates whose type fits the criterion.
 * @param elements The batch elements.
 * @param metrics The metrics of the batch.
 * @param payloadDecidesNo The entities to flag a failed payload check decides (see evaluateRule).
 * @returns The rule result.
 */
const evaluateContainerRule = async (
  context: AuthContext,
  pir: ParsedPir,
  rule: ParsedPirRule,
  profile: RuleProfile,
  entitiesToFlag: Candidate[],
  elements: BatchElement[],
  metrics: PirEngineMetrics,
  payloadDecidesNo: ReadonlySet<string>,
): Promise<RuleResult> => {
  const evidenceFilters = andFilterGroups(rule.filters, pir.pir_filters);

  const payloadAnswerable = profile.payloadAnswerable && !hasTextOperator(pir.pir_filters);

  const containers = payloadAnswerable
    ? elements.filter((element) => element.kind === 'container' && !element.deleted)
    : [];
  const matchingContainers: BatchElement[] = [];
  for (const container of containers) {
    if (await isStixMatchFilterGroup(context, PIR_MANAGER_USER, container.stix, evidenceFilters)) {
      matchingContainers.push(container);
    }
  }
  const passed = new Set<string>();
  if (matchingContainers.length > 0) {
    const standardIds = await resolveStandardIds(context, entitiesToFlag, elements, metrics);
    entitiesToFlag
      .filter((entityToFlag) => matchingContainers.some((container) => {
        return listObjectRefs(container.stix).includes(standardIds.get(entityToFlag.id) ?? '');
      }))
      .forEach((entityToFlag) => passed.add(entityToFlag.id));
  }
  const toQuery = payloadAnswerable
    ? entitiesToQuery(entitiesToFlag, passed, payloadDecidesNo)
    : entitiesToFlag;

  const result: RuleResult = new Map();
  if (toQuery.length === 0) {
    return result;
  }
  for (const idsChunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, toQuery.map((entityToFlag) => entityToFlag.id))) {
    // The objects of the containers are read to attribute each container to its entities to flag.
    const args = {
      filters: andFilterGroups(singleFilterGroup(OBJECT_CONTAINS_FILTER, idsChunk), evidenceFilters),
      withoutRels: false,
    };
    const found = await elTimed(
      () => fullEntitiesList<BasicStoreEntity>(
        context,
        PIR_MANAGER_USER,
        [ENTITY_TYPE_CONTAINER],
        args,
      ),
      countElastic(metrics),
    );
    const chunkIds = new Set(idsChunk);
    found.forEach((container) => {
      (container[RELATION_OBJECT] ?? [])
        .filter((objectId) => chunkIds.has(objectId))
        .forEach((objectId) => addEvidence(result, objectId, {
          elementId: container.internal_id,
          authorId: container[RELATION_CREATED_BY] ?? null,
          updatedAt: toIsoDate(container.updated_at),
        }));
    });
  }

  return result;
};

/**
 * Evaluate one rule of a criterion for a set of candidates, as PIR_MANAGER_USER. Only the candidates whose type fits
 * the criterion's entity_types_to_flag (parent types followed) are entities to flag; the others never satisfy the rule.
 * - ids-only entity rule: answered from the candidate alone, no query.
 * - payload: when every key has an in-memory tester and the batch holds the rule's own object for an entity to flag
 *   (the entity to flag for an entity rule, a relationship on its relationship_side for a relationship rule, a
 *   container holding it for a container rule). An entity payload answers yes or no, with complete evidence (the entity
 *   to flag). A relationship or container payload is a gate only: the evidence must list every matching relationship or
 *   container of the entity to flag (the explanation is replaced as a whole), so those rules always collect it from
 *   Elasticsearch.
 * - Elasticsearch otherwise, candidate ids sent by chunks of PIR_ENGINE_IDS_CHUNK.
 * Every candidate reported as satisfying the rule comes with its complete evidence.
 *
 * options.payloadDecidesNo (relationship and container rules only, ignored when the rule cannot be checked on a
 * payload): for a candidate in it, a failed payload check (no payload of the batch satisfies the rule, its
 * relationships or containers of the batch being deleted included) means "not satisfied", with no Elasticsearch
 * query; a passed check still goes to Elasticsearch for complete evidence. A caller may put a candidate there only
 * when the batch cannot have left it satisfied through anything else than this rule's objects in the batch, i.e.:
 * - the candidate is not currently flagged for the criterion (no older evidence can still hold), and
 * - the only batch elements that made it a candidate for this rule are this rule's own objects in the batch
 *   (relationships on its relationship_side, or containers holding it).
 * The lookups of the dynamic filter ends are shared by the payload check and the Elasticsearch path: no end id is
 * looked up twice.
 * - dynamicFrom / dynamicTo: never sent to Elasticsearch, see listMatchingRelationships.
 * pir_filters applies to the relationships and containers, never to the entity to flag.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param criterion The criterion holding the rule.
 * @param ruleIndex The position of the rule in the criterion.
 * @param profile The profile of the rule.
 * @param candidates The candidates.
 * @param elements The batch elements.
 * @param metrics The metrics of the batch.
 * @param options Caller decisions, see above.
 * @returns The evidence of each candidate satisfying the rule: the entity to flag itself for an entity rule, the
 * relationships or containers (with their author) for the other kinds.
 */
export const evaluateRule = async (
  context: AuthContext,
  pir: ParsedPir,
  criterion: ParsedPirCriterion,
  ruleIndex: number,
  profile: RuleProfile,
  candidates: Candidate[],
  elements: BatchElement[],
  metrics: PirEngineMetrics,
  options: EvaluateRuleOptions = {},
): Promise<RuleResult> => {
  const rule = criterion.rules[ruleIndex];
  const payloadDecidesNo = options.payloadDecidesNo ?? new Set<string>();
  if (!rule) {
    throw UnknownError('Missing PIR rule', { criterion_id: criterion.id, rule_index: ruleIndex });
  }
  const entitiesToFlag = R.uniqBy((candidate) => candidate.id, candidates)
    .filter((candidate) => isTypeMatching(candidate.entityType, criterion.entity_types_to_flag));
  if (entitiesToFlag.length === 0) {
    return new Map();
  }

  if (rule.kind === 'entity') {
    return evaluateEntityRule(context, criterion, rule, profile, entitiesToFlag, elements, metrics);
  }
  if (rule.kind === 'relationship') {
    return evaluateRelationshipRule(context, pir, criterion, rule, profile, entitiesToFlag, elements, metrics, payloadDecidesNo);
  }

  return evaluateContainerRule(context, pir, rule, profile, entitiesToFlag, elements, metrics, payloadDecidesNo);
};
