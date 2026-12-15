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
import { type FilterGroup, type PirFlagElementInput, PirType } from '../../generated/graphql';
import type { ParsedPir, ParsedPirCriterion, PirCriterion, PirDependency, PirExplanation } from './pir-types';
import { extractRestrictingRelationshipTypes } from './pir-relationship-types';
import { ABSTRACT_STIX_CORE_OBJECT, ENTITY_TYPE_THREAT_ACTOR } from '../../schema/general';
import { ENTITY_TYPE_CAMPAIGN, ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../schema/stixDomainObject';
import { extractFilterKeyValues } from '../../utils/filtering/filtering-utils';

// A criterion of the previous version, as stored: a filter group saved as a JSON string, and a weight.
export interface LegacyPirCriterion {
  filters: string;
  weight: number;
}

// An explanation as stored by the previous version (a copy of the criterion), or by this one (the criterion id).
export interface LegacyPirExplanation {
  dependencies: PirDependency[];
  criterion: {
    id?: string;
    filters?: string;
    weight?: number;
  };
}

// The entity types to flag given to a migrated criterion of a threat landscape PIR: the types the previous version
// could flag, threat actors as a whole. A subset of the types the validation allows for such a PIR.
const LEGACY_THREAT_LANDSCAPE_ENTITY_TYPES_TO_FLAG = [
  ENTITY_TYPE_CAMPAIGN,
  ENTITY_TYPE_INTRUSION_SET,
  ENTITY_TYPE_THREAT_ACTOR,
  ENTITY_TYPE_MALWARE,
];

/**
 * Sort the keys of every object in a value, recursively. Arrays keep their order.
 *
 * @param value Any JSON value.
 * @returns The same value, with sorted object keys.
 */
const sortKeys = (value: unknown): unknown => {
  if (Array.isArray(value)) {
    return value.map(sortKeys);
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([key1], [key2]) => key1.localeCompare(key2))
        .map(([key, entry]) => [key, sortKeys(entry)]),
    );
  }
  return value;
};

/**
 * Stable string of a filter group: two groups differing only by the order of their keys give the same string.
 *
 * @param filters A filter group or its JSON string.
 * @returns The stringified group, object keys sorted.
 */
export const canonicalFilters = (filters: FilterGroup | string): string => {
  const group = typeof filters === 'string' ? JSON.parse(filters) : filters;
  return JSON.stringify(sortKeys(group));
};

/**
 * Get the rule of a criterion made of a single relationship rule, the shape of the criteria of the previous version.
 *
 * @param criterion The criterion to read.
 * @returns The rule, or undefined when the criterion has other rules or a rule of another kind.
 */
const getSingleRelationshipRule = (criterion: ParsedPirCriterion) => {
  return criterion.rules.length === 1 && criterion.rules[0].kind === 'relationship' ? criterion.rules[0] : undefined;
};

/**
 * Find the criterion a criterion of the previous version of the PIR became: the first criterion having a
 * relationship rule only, with the same filters, else the only criterion whose single relationship rule is restricted
 * to the same relationship types.
 *
 * @param pir The parsed PIR.
 * @param legacyFilters The filters of the criterion of the previous version.
 * @returns The id of the criterion, null when there is none or when it is ambiguous.
 */
export const findCriterionForLegacyFilters = (pir: ParsedPir, legacyFilters: FilterGroup | string): string | null => {
  const candidates = pir.pir_criteria.flatMap((criterion) => {
    const rule = getSingleRelationshipRule(criterion);
    return rule ? [{ id: criterion.id, rule }] : [];
  });

  const legacyCanonical = canonicalFilters(legacyFilters);
  const exact = candidates.find(({ rule }) => canonicalFilters(rule.filters) === legacyCanonical);
  if (exact) {
    return exact.id;
  }

  // Without any relationship type restriction in the legacy filters, there is nothing to match on.
  const legacyTypes = extractRestrictingRelationshipTypes(
    typeof legacyFilters === 'string' ? JSON.parse(legacyFilters) : legacyFilters,
  );
  if (legacyTypes.length === 0) {
    return null;
  }
  const sameTypes = candidates.filter(({ rule }) => {
    const types = extractRestrictingRelationshipTypes(rule.filters);
    return types.length === legacyTypes.length && types.every((type) => legacyTypes.includes(type));
  });
  return sameTypes.length === 1 ? sameTypes[0].id : null;
};

/**
 * Convert a flag message of the previous version (a relationship and the filters of the criteria it matched)
 * to explanations by criterion id. Each explanation only holds the relationship as dependency: the caller adds it
 * to the current explanation of the criterion.
 *
 * @param pir The parsed PIR.
 * @param input The flag input holding relationshipId and matchingCriteria.
 * @returns One explanation per criterion found, and the number of criteria that could not be found.
 */
export const toLegacyFlagExplanations = (
  pir: ParsedPir,
  input: PirFlagElementInput,
): { explanations: PirExplanation[]; unmatched: number } => {
  const {
    relationshipId,
    relationshipAuthorId,
    matchingCriteria,
  } = input;
  const criterionIds = new Set<string>();
  let unmatched = 0;

  (matchingCriteria ?? []).forEach((legacyCriterion) => {
    const criterionId = findCriterionForLegacyFilters(pir, legacyCriterion.filters);
    if (criterionId) {
      criterionIds.add(criterionId);
    } else {
      unmatched += 1;
    }
  });

  const explanations = [...criterionIds].map((criterionId) => ({
    criterion: { id: criterionId },
    dependencies: [{ element_id: relationshipId as string, author_id: relationshipAuthorId }],
  }));
  return { explanations, unmatched };
};

/**
 * Tell if a stored criterion has the shape of the previous version: filters, without rules.
 *
 * @param criterion The criterion as stored.
 * @returns True if the criterion must be converted.
 */
export const isLegacyCriterion = (criterion: unknown): criterion is LegacyPirCriterion => {
  return typeof criterion === 'object'
    && criterion !== null
    && 'filters' in criterion
    && !('rules' in criterion);
};

/**
 * Read the values of a filter key in the filters of a criterion of the previous version, nested groups included.
 *
 * @param filters The filters of the criterion.
 * @param key The filter key.
 * @returns The distinct values.
 */
const extractLegacyValues = (filters: FilterGroup, key: string): string[] => {
  const group = {
    ...filters,
    filterGroups: filters.filterGroups ?? [],
  };
  return [...new Set(extractFilterKeyValues(key, group))];
};

/**
 * Read the ids of the targets of the relationships a criterion of the previous version matches.
 *
 * @param filters The filters of the criterion.
 * @returns The distinct target ids.
 */
export const extractLegacyTargetIds = (filters: FilterGroup): string[] => extractLegacyValues(filters, 'toId');

/**
 * Name a criterion of the previous version after its relationship type and the names of its targets,
 * for example `targets France, Spain`.
 *
 * @param filters The filters of the criterion.
 * @param targetNames The names of the targets, by id.
 * @param position The 1-based position of the criterion, for the name used when the type or every name is missing.
 * @returns The name of the criterion.
 */
export const legacyCriterionName = (filters: FilterGroup, targetNames: Map<string, string>, position: number): string => {
  const relationshipTypes = extractLegacyValues(filters, 'entity_type');
  const names = [...new Set(extractLegacyTargetIds(filters)
    .map((id) => targetNames.get(id))
    .filter((name): name is string => !!name))];

  if (relationshipTypes.length === 0 || names.length === 0) {
    return `Criterion ${position}`;
  }
  return `${relationshipTypes.join(', ')} ${names.join(', ')}`;
};

/**
 * Convert a criterion of the previous version: its filters become a single relationship rule on the source of the
 * relationship, its entity types to flag are the ones the previous version could flag for the type of the PIR.
 *
 * @param criterion The criterion of the previous version.
 * @param pirType The type of the PIR.
 * @param name The name of the criterion.
 * @returns The criterion to store, with a new id.
 */
export const convertLegacyCriterion = (criterion: LegacyPirCriterion, pirType: PirType, name: string): PirCriterion => ({
  id: uuidv4(),
  name,
  weight: criterion.weight,
  entity_types_to_flag: pirType === PirType.ThreatLandscape
    ? [...LEGACY_THREAT_LANDSCAPE_ENTITY_TYPES_TO_FLAG]
    : [ABSTRACT_STIX_CORE_OBJECT],
  mode: 'and',
  rules: [{
    kind: 'relationship',
    relationship_side: 'from',
    filters: criterion.filters,
  }],
});

/**
 * Find the criterion explained by an explanation: its criterion id, else the criterion its copy of the filters of a
 * criterion of the previous version became.
 *
 * @param pir The parsed PIR, criteria already converted.
 * @param explanation The explanation as stored.
 * @returns The criterion id, null when there is none, it is ambiguous or the copy cannot be read.
 */
const findExplainedCriterionId = (pir: ParsedPir, explanation: LegacyPirExplanation): string | null => {
  if (explanation.criterion.id) {
    return explanation.criterion.id;
  }
  const legacyFilters = explanation.criterion.filters;
  if (typeof legacyFilters !== 'string') {
    return null;
  }
  try {
    return findCriterionForLegacyFilters(pir, legacyFilters);
  } catch {
    return null;
  }
};

/**
 * Convert the explanations of an in-pir relationship stored by the previous version: each copy of the filters of a
 * criterion becomes the id of the criterion it became, the explanations of the same criterion are merged (their
 * dependencies joined, each element once), the ones whose criterion is not found are dropped.
 *
 * @param pir The parsed PIR, criteria already converted.
 * @param explanations The explanations as stored on the in-pir relationship.
 * @returns The explanations by criterion id and the number dropped, null when every explanation already holds
 * a criterion id.
 */
export const convertLegacyExplanations = (
  pir: ParsedPir,
  explanations: LegacyPirExplanation[],
): { explanations: PirExplanation[]; dropped: number } | null => {
  if (explanations.every((explanation) => !!explanation.criterion.id)) {
    return null;
  }

  const dependenciesByCriterionId = new Map<string, PirDependency[]>();
  let dropped = 0;
  explanations.forEach((explanation) => {
    const criterionId = findExplainedCriterionId(pir, explanation);
    if (!criterionId) {
      dropped += 1;
      return;
    }
    const dependencies = dependenciesByCriterionId.get(criterionId) ?? [];
    explanation.dependencies.forEach((dependency) => {
      if (!dependencies.some((existing) => existing.element_id === dependency.element_id)) {
        dependencies.push(dependency);
      }
    });
    dependenciesByCriterionId.set(criterionId, dependencies);
  });

  return {
    explanations: [...dependenciesByCriterionId].map(([criterionId, dependencies]) => ({
      criterion: { id: criterionId },
      dependencies,
    })),
    dropped,
  };
};
