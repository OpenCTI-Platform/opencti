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

import type { FilterGroup, PirFlagElementInput } from '../../generated/graphql';
import type { ParsedPir, ParsedPirCriterion, PirExplanation } from './pir-types';
import { extractRestrictingRelationshipTypes } from './pir-relationship-types';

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
  const { relationshipId, relationshipAuthorId, matchingCriteria } = input;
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
