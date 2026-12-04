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

import { parsePirRuleFilters } from '../pir-utils';
import { PirCriterionInput } from './__generated__/PirCreationMutation.graphql';

// The types a threat landscape PIR flags: the sources of the targets relationships (master flags Campaign,
// Intrusion-Set, Threat-Actor and Malware; Threat-Actor is abstract, its two concrete types are listed).
export const THREAT_LANDSCAPE_SUBJECT_TYPES = ['Campaign', 'Intrusion-Set', 'Threat-Actor-Group', 'Threat-Actor-Individual', 'Malware'];

// The relationship a flagged entity has with a targeted sector or location.
const THREAT_LANDSCAPE_RELATIONSHIP = 'targets';

// The target type a criterion names, so the criteria read back to sectors and locations.
const SECTOR_TYPE = 'Sector';
const LOCATION_TYPE = 'Location';

/**
 * Builds the criterion flagging the threats targeting one entity.
 *
 * @param targetId The targeted sector or location.
 * @param targetType Sector or Location.
 * @param name The name of the criterion.
 * @returns The criterion input.
 */
const targetCriterion = (targetId: string, targetType: string, name: string): PirCriterionInput => ({
  name,
  weight: 1,
  subject_types: THREAT_LANDSCAPE_SUBJECT_TYPES,
  mode: 'and',
  rules: [{
    kind: 'relationship',
    subject_side: 'from',
    filters: {
      mode: 'and',
      filterGroups: [],
      filters: [
        { key: ['entity_type'], values: [THREAT_LANDSCAPE_RELATIONSHIP], operator: 'eq', mode: 'or' },
        { key: ['toId'], values: [targetId], operator: 'eq', mode: 'or' },
        { key: ['toTypes'], values: [targetType], operator: 'eq', mode: 'or' },
      ],
    },
  }],
});

/**
 * Builds the criteria of a threat landscape PIR: one per targeted sector and location, weight 1 each.
 *
 * @param sectorIds The targeted sectors.
 * @param locationIds The targeted locations.
 * @param names The names of the sectors and locations by id, a criterion without a known name gets an empty one.
 * @returns The criteria of the mutation input.
 */
export const threatLandscapeToCriteria = (
  sectorIds: readonly string[],
  locationIds: readonly string[],
  names: Readonly<Record<string, string>> = {},
): PirCriterionInput[] => [
  ...sectorIds.map((id) => targetCriterion(id, SECTOR_TYPE, names[id] ?? '')),
  ...locationIds.map((id) => targetCriterion(id, LOCATION_TYPE, names[id] ?? '')),
];

interface StoredThreatLandscapeCriterion {
  readonly rules?: ReadonlyArray<{ readonly filters: string }> | null;
}

/**
 * Reads the targeted sectors and locations back from the stored criteria of a threat landscape PIR (rule filters
 * as JSON strings). A criterion whose rule names no target is ignored.
 *
 * @param criteria The stored criteria.
 * @returns The ids of the sectors and of the locations, in the order of the criteria.
 */
export const criteriaToThreatLandscape = (
  criteria: ReadonlyArray<StoredThreatLandscapeCriterion>,
): { sectorIds: string[]; locationIds: string[] } => {
  const sectorIds: string[] = [];
  const locationIds: string[] = [];
  criteria.forEach((criterion) => {
    const [rule] = criterion.rules ?? [];
    if (!rule) {
      return;
    }
    const { filters } = parsePirRuleFilters(rule.filters);
    const valuesOf = (key: string) => filters.find((filter) => [filter.key].flat().includes(key))?.values ?? [];
    const [targetId] = valuesOf('toId');
    const [targetType] = valuesOf('toTypes');
    if (typeof targetId !== 'string') {
      return;
    }
    if (targetType === SECTOR_TYPE) {
      sectorIds.push(targetId);
    } else if (targetType === LOCATION_TYPE) {
      locationIds.push(targetId);
    }
  });
  return { sectorIds, locationIds };
};
