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
import type { PirCriterionScoringFormData } from './pir-form-utils';
import { inputToScoringRule, type PirScoringRuleData, scoringRuleToInput } from './pir-scoring-rules';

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
 * @param scoring The weight and scoring rules of the criterion, weight 1 and none when not given.
 * @param id The id of the stored criterion, none for a new target (the API gives it one).
 * @returns The criterion input.
 */
const targetCriterion = (
  targetId: string,
  targetType: string,
  name: string,
  scoring: PirCriterionScoringFormData | undefined,
  id: string | undefined,
): PirCriterionInput => ({
  ...(id ? { id } : {}),
  name,
  weight: Number(scoring?.weight ?? 1),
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
  ...((scoring?.scoring_rules ?? []).length > 0
    ? { scoring_rules: (scoring?.scoring_rules ?? []).map(scoringRuleToInput) }
    : {}),
});

/**
 * Builds the criteria of a threat landscape PIR: one per targeted sector and location, with the weight (1 by default)
 * and the scoring rules the scoring step gave it.
 *
 * @param sectorIds The targeted sectors.
 * @param locationIds The targeted locations.
 * @param names The names of the sectors and locations by id, a criterion without a known name gets an empty one.
 * @param scoring The weight and scoring rules of the criteria, by sector or location id.
 * @param ids The ids of the stored criteria, by sector or location id: an edited criterion keeps its id.
 * @returns The criteria of the mutation input.
 */
export const threatLandscapeToCriteria = (
  sectorIds: readonly string[],
  locationIds: readonly string[],
  names: Readonly<Record<string, string>> = {},
  scoring: Readonly<Record<string, PirCriterionScoringFormData>> = {},
  ids: Readonly<Record<string, string>> = {},
): PirCriterionInput[] => [
  ...sectorIds.map((id) => targetCriterion(id, SECTOR_TYPE, names[id] ?? '', scoring[id], ids[id])),
  ...locationIds.map((id) => targetCriterion(id, LOCATION_TYPE, names[id] ?? '', scoring[id], ids[id])),
];

interface StoredThreatLandscapeCriterion {
  readonly id?: string | null;
  readonly name?: string | null;
  readonly weight?: number | null;
  readonly rules?: ReadonlyArray<{ readonly filters: string }> | null;
  readonly scoring_rules?: readonly PirScoringRuleData[] | null;
}

/**
 * Reads the targeted sectors and locations back from the stored criteria of a threat landscape PIR (rule filters
 * as JSON strings). A criterion whose rule names no target is ignored.
 *
 * @param criteria The stored criteria.
 * @param targets The names and types of the entities the scoring rules link to, by id.
 * @returns The ids of the sectors and of the locations, in the order of the criteria, the weight and scoring rules of
 * each, the name and the id of its criterion, by its id.
 */
export const criteriaToThreatLandscape = (
  criteria: ReadonlyArray<StoredThreatLandscapeCriterion>,
  targets: Readonly<Record<string, { label: string; type: string }>> = {},
): { sectorIds: string[]; locationIds: string[]; scoring: Record<string, PirCriterionScoringFormData>; names: Record<string, string>; ids: Record<string, string> } => {
  const sectorIds: string[] = [];
  const locationIds: string[] = [];
  const scoring: Record<string, PirCriterionScoringFormData> = {};
  const names: Record<string, string> = {};
  const ids: Record<string, string> = {};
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
    } else {
      return;
    }
    scoring[targetId] = {
      weight: criterion.weight ?? 1,
      scoring_rules: (criterion.scoring_rules ?? []).map((rule) => inputToScoringRule(rule, targets)),
    };
    if (criterion.name) {
      names[targetId] = criterion.name;
    }
    if (criterion.id) {
      ids[targetId] = criterion.id;
    }
  });
  return { sectorIds, locationIds, scoring, names, ids };
};
