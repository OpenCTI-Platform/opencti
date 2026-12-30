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

/** Number of flagged entities per entity type, as the API returns it. */
type PirDistribution = ReadonlyArray<{ readonly label: string; readonly value: number | null | undefined }>;

/** What a card of the overview shows. */
export interface PirCount {
  label: string;
  value: number;
  value24h: number;
}

const THREAT_LANDSCAPE_TYPES = ['Malware', 'Campaign', 'Intrusion-Set', 'Threat-Actor'];

// Cards fitting on one line.
const MAX_COUNTS = 4;

/**
 * Counts the flagged entities of a type. The case is ignored: the API changes it (StixFile is returned as Stixfile).
 *
 * @param distribution Number of flagged entities per type.
 * @param type The type. Threat-Actor counts its individuals and its groups.
 * @returns The number of flagged entities.
 */
const countType = (distribution: PirDistribution, type: string): number => {
  const types = type === 'Threat-Actor' ? ['Threat-Actor-Individual', 'Threat-Actor-Group'] : [type];
  const lowerCaseTypes = types.map((t) => t.toLowerCase());

  return distribution
    .filter(({ label }) => lowerCaseTypes.includes(label.toLowerCase()))
    .reduce((total, { value }) => total + (value ?? 0), 0);
};

/**
 * Builds the counts shown in the overview of a PIR: the four threat types for a threat landscape PIR, the flagged types
 * with the most entities for a custom PIR.
 *
 * @param pirType Type of the PIR.
 * @param entityTypesToFlag Types flagged by the criteria of the PIR, a type can be there several times.
 * @param all Number of flagged entities per type.
 * @param last24h Number of entities flagged in the last 24 hours, per type.
 * @returns The counts, four at most.
 */
export const buildPirCounts = (
  pirType: string,
  entityTypesToFlag: string[],
  all: PirDistribution,
  last24h: PirDistribution,
): PirCount[] => {
  const types = pirType === 'THREAT_CUSTOM' ? [...new Set(entityTypesToFlag)] : THREAT_LANDSCAPE_TYPES;
  const counts = types.map((type) => ({
    label: type,
    value: countType(all, type),
    value24h: countType(last24h, type),
  }));

  return pirType === 'THREAT_CUSTOM'
    ? counts.sort((a, b) => b.value - a.value).slice(0, MAX_COUNTS)
    : counts;
};
