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

type Translate = (text: string, options?: { values: Record<string, string | number> }) => string;

/**
 * Tells if the look-back check of a PIR is under way: waiting for the manager or running.
 *
 * @param status The status of its rescan.
 * @returns True while the check is pending or running.
 */
export const isPirCheckActive = (status: string | null | undefined): boolean => status === 'pending' || status === 'running';

/**
 * The text of the banner shown while a PIR checks its look-back period.
 *
 * @param rescan The rescan of the PIR.
 * @param days The look-back period of the PIR, in days.
 * @param t Translates the text.
 * @param formatDate Formats the start of the check.
 * @returns The text, null when no check is under way.
 */
export const pirCheckBannerText = (
  rescan: { readonly status: string; readonly started_at?: string | null; readonly requested_at?: string | null } | null | undefined,
  days: number,
  t: Translate,
  formatDate: (date: string) => string,
): string | null => {
  if (!rescan || !isPirCheckActive(rescan.status)) return null;
  const time = formatDate(rescan.started_at ?? rescan.requested_at ?? '');
  if (days === 1) return t('Checking the last day for matches. Started {time}.', { values: { time } });
  return days > 0
    ? t('Checking the last {n} days for matches. Started {time}.', { values: { n: days, time } })
    : t('Checking for matches. Started {time}.', { values: { time } });
};

/**
 * The text of the warning shown when saving an edit checks the look-back period again.
 *
 * @param days The look-back period, in days.
 * @param t Translates the text.
 * @returns The text.
 */
export const pirRecheckAlertText = (days: number, t: Translate): string => {
  if (days === 0) return t('Saving will check for matches from now on, and remove matches that no longer apply.');
  if (days === 1) return t('Saving will look back over the last day to find matches, and remove matches that no longer apply.');
  return t('Saving will look back over the last {n} days to find matches, and remove matches that no longer apply.', { values: { n: days } });
};

/**
 * Writes points with their sign: "+20", "−60" (minus sign).
 *
 * @param points The points.
 * @returns The signed points.
 */
export const signedPoints = (points: number): string => {
  if (points > 0) return `+${points}`;
  if (points < 0) return `−${Math.abs(points)}`;
  return '0';
};

export interface PirExplanationLine<R> {
  id: string;
  name: string;
  weight: number;
  // The rules of a matched group, all of them matched (they are joined with AND); empty for a single rule.
  rules: string[];
  scoringRules: R[];
}

/**
 * Why an entity matches a PIR: each matched criterion with its name and weight, every rule of a matched group, and the
 * scoring rules that applied. A criterion or a scoring rule removed by an edit since the match is left out.
 *
 * @param explanations The explanations of the match.
 * @param criteria The criteria of the PIR.
 * @returns One line per matched criterion still in the PIR.
 */
export const pirExplanationLines = <R extends { readonly id: string }>(
  explanations: ReadonlyArray<{ readonly criterion: { readonly id: string }; readonly scoring_rule_ids?: readonly string[] | null }>,
  criteria: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly weight: number;
    readonly rules?: ReadonlyArray<{ readonly name?: string | null }>;
    readonly scoring_rules: readonly R[];
  }>,
): PirExplanationLine<R>[] => explanations.flatMap((explanation) => {
  const criterion = criteria.find(({ id }) => id === explanation.criterion.id);
  if (!criterion) return [];
  const ruleIds = new Set(explanation.scoring_rule_ids ?? []);
  const rules = criterion.rules ?? [];
  return [{
    id: criterion.id,
    name: criterion.name,
    weight: criterion.weight,
    rules: rules.length > 1 ? rules.map((rule, index) => rule.name?.trim() || `Rule ${index + 1}`) : [],
    scoringRules: criterion.scoring_rules.filter(({ id }) => ruleIds.has(id)),
  }];
});

/**
 * Count the criteria that can flag an entity type: the "of n rules" of an explanation. A criterion with no subject
 * type flags every type.
 *
 * @param criteria The criteria of the PIR.
 * @param entityType The type of the flagged entity.
 * @returns The number of criteria.
 */
export const pirApplicableCriteriaCount = (
  criteria: ReadonlyArray<{ readonly subject_types?: readonly string[] | null }>,
  entityType: string,
): number => criteria
  .filter(({ subject_types }) => !subject_types || subject_types.length === 0 || subject_types.includes(entityType))
  .length;

// The label of each configuration field an edit can change.
const PIR_CHANGED_FIELD_LABELS: Record<string, string> = {
  name: 'Name',
  description: 'Description',
  pir_rescan_days: 'Look-back period',
  pir_criteria: 'Criteria',
};

export type PirHistoryEntry =
  | { kind: 'edit'; fields: string[] }
  | { kind: 'check'; count: number; ids: string[] };

/**
 * Reads a history entry about the PIR itself: an edit, with the labels of the fields it changed, or the end of a
 * look-back check, with the entities it removed.
 *
 * @param contextData The context of the log.
 * @returns The entry, null for any other log.
 */
export const pirHistoryEntry = (
  contextData: {
    readonly pir_changed_fields?: readonly string[] | null;
    readonly pir_removed_count?: number | null;
    readonly pir_removed_ids?: readonly string[] | null;
  } | null | undefined,
): PirHistoryEntry | null => {
  if (contextData?.pir_removed_count !== null && contextData?.pir_removed_count !== undefined) {
    return { kind: 'check', count: contextData.pir_removed_count, ids: [...(contextData.pir_removed_ids ?? [])] };
  }
  const fields = contextData?.pir_changed_fields ?? [];
  if (fields.length > 0) {
    return { kind: 'edit', fields: fields.map((field) => PIR_CHANGED_FIELD_LABELS[field] ?? field) };
  }
  return null;
};
