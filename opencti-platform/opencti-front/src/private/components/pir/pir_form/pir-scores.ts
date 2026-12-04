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

// The total the default scores of a PIR share.
const SCORE_TOTAL = 100;

/**
 * Splits 100 evenly between the rules and groups of a PIR: the first ones take what the division leaves
 * (3 rules: 34, 33, 33), so the scores always sum to 100.
 *
 * @param count The number of rules and groups.
 * @returns The scores, in order.
 */
export const splitScores = (count: number): number[] => {
  if (count <= 0) {
    return [];
  }
  const base = Math.floor(SCORE_TOTAL / count);
  const rest = SCORE_TOTAL - base * count;
  return Array.from({ length: count }, (_, index) => base + (index < rest ? 1 : 0));
};

/**
 * Gives the scores of the rules and groups after one was added or removed. While the user has not edited a score,
 * every score is split again (see splitScores). Once one was edited, the scores stay, and a new rule or group gets
 * 100 divided by the new count (at least 1).
 *
 * @param scores The scores, in order, undefined for a rule or group just added.
 * @param edited The user edited a score.
 * @returns The new scores.
 */
export const nextScores = (scores: readonly (number | undefined)[], edited: boolean): number[] => {
  if (!edited) {
    return splitScores(scores.length);
  }
  const share = Math.max(1, Math.round(SCORE_TOTAL / scores.length));
  return scores.map((score) => score ?? share);
};
