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

import type { ParsedPir, PirExplanation } from '../pir-types';
import { isSameExplanation, type PirDecision } from '../engine/pir-engine';
import { computePirScore } from '../pir-utils';
import type { PirRescanState, ScanSubject } from './pir-rescan-types';

// The ids of the removed entities kept in the state of a rescan.
export const PIR_RESCAN_REMOVED_IDS_MAX = 500;

// An entity the PIR flags, as read with its page: its in-pir relationship's explanations and score.
export interface FlaggedEntity {
  subject: ScanSubject;
  explanations: PirExplanation[];
  score: number;
}

/**
 * Decide the full replacement of the flags of an entity the PIR flags, from a fresh evaluation of every criterion.
 * The explanations become the fresh ones; a criterion is unflagged only when the snapshot read with the page holds it
 * and the fresh evaluation does not: a flag added after the snapshot (by the live manager) is never unflagged.
 * Nothing is sent when the explanations and the score stay the same (R6); the score is recomputed at apply time.
 *
 * @param pir The PIR, with its current criteria.
 * @param flagged The entity, with the explanations and score of its in-pir relationship.
 * @param fresh The fresh explanations of the entity, one per criterion it matches in the period.
 * @returns The decision, null when nothing changes, and whether the entity is left with no flag.
 */
export const decideRecheck = (
  pir: ParsedPir,
  flagged: FlaggedEntity,
  fresh: PirExplanation[],
): { decision: PirDecision | null; removed: boolean } => {
  const freshIds = new Set(fresh.map((explanation) => explanation.criterion.id));
  const unflagCriterionIds = [...new Set(flagged.explanations
    .map((explanation) => explanation.criterion.id)
    .filter((criterionId) => !freshIds.has(criterionId)))];
  const isUnchanged = unflagCriterionIds.length === 0
    && fresh.length === flagged.explanations.length
    && fresh.every((explanation) => {
      const current = flagged.explanations.find((item) => item.criterion.id === explanation.criterion.id);
      return current !== undefined && isSameExplanation(explanation, current);
    })
    && computePirScore(pir, flagged.subject.entityType, fresh) === flagged.score;
  if (isUnchanged) {
    return { decision: null, removed: false };
  }

  return {
    decision: {
      sourceId: flagged.subject.id,
      flag: fresh,
      unflagCriterionIds,
    },
    removed: fresh.length === 0 && flagged.explanations.length > 0,
  };
};

/**
 * Count removed entities in the state of a rescan, keeping the first PIR_RESCAN_REMOVED_IDS_MAX ids.
 *
 * @param state The state, changed in place.
 * @param ids The ids of the entities removed.
 */
export const recordRemoved = (state: PirRescanState, ids: string[]) => {
  state.removed += ids.length;
  const room = PIR_RESCAN_REMOVED_IDS_MAX - state.removed_ids.length;
  if (room > 0) {
    state.removed_ids = [...state.removed_ids, ...ids.slice(0, room)];
  }
};
