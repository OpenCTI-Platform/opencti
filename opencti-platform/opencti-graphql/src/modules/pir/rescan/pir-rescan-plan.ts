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

import { FilterMode } from '../../../generated/graphql';
import type { ParsedPir, ParsedPirCriterion } from '../pir-types';
import type { PirScanStep } from './pir-rescan-types';

type EntityScanStep = Extract<PirScanStep, { kind: 'entity' }>;

/**
 * Build the entity step of a criterion, if an entity rule can drive its listing.
 * An AND criterion lists with its entity rules AND-ed (the other rules are checked by the evaluation).
 * An OR criterion can only be listed when all its rules are entity rules, OR-ed.
 *
 * @param criterion The criterion.
 * @returns The entity step, or null when the criterion needs a sweep.
 */
const buildEntityStep = (criterion: ParsedPirCriterion): EntityScanStep | null => {
  const entityRules = criterion.rules.filter((rule) => rule.kind === 'entity');
  const isListable = criterion.mode === 'and'
    ? entityRules.length > 0
    : entityRules.length > 0 && entityRules.length === criterion.rules.length;
  if (!isListable) {
    return null;
  }

  return {
    kind: 'entity',
    subjectTypes: criterion.subject_types,
    filters: {
      mode: criterion.mode === 'and' ? FilterMode.And : FilterMode.Or,
      filters: [],
      filterGroups: entityRules.map((rule) => rule.filters),
    },
    criterionIds: [criterion.id],
  };
};

/**
 * Decide, from the criteria of a PIR alone, which listings a scan runs:
 * an entity step per criterion an entity rule can drive, in criterion order,
 * then one sweep step for the remaining criteria, if any, then, when the flagged entities are re-checked, the flagged
 * step over every criterion: it comes last, so it re-checks what the steps before flagged too.
 * The plan is deterministic for a given PIR and options: a resumed scan relies on its step indexes.
 * The global filters of the PIR are not part of a listing, they apply to the evidence.
 *
 * @param pir The parsed PIR.
 * @param options options.recheckFlagged: add the flagged step (false by default: a creation scan never unflags).
 * @returns The steps of the scan.
 */
export const planPirScan = (pir: ParsedPir, options: { recheckFlagged?: boolean } = {}): PirScanStep[] => {
  const entitySteps: EntityScanStep[] = [];
  const sweepTypes: string[] = [];
  const sweepCriterionIds: string[] = [];

  pir.pir_criteria.forEach((criterion) => {
    const entityStep = buildEntityStep(criterion);
    if (entityStep) {
      entitySteps.push(entityStep);
      return;
    }

    criterion.subject_types.forEach((type) => {
      if (!sweepTypes.includes(type)) {
        sweepTypes.push(type);
      }
    });
    sweepCriterionIds.push(criterion.id);
  });

  const steps: PirScanStep[] = [...entitySteps];
  if (sweepCriterionIds.length > 0) {
    steps.push({
      kind: 'sweep',
      subjectTypes: sweepTypes,
      criterionIds: sweepCriterionIds,
    });
  }
  if (options.recheckFlagged) {
    steps.push({
      kind: 'flagged',
      criterionIds: pir.pir_criteria.map((criterion) => criterion.id),
    });
  }

  return steps;
};
