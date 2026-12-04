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
import type { BasicStoreEntity, BasicStoreObject } from '../../../types/store';
import { type FilterGroup, OrderingMode } from '../../../generated/graphql';
import type { BasicStoreRelationPir, ParsedPir, PirExplanation } from '../pir-types';
import { buildEntityFilters, buildRelationsFilter, fullEntitiesList, fullRelationsList, internalFindByIds } from '../../../database/middleware-loader';
import { computeQueryIndices } from '../../../database/engine-indices';
import { elCount } from '../../../database/engine';
import { offsetToCursor } from '../../../database/utils';
import { PIR_MANAGER_USER } from '../../../utils/access';
import { logApp } from '../../../config/conf';
import { decideScoringRules, evaluatePirSubjects, isSameExplanation, loadCurrentExplanations, type PirDecision, toExplanation } from '../engine/pir-engine';
import { type PirDecisionInput, toPirDecisionInputs } from '../pir-decisions';
import { PIR_ENGINE_IDS_CHUNK, type RuleResult } from '../engine/pir-engine-evaluate';
import { newPirEngineMetrics, type PirEngineMetrics } from '../engine/pir-engine-metrics';
import { isMatchInPeriod } from './pir-rescan-period';
import { planPirScan } from './pir-rescan-plan';
import { decideRecheck, type FlaggedEntity, recordRemoved } from './pir-rescan-recheck';
import type { PirRescanState, PirScanStep, ScanSubject } from './pir-rescan-types';
import { RELATION_IN_PIR } from '../../../schema/internalRelationship';

type ListedScanStep = Exclude<PirScanStep, { kind: 'flagged' }>;

// Entities listed, evaluated and saved at a time.
export const PIR_RESCAN_PAGE_SIZE = 1000;

// What a scan needs from its runner.
export interface PirScanHooks {
  // Send the decisions of a chunk to the queue of the PIR, grouped in messages: returns the number of messages pushed.
  publish: (inputs: PirDecisionInput[]) => Promise<number>;
  // Store the state, the resume point of the scan.
  save: (state: PirRescanState) => Promise<void>;
  // Asked before each page: true stops the scan (cancelled, PIR deleted, manager stopping).
  shouldStop: () => Promise<boolean>;
}

/**
 * Turn a listed entity into a scan subject.
 *
 * @param node The entity, listed with its base data and updated_at.
 * @returns The subject.
 */
const toScanSubject = (node: BasicStoreEntity): ScanSubject => ({
  id: node.internal_id,
  entityType: node.entity_type,
  standardId: node.standard_id,
  updatedAt: new Date(node.updated_at).toISOString(),
});

/**
 * Restrict a PIR to the criteria of a step: a step only evaluates and flags its own criteria.
 *
 * @param pir The PIR.
 * @param step The step.
 * @returns The PIR holding only the criteria of the step.
 */
const restrictToStep = (pir: ParsedPir, step: PirScanStep): ParsedPir => ({
  ...pir,
  pir_criteria: pir.pir_criteria.filter((criterion) => step.criterionIds.includes(criterion.id)),
});

/**
 * Give the filters a step lists with, as a copy: the listing may change the filters it is given.
 *
 * @param step The step.
 * @returns The filters of an entity step, undefined for a sweep.
 */
const stepFilters = (step: ListedScanStep): FilterGroup | undefined => {
  return step.kind === 'entity'
    ? structuredClone(step.filters)
    : undefined;
};

/**
 * Count the entities a step lists, with the same arguments as its listing.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param step The step.
 * @returns The number of entities the step lists (the in-pir relationships of the PIR for the flagged step).
 */
const countStep = async (context: AuthContext, pir: ParsedPir, step: PirScanStep): Promise<number> => {
  if (step.kind === 'flagged') {
    return elCount(
      context,
      PIR_MANAGER_USER,
      computeQueryIndices(null, RELATION_IN_PIR) ?? undefined,
      buildRelationsFilter(RELATION_IN_PIR, { toId: pir.id }),
    );
  }
  const indices = computeQueryIndices(null, step.subjectTypes) ?? undefined;

  return elCount(
    context,
    PIR_MANAGER_USER,
    indices,
    buildEntityFilters(step.subjectTypes, { filters: stepFilters(step) }),
  );
};

/**
 * Decide the flags of the scanned subjects of a PIR (or of a step, the PIR restricted to its criteria).
 * For each subject and each criterion it matches: the match is dropped when it is out of the period (R1), its
 * explanation is built from all its evidence (R3) with the scoring rules of the criterion applied to the subject
 * (see evaluateScoringRules), and kept unless the current explanation of that criterion is the same (R6). A scan
 * never unflags.
 *
 * @param context To call internal stuff.
 * @param pir The PIR, restricted to the criteria evaluated.
 * @param subjects The subjects evaluated.
 * @param results The evidence of each subject matching a criterion, per criterion id.
 * @param startDate The start of the period (ISO date), null when the scan has no period.
 * @param metrics The metrics of the page, completed in place.
 * @returns One decision per subject having a new explanation (no unflag), the unchanged and the out-of-period matches.
 */
/**
 * Keep the matches in the period (R1) of the evaluated subjects, per criterion.
 *
 * @param pir The PIR, restricted to the criteria evaluated.
 * @param subjects The subjects evaluated.
 * @param results The evidence of each subject matching a criterion, per criterion id.
 * @param startDate The start of the period (ISO date), null when the scan has no period.
 * @returns The matches in the period, per criterion id, and the number of matches out of it.
 */
const keepInPeriod = (
  pir: ParsedPir,
  subjects: ScanSubject[],
  results: Map<string, RuleResult>,
  startDate: string | null,
): { inPeriod: Map<string, RuleResult>; outOfPeriod: number } => {
  let outOfPeriod = 0;
  const inPeriod = new Map<string, RuleResult>();
  subjects.forEach((subject) => {
    pir.pir_criteria.forEach((criterion) => {
      const evidence = results.get(criterion.id)?.get(subject.id);
      if (!evidence) {
        return;
      }
      if (!isMatchInPeriod(subject, evidence, startDate)) {
        outOfPeriod += 1;
        return;
      }
      inPeriod.set(criterion.id, (inPeriod.get(criterion.id) ?? new Map()).set(subject.id, evidence));
    });
  });

  return { inPeriod, outOfPeriod };
};

/**
 * Build the explanations of the matches in the period, from all their evidence (R3), with the scoring rules of each
 * criterion applied to the subject (see evaluateScoringRules).
 *
 * @param context To call internal stuff.
 * @param pir The PIR, restricted to the criteria evaluated.
 * @param subjects The subjects evaluated.
 * @param inPeriod The matches in the period, per criterion id.
 * @returns The explanations of each subject matching at least one criterion, by subject id.
 */
const buildPeriodExplanations = async (
  context: AuthContext,
  pir: ParsedPir,
  subjects: ScanSubject[],
  inPeriod: Map<string, RuleResult>,
): Promise<Map<string, PirExplanation[]>> => {
  const entityTypes = new Map(subjects.map((subject) => [subject.id, subject.entityType]));
  const scoring = await decideScoringRules(context, pir, inPeriod, (subjectId) => entityTypes.get(subjectId) as string, []);
  const matched = new Map<string, PirExplanation[]>();
  subjects.forEach((subject) => {
    pir.pir_criteria.forEach((criterion) => {
      const evidence = inPeriod.get(criterion.id)?.get(subject.id);
      if (evidence) {
        const explanation = toExplanation(criterion.id, evidence, scoring.get(criterion.id)?.get(subject.id));
        matched.set(subject.id, [...(matched.get(subject.id) ?? []), explanation]);
      }
    });
  });

  return matched;
};

export const decidePirScanFlags = async (
  context: AuthContext,
  pir: ParsedPir,
  subjects: ScanSubject[],
  results: Map<string, RuleResult>,
  startDate: string | null,
  metrics: PirEngineMetrics,
): Promise<{ inputs: PirDecisionInput[]; unchanged: number; outOfPeriod: number }> => {
  const { inPeriod, outOfPeriod } = keepInPeriod(pir, subjects, results, startDate);
  const matched = await buildPeriodExplanations(context, pir, subjects, inPeriod);
  if (matched.size === 0) {
    return {
      inputs: [],
      unchanged: 0,
      outOfPeriod,
    };
  }

  const currentExplanations = await loadCurrentExplanations(context, pir, [...matched.keys()], metrics);
  let unchanged = 0;
  const decisions: PirDecision[] = [];
  matched.forEach((explanations, subjectId) => {
    const current = currentExplanations.get(subjectId) ?? [];
    const flag = explanations.filter((explanation) => {
      const currentExplanation = current.find((item) => item.criterion.id === explanation.criterion.id);
      if (currentExplanation && isSameExplanation(explanation, currentExplanation)) {
        unchanged += 1;
        metrics.unchanged += 1;
        return false;
      }
      metrics.flags += 1;

      return true;
    });
    if (flag.length > 0) {
      decisions.push({
        sourceId: subjectId,
        flag,
        unflagCriterionIds: [],
      });
    }
  });

  return {
    inputs: toPirDecisionInputs(decisions),
    unchanged,
    outOfPeriod,
  };
};

/**
 * Decide the full replacement of the flags of entities the PIR flags (the flagged step of a re-check): every criterion
 * is evaluated fresh, the matches out of the period (R1) are dropped, and each entity gets the explanations it has now
 * (see decideRecheck). A criterion is unflagged only when the snapshot of the page holds it and the fresh evaluation,
 * run after the snapshot was read, does not match it: a flag added meanwhile is never dropped.
 *
 * @param context To call internal stuff.
 * @param pir The PIR, with every criterion.
 * @param flagged The flagged entities, with the explanations and score read with the page.
 * @param results The evidence of each entity matching a criterion, per criterion id.
 * @param startDate The start of the period (ISO date), null when the scan has no period.
 * @param metrics The metrics of the page, completed in place.
 * @returns The decisions, the ids of the entities left with no flag, the unchanged entities and the out-of-period matches.
 */
export const decidePirRecheckFlags = async (
  context: AuthContext,
  pir: ParsedPir,
  flagged: FlaggedEntity[],
  results: Map<string, RuleResult>,
  startDate: string | null,
  metrics: PirEngineMetrics,
): Promise<{ inputs: PirDecisionInput[]; removedIds: string[]; unchanged: number; outOfPeriod: number }> => {
  const subjects = flagged.map((entity) => entity.subject);
  const { inPeriod, outOfPeriod } = keepInPeriod(pir, subjects, results, startDate);
  const matched = await buildPeriodExplanations(context, pir, subjects, inPeriod);
  const decisions: PirDecision[] = [];
  const removedIds: string[] = [];
  let unchanged = 0;
  flagged.forEach((entity) => {
    const { decision, removed } = decideRecheck(pir, entity, matched.get(entity.subject.id) ?? []);
    if (!decision) {
      unchanged += 1;
      metrics.unchanged += 1;
      return;
    }
    metrics.flags += decision.flag.length;
    decisions.push(decision);
    if (removed) {
      removedIds.push(entity.subject.id);
    }
  });

  return {
    inputs: toPirDecisionInputs(decisions),
    removedIds,
    unchanged,
    outOfPeriod,
  };
};

/**
 * Load the entities of a page of in-pir relationships, with their last update, as flagged entities.
 * A relationship whose entity no longer exists is skipped.
 *
 * @param context To call internal stuff.
 * @param relations The in-pir relationships of the page.
 * @returns The flagged entities, in the order of the relationships.
 */
const loadFlaggedEntities = async (context: AuthContext, relations: BasicStoreRelationPir[]): Promise<FlaggedEntity[]> => {
  const entities = await internalFindByIds<BasicStoreObject>(
    context,
    PIR_MANAGER_USER,
    relations.map((relation) => relation.fromId),
    { baseData: true, baseFields: ['updated_at'] },
  ) as BasicStoreObject[];
  const byId = new Map(entities.map((entity) => [entity.internal_id, entity]));

  return relations.flatMap((relation) => {
    const entity = byId.get(relation.fromId);
    if (!entity) {
      return [];
    }

    return [{
      subject: toScanSubject(entity as BasicStoreEntity),
      explanations: relation.pir_explanation ?? [],
      score: relation.pir_score ?? 0,
    }];
  });
};

/**
 * Re-check one page of the in-pir relationships of the PIR (the flagged step), publish the decisions, then count it
 * in the state.
 *
 * @param context To call internal stuff.
 * @param pir The PIR, with every criterion.
 * @param relations The in-pir relationships of the page.
 * @param state The state of the scan, changed in place.
 * @param hooks The hooks of the scan.
 */
const recheckPage = async (
  context: AuthContext,
  pir: ParsedPir,
  relations: BasicStoreRelationPir[],
  state: PirRescanState,
  hooks: PirScanHooks,
) => {
  const start = Date.now();
  const metrics = newPirEngineMetrics(pir.id);
  const counters = {
    flagged: 0,
    decisions: 0,
    published: 0,
    unchanged: 0,
    outOfPeriod: 0,
    removed: 0,
  };
  for (const chunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, relations)) {
    // The snapshot of the flags is the one listed with the page, read before the evaluation.
    const flagged = await loadFlaggedEntities(context, chunk);
    const results = await evaluatePirSubjects(context, pir, flagged.map((entity) => entity.subject), metrics);
    const { inputs, removedIds, unchanged, outOfPeriod } = await decidePirRecheckFlags(
      context,
      pir,
      flagged,
      results,
      state.start_date,
      metrics,
    );
    if (inputs.length > 0) {
      counters.published += await hooks.publish(inputs);
      counters.decisions += inputs.length;
    }
    counters.flagged += inputs.reduce((total, input) => total + input.explanations.length, 0);
    counters.unchanged += unchanged;
    counters.outOfPeriod += outOfPeriod;
    counters.removed += removedIds.length;
    recordRemoved(state, removedIds);
  }
  metrics.totalMs = Date.now() - start;

  state.processed += relations.length;
  state.flagged += counters.flagged;
  state.decisions += counters.decisions;
  state.published += counters.published;
  state.unchanged += counters.unchanged;
  state.out_of_period += counters.outOfPeriod;
  const lastSort = relations[relations.length - 1].sort;
  state.after = lastSort ? offsetToCursor(lastSort) : state.after;
  logApp.info('[PIR-POC] rescan page', {
    pir_poc_metrics: metrics,
    step: state.step,
    page: relations.length,
    flagged: counters.flagged,
    decisions: counters.decisions,
    published: counters.published,
    unchanged: counters.unchanged,
    out_of_period: counters.outOfPeriod,
    removed: counters.removed,
  });
};

/**
 * Evaluate, decide and publish one page of a step, then count it in the state.
 *
 * @param context To call internal stuff.
 * @param stepPir The PIR restricted to the criteria of the step.
 * @param nodes The entities of the page.
 * @param state The state of the scan, changed in place.
 * @param hooks The hooks of the scan.
 */
const scanPage = async (
  context: AuthContext,
  stepPir: ParsedPir,
  nodes: BasicStoreEntity[],
  state: PirRescanState,
  hooks: PirScanHooks,
) => {
  const start = Date.now();
  const metrics = newPirEngineMetrics(stepPir.id);
  const counters = {
    flagged: 0,
    decisions: 0,
    published: 0,
    unchanged: 0,
    outOfPeriod: 0,
  };
  for (const chunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, nodes.map(toScanSubject))) {
    const results = await evaluatePirSubjects(context, stepPir, chunk, metrics);
    const { inputs, unchanged, outOfPeriod } = await decidePirScanFlags(
      context,
      stepPir,
      chunk,
      results,
      state.start_date,
      metrics,
    );
    if (inputs.length > 0) {
      counters.published += await hooks.publish(inputs);
      counters.decisions += inputs.length;
    }
    counters.flagged += inputs.reduce((total, input) => total + input.explanations.length, 0);
    counters.unchanged += unchanged;
    counters.outOfPeriod += outOfPeriod;
  }
  metrics.totalMs = Date.now() - start;

  state.processed += nodes.length;
  state.flagged += counters.flagged;
  state.decisions += counters.decisions;
  state.published += counters.published;
  state.unchanged += counters.unchanged;
  state.out_of_period += counters.outOfPeriod;
  const lastSort = nodes[nodes.length - 1].sort;
  state.after = lastSort ? offsetToCursor(lastSort) : state.after;
  logApp.info('[PIR-POC] rescan page', {
    pir_poc_metrics: metrics,
    step: state.step,
    page: nodes.length,
    flagged: counters.flagged,
    decisions: counters.decisions,
    published: counters.published,
    unchanged: counters.unchanged,
    out_of_period: counters.outOfPeriod,
  });
};

/**
 * Run the scan of a PIR from the resume point of its state: the steps of planPirScan in turn (with the flagged step
 * when the state's mode is 'recheck'), each listed by creation date (immutable, so a resumed cursor never skips nor
 * repeats an entity updated meanwhile), page by page.
 * A fresh scan first counts what each step lists into the expected total. The state is saved after each page and
 * each step, and only changes are published (R6), as the decisions of a chunk in one call of the publish hook. Only
 * the flagged step unflags.
 * The status and dates of the state are the runner's business.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param state The state to resume from, not changed.
 * @param hooks Publish the decisions of a chunk, save the state, tell if the scan must stop.
 * @param options options.pageSize: the entities of a page, PIR_RESCAN_PAGE_SIZE by default.
 * @returns The state reached, and whether the scan stopped before its end.
 */
export const runPirScan = async (
  context: AuthContext,
  pir: ParsedPir,
  state: PirRescanState,
  hooks: PirScanHooks,
  options: { pageSize?: number } = {},
): Promise<{ state: PirRescanState; stopped: boolean }> => {
  const pageSize = options.pageSize ?? PIR_RESCAN_PAGE_SIZE;
  const steps = planPirScan(pir, { recheckFlagged: state.mode === 'recheck' });
  const current: PirRescanState = { ...state };

  if (current.step === 0 && current.after === null) {
    let expected = 0;
    for (const step of steps) {
      expected += await countStep(context, pir, step);
    }
    current.expected = expected;
    await hooks.save({ ...current });
  }

  while (current.step < steps.length) {
    const step = steps[current.step];
    const stepPir = restrictToStep(pir, step);
    let stopped = false;
    /**
     * Run one page of the listing, unless the scan must stop.
     *
     * @param runPage Scans or re-checks the page.
     * @returns The listing callback: false stops the listing.
     */
    const pageCallback = <T>(runPage: (nodes: T[]) => Promise<void>) => async (nodes: T[]) => {
      if (await hooks.shouldStop()) {
        stopped = true;
        return false;
      }
      await runPage(nodes);
      await hooks.save({ ...current });

      return true;
    };
    if (step.kind === 'flagged') {
      // The in-pir relationships of the PIR, by creation date: a relationship created meanwhile comes after the cursor.
      await fullRelationsList<BasicStoreRelationPir>(
        context,
        PIR_MANAGER_USER,
        RELATION_IN_PIR,
        {
          toId: pir.id,
          orderBy: 'created_at',
          orderMode: OrderingMode.Asc,
          after: current.after,
          first: pageSize,
          callback: pageCallback((relations: BasicStoreRelationPir[]) => recheckPage(context, stepPir, relations, current, hooks)),
        },
      );
    } else {
      await fullEntitiesList<BasicStoreEntity>(
        context,
        PIR_MANAGER_USER,
        step.subjectTypes,
        {
          filters: stepFilters(step),
          orderBy: 'created_at',
          orderMode: OrderingMode.Asc,
          after: current.after,
          first: pageSize,
          baseData: true,
          baseFields: ['updated_at'],
          callback: pageCallback((nodes: BasicStoreEntity[]) => scanPage(context, stepPir, nodes, current, hooks)),
        },
      );
    }
    if (stopped) {
      return {
        state: current,
        stopped: true,
      };
    }

    current.step += 1;
    current.after = null;
    await hooks.save({ ...current });
  }

  return {
    state: current,
    stopped: false,
  };
};
