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
import type { BasicStoreEntity, BasicStoreRelation } from '../../../types/store';
import { type FilterGroup, OrderingMode, type PirDecisionInput } from '../../../generated/graphql';
import type { ParsedPir, PirExplanation } from '../pir-types';
import { fullEntitiesList, fullRelationsList, internalFindByIds } from '../../../database/middleware-loader';
import { offsetToCursor } from '../../../database/utils';
import { PIR_MANAGER_USER } from '../../../utils/access';
import { RELATION_IN_PIR } from '../../../schema/internalRelationship';
import { logApp } from '../../../config/conf';
import { evaluatePirEntitiesToFlag, loadCurrentExplanations, toExplanation } from '../engine/pir-engine';
import { isSameExplanation } from '../pir-utils';
import { PIR_ENGINE_IDS_CHUNK, type RuleResult } from '../engine/pir-engine-evaluate';
import { newPirEngineMetrics, type PirEngineMetrics } from '../engine/pir-engine-metrics';
import { isTypeMatching } from '../engine/pir-engine-type-matching';
import { isMatchInPeriod } from './pir-rescan-period';
import { planPirScan } from './pir-rescan-plan';
import { buildPirRuleProfiles, loadPirTesterKeys } from '../engine/pir-engine-rules';
import type { RuleProfile } from '../engine/pir-engine-types';
import type { PirRescanState, PirScanStep, ScanEntityToFlag } from './pir-rescan-types';

// Entities listed, evaluated and saved at a time.
export const PIR_RESCAN_PAGE_SIZE = 1000;

// What a scan needs from its runner.
export interface PirScanHooks {
  // Send the decisions of a chunk to the queue of the PIR, grouped in messages: returns the number of messages pushed.
  publish: (inputs: PirDecisionInput[]) => Promise<number>;
  // Store the state, the resume point of the scan. Called after every page: throttling is the runner's business.
  save: (state: PirRescanState) => Promise<void>;
  // Asked before each page: true stops the scan (PIR deleted, manager stopping).
  shouldStop: () => Promise<boolean>;
  // Awaited before each chunk is read and evaluated, so that its decisions are fresh when published (throttling).
  waitForRoom?: () => Promise<void>;
}

type PirScanCounters = Pick<PirRescanState, 'flagged' | 'unflagged' | 'refreshed' | 'unchanged' | 'out_of_period'>;

/**
 * Turn a listed entity into a scan entity to flag.
 *
 * @param node The entity, listed with its base data and updated_at.
 * @returns The entity to flag.
 */
const toScanEntityToFlag = (node: BasicStoreEntity): ScanEntityToFlag => ({
  id: node.internal_id,
  entityType: node.entity_type,
  standardId: node.standard_id,
  updatedAt: new Date(node.updated_at).toISOString(),
});

/**
 * Restrict a PIR to the criteria of a step: a step only evaluates and decides on its own criteria.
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
 * @returns The filters of an entity step, undefined for the other steps.
 */
const stepFilters = (step: PirScanStep): FilterGroup | undefined => {
  return step.kind === 'entity'
    ? structuredClone(step.filters)
    : undefined;
};

/**
 * Decide, for the scanned entities to flag of a PIR (or of a step, the PIR restricted to its criteria), what to write
 * per (entity to flag, criterion evaluated), against the explanations stored when the scan read them, before the
 * evaluation (read after it, a live flag written during the evaluation would be taken for one to unflag):
 * - matching and explained: refreshed when the explanation differs (never gated by the period), with the explanation
 *   the scan read, else unchanged;
 * - matching and not explained: flagged when the match is in the period, read as not explained, else counted out of
 *   the period;
 * - explained and no longer matching: unflagged, with the explanation the scan read.
 * What the scan read lets the guard skip a write when a live one changed the criterion since.
 * A pair whose evaluation failed is skipped (no flag, no refresh, no unflag): its stored flag stays as it is.
 * Every entry comes from a rescan, so that it is guarded when applied.
 *
 * @param pir The PIR, restricted to the criteria evaluated.
 * @param entitiesToFlag The entities to flag evaluated.
 * @param currentExplanations The explanations stored, by entity to flag, read before the evaluation.
 * @param results The evidence of each entity to flag matching a criterion, per criterion id.
 * @param failed The pairs whose evaluation failed, as `${criterionId}:${entityToFlagId}`.
 * @param periodStart The start of the period (ISO date).
 * @param metrics The metrics of the page, completed in place.
 * @returns One entry per entity to flag having something to write, and the counters of the decisions.
 */
export const decidePirScanDecisions = (
  pir: ParsedPir,
  entitiesToFlag: ScanEntityToFlag[],
  currentExplanations: Map<string, PirExplanation[]>,
  results: Map<string, RuleResult>,
  failed: Set<string>,
  periodStart: string,
  metrics: PirEngineMetrics,
): { inputs: PirDecisionInput[]; counters: PirScanCounters } => {
  const counters: PirScanCounters = {
    flagged: 0,
    unflagged: 0,
    refreshed: 0,
    unchanged: 0,
    out_of_period: 0,
  };
  const inputs: PirDecisionInput[] = [];
  let skipped = 0;

  entitiesToFlag.forEach((entityToFlag) => {
    const current = currentExplanations.get(entityToFlag.id) ?? [];
    const flag: PirExplanation[] = [];
    const unflagCriterionIds: string[] = [];
    // What the scan read of each criterion it writes: the explanation of a refresh or an unflag, none for a flag.
    const seen: PirExplanation[] = [];
    const seenUnexplained: string[] = [];

    pir.pir_criteria
      .filter((criterion) => isTypeMatching(entityToFlag.entityType, criterion.entity_types_to_flag))
      .forEach((criterion) => {
        if (failed.has(`${criterion.id}:${entityToFlag.id}`)) {
          skipped += 1;
          return;
        }
        const evidence = results.get(criterion.id)?.get(entityToFlag.id);
        const explained = current.find((item) => item.criterion.id === criterion.id);

        if (evidence && explained) {
          const explanation = toExplanation(criterion.id, evidence);
          if (isSameExplanation(explanation, explained)) {
            counters.unchanged += 1;
          } else {
            counters.refreshed += 1;
            metrics.flags += 1;
            flag.push(explanation);
            seen.push(explained);
          }
        } else if (evidence) {
          if (isMatchInPeriod(entityToFlag, evidence, periodStart)) {
            counters.flagged += 1;
            metrics.flags += 1;
            flag.push(toExplanation(criterion.id, evidence));
            seenUnexplained.push(criterion.id);
          } else {
            counters.out_of_period += 1;
          }
        } else if (explained) {
          counters.unflagged += 1;
          metrics.unflags += 1;
          unflagCriterionIds.push(criterion.id);
          seen.push(explained);
        }
      });

    if (flag.length > 0 || unflagCriterionIds.length > 0) {
      inputs.push({
        sourceId: entityToFlag.id,
        explanations: flag.map((explanation) => ({
          criterion_id: explanation.criterion.id,
          dependencies: explanation.dependencies,
        })),
        unflagCriterionIds,
        seenExplanations: seen.map((explanation) => ({
          criterion_id: explanation.criterion.id,
          dependencies: explanation.dependencies,
        })),
        seenUnexplainedCriterionIds: seenUnexplained,
        fromRescan: true,
      });
    }
  });

  if (skipped > 0) {
    logApp.warn('[PIR] Rescan pairs skipped, their evaluation failed', {
      pirId: pir.id,
      skipped,
    });
  }

  return {
    inputs,
    counters,
  };
};

/**
 * Evaluate, decide and publish some entities to flag of a step, chunk by chunk (each one waiting for room first), then
 * count them in the state.
 *
 * @param context To call internal stuff.
 * @param stepPir The PIR restricted to the criteria of the step.
 * @param profiles The profiles of the rules of the PIR, built once for the scan.
 * @param entitiesToFlag The entities to flag of the page.
 * @param state The state of the scan, changed in place.
 * @param hooks The hooks of the scan.
 */
const scanEntitiesToFlag = async (
  context: AuthContext,
  stepPir: ParsedPir,
  profiles: Map<string, RuleProfile>,
  entitiesToFlag: ScanEntityToFlag[],
  state: PirRescanState,
  hooks: PirScanHooks,
) => {
  const start = Date.now();
  const metrics = newPirEngineMetrics(stepPir.id);
  let published = 0;

  for (const chunk of R.splitEvery(PIR_ENGINE_IDS_CHUNK, entitiesToFlag)) {
    // Throttled before the read, not before the publish: the decisions published are as fresh as possible.
    await hooks.waitForRoom?.();
    const currentExplanations = await loadCurrentExplanations(
      context,
      stepPir,
      chunk.map((entityToFlag) => entityToFlag.id),
      metrics,
    );
    const { results, failed } = await evaluatePirEntitiesToFlag(
      context,
      stepPir,
      profiles,
      chunk,
      metrics,
    );
    const { inputs, counters } = decidePirScanDecisions(
      stepPir,
      chunk,
      currentExplanations,
      results,
      failed,
      state.period_start,
      metrics,
    );
    if (inputs.length > 0) {
      published += await hooks.publish(inputs);
    }
    state.flagged += counters.flagged;
    state.unflagged += counters.unflagged;
    state.refreshed += counters.refreshed;
    state.unchanged += counters.unchanged;
    state.out_of_period += counters.out_of_period;
  }
  metrics.totalMs = Date.now() - start;
  state.checked += entitiesToFlag.length;

  logApp.debug('[PIR] rescan page', {
    pir_metrics: metrics,
    pir_id: stepPir.id,
    step: state.step,
    page: entitiesToFlag.length,
    published,
  });
};

/**
 * List a step page by page, by creation date then internal id, calling a function with the entities to flag of each
 * page and the sort of its last element. Both are immutable, so a cursor never skips nor repeats an element updated
 * meanwhile. The standard id, the default tie-breaker, can change (a rename): an element created at the same time as
 * the cursor would be skipped or listed twice.
 * The flagged step lists the in-pir relationships of the PIR and reads their sources.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param step The step.
 * @param state The state, giving the cursor to start from.
 * @param pageSize The elements of a page.
 * @param onPage Called for each page, returns false to stop the listing.
 */
const listStep = async (
  context: AuthContext,
  pir: ParsedPir,
  step: PirScanStep,
  state: PirRescanState,
  pageSize: number,
  onPage: (entitiesToFlag: ScanEntityToFlag[], lastSort: string[] | undefined) => Promise<boolean>,
) => {
  const listArgs = {
    orderBy: ['created_at', 'internal_id'],
    orderMode: OrderingMode.Asc,
    after: state.after,
    first: pageSize,
  };

  if (step.kind === 'flagged') {
    await fullRelationsList<BasicStoreRelation>(
      context,
      PIR_MANAGER_USER,
      RELATION_IN_PIR,
      {
        ...listArgs,
        toId: pir.id,
        baseData: true,
        callback: async (relations: BasicStoreRelation[]) => {
          const sources = await internalFindByIds<BasicStoreEntity>(
            context,
            PIR_MANAGER_USER,
            relations.map((relation) => relation.fromId),
            {
              baseData: true,
              baseFields: ['updated_at'],
            },
          ) as BasicStoreEntity[];
          const lastSort = R.last(relations)?.sort;

          return onPage(sources.map(toScanEntityToFlag), lastSort);
        },
      },
    );

    return;
  }

  await fullEntitiesList<BasicStoreEntity>(
    context,
    PIR_MANAGER_USER,
    step.entityTypesToFlag,
    {
      ...listArgs,
      filters: stepFilters(step),
      baseData: true,
      baseFields: ['updated_at'],
      callback: (nodes: BasicStoreEntity[]) => onPage(nodes.map(toScanEntityToFlag), R.last(nodes)?.sort),
    },
  );
};

/**
 * Run the scan of a PIR from the resume point of its state: the steps of planPirScan in turn, page by page.
 * The state is saved after each page and each step, and the decisions of a chunk are published in one call of the
 * publish hook. The status and dates of the state are the runner's business.
 *
 * @param context To call internal stuff.
 * @param pir The PIR.
 * @param state The state to resume from, not changed.
 * @param hooks Wait for room before a chunk, publish its decisions, save the state, tell if the scan must stop.
 * @param options options.pageSize: the elements of a page, PIR_RESCAN_PAGE_SIZE by default.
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
  const steps = planPirScan(pir);
  // The rule profiles do not depend on the entities: built once for the scan, valid for the PIR restricted to a step.
  const profiles = buildPirRuleProfiles(pir, await loadPirTesterKeys(context));
  const current: PirRescanState = {
    ...state,
    step_count: steps.length,
  };

  while (current.step < steps.length) {
    const step = steps[current.step];
    const stepPir = restrictToStep(pir, step);
    let stopped = false;

    await listStep(
      context,
      pir,
      step,
      current,
      pageSize,
      async (entitiesToFlag, lastSort) => {
        if (await hooks.shouldStop()) {
          stopped = true;
          return false;
        }
        await scanEntitiesToFlag(
          context,
          stepPir,
          profiles,
          entitiesToFlag,
          current,
          hooks,
        );
        current.after = lastSort ? offsetToCursor(lastSort) : current.after;
        await hooks.save({ ...current });

        return true;
      },
    );
    if (stopped) {
      return {
        state: current,
        stopped: true,
      };
    }

    // A scan to stop (PIR deleted) saves nothing more, not even the end of the step.
    if (await hooks.shouldStop()) {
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
