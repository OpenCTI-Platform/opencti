import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById, patchAttribute } from '../../../src/database/middleware';
import { generateStandardId } from '../../../src/schema/identifier';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { elReplace } from '../../../src/database/engine';
import { resetCacheForEntity } from '../../../src/database/cache';
import { deletePir, pirAdd } from '../../../src/modules/pir/pir-domain';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { parsePir } from '../../../src/modules/pir/pir-utils';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { type FilterGroup, FilterMode, FilterOperator, type PirAddInput, type PirDecisionInput, PirRuleKind, PirRelationshipSide, PirType } from '../../../src/generated/graphql';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { ENTITY_TYPE_PIR, type BasicStoreEntityPir, type BasicStoreRelationPir, type ParsedPir } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { PirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-types';
import { newPirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-state';
import { runPirScan } from '../../../src/modules/pir/rescan/pir-rescan';
import * as evaluateModule from '../../../src/modules/pir/engine/pir-engine-evaluate';
import * as engineModule from '../../../src/modules/pir/engine/pir-engine';
import { logApp } from '../../../src/config/conf';
import { FunctionalError } from '../../../src/config/errors';

const PREFIX = 'pir-rescan';

const HOUR_MS = 3600 * 1000;

/**
 * Build a filter group whose filters are AND-ed, each filter given as [key, values].
 *
 * @param filters The filters of the group.
 * @returns A filter group.
 */
const buildFilters = (filters: [string, string[]][]): FilterGroup => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: filters.map(([key, values]) => ({
    key: [key],
    values,
    operator: FilterOperator.Eq,
    mode: FilterMode.Or,
  })),
});

/**
 * Create a PIR with pirAdd and parse it.
 *
 * @param name The name of the PIR.
 * @param criteria The criteria of the PIR.
 * @returns The stored PIR and the parsed PIR.
 */
const addPir = async (name: string, criteria: PirAddInput['pir_criteria']) => {
  const stored = await pirAdd(
    testContext,
    ADMIN_USER,
    {
      name: `${PREFIX} ${name}`,
      pir_type: PirType.ThreatLandscape,
      pir_rescan_days: 0,
      pir_filters: buildFilters([]),
      pir_criteria: criteria,
    },
  ) as BasicStoreEntityPir;
  resetCacheForEntity(ENTITY_TYPE_PIR);

  return {
    stored,
    parsed: parsePir(stored),
  };
};

/**
 * Build the state of a scan that starts.
 *
 * @param periodStart The start of the period (ISO date).
 * @returns The state.
 */
const newState = (periodStart: string): PirRescanState => ({
  ...newPirRescanState(periodStart),
  status: 'running',
});

/**
 * Build hooks recording what a scan publishes: the entries passed to publish, flattened in call order, and the
 * number of publish calls. Each call counts as one message pushed.
 *
 * @param stopFrom The call of shouldStop from which it answers true, none when omitted.
 * @returns The hooks and what they recorded.
 */
const recordingHooks = (stopFrom?: number) => {
  const published: PirDecisionInput[] = [];
  const saved: PirRescanState[] = [];
  let stopCalls = 0;

  return {
    published,
    saved,
    hooks: {
      publish: async (inputs: PirDecisionInput[]) => {
        published.push(...inputs);

        return 1;
      },
      save: async (state: PirRescanState) => {
        saved.push({ ...state });
      },
      shouldStop: async () => {
        stopCalls += 1;

        return stopFrom !== undefined && stopCalls >= stopFrom;
      },
    },
  };
};

/**
 * Keep the entries published for a source.
 *
 * @param published The published entries.
 * @param sourceId The source.
 * @returns The entries of the source.
 */
const publishedFor = (published: PirDecisionInput[], sourceId: string) => published.filter((input) => input.sourceId === sourceId);

/**
 * Give the criterion ids flagged by the entries published for a source.
 *
 * @param published The published entries.
 * @param sourceId The source.
 * @returns The flagged criterion ids, sorted.
 */
const flaggedFor = (published: PirDecisionInput[], sourceId: string) => publishedFor(published, sourceId)
  .flatMap((input) => input.explanations.map((explanation) => explanation.criterion_id))
  .sort();

/**
 * Give the criterion ids unflagged by the entries published for a source.
 *
 * @param published The published entries.
 * @param sourceId The source.
 * @returns The unflagged criterion ids, sorted.
 */
const unflaggedFor = (published: PirDecisionInput[], sourceId: string) => publishedFor(published, sourceId)
  .flatMap((input) => input.unflagCriterionIds)
  .sort();

describe('Pir rescan: runPirScan()', () => {
  let m1: BasicStoreEntity;
  let m2: BasicStoreEntity;
  let m3: BasicStoreEntity;
  let a1: BasicStoreEntity;
  let a1UsesM1: BasicStoreRelation;
  let a1UsesM3: BasicStoreRelation;
  const storedPirs: BasicStoreEntityPir[] = [];
  let past: string;
  let future: string;

  /**
   * The criteria of the scanned PIRs: C1 = entity malware_types spyware, C2 = A1 uses the entity to flag.
   *
   * @returns The criteria.
   */
  const scanCriteria = (): PirAddInput['pir_criteria'] => [
    {
      name: 'C1',
      weight: 1,
      entity_types_to_flag: [ENTITY_TYPE_MALWARE],
      mode: FilterMode.And,
      rules: [{
        kind: PirRuleKind.Entity,
        filters: buildFilters([['malware_types', ['spyware']]]),
      }],
    },
    {
      name: 'C2',
      weight: 1,
      entity_types_to_flag: [ENTITY_TYPE_MALWARE],
      mode: FilterMode.And,
      rules: [{
        kind: PirRuleKind.Relationship,
        relationship_side: PirRelationshipSide.To,
        filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
      }],
    },
  ];

  /**
   * Create a PIR on the scan criteria and keep it for the clean up.
   *
   * @param name The name of the PIR.
   * @returns The parsed PIR and the ids of its two criteria.
   */
  const addScanPir = async (name: string) => {
    const { stored, parsed } = await addPir(name, scanCriteria());
    storedPirs.push(stored);

    return {
      pir: parsed,
      c1Id: parsed.pir_criteria[0].id,
      c2Id: parsed.pir_criteria[1].id,
    };
  };

  /**
   * Apply, as the live manager would, the flag of a criterion on a source.
   *
   * @param pir The PIR.
   * @param sourceId The source.
   * @param criterionId The criterion.
   * @param dependencyIds The elements explaining the flag.
   */
  const applyFlag = async (pir: ParsedPir, sourceId: string, criterionId: string, dependencyIds: string[]) => {
    await pirApplyDecisions(
      testContext,
      PIR_MANAGER_USER,
      pir.id,
      [{
        sourceId,
        explanations: [{
          criterion_id: criterionId,
          dependencies: dependencyIds.map((id) => ({ element_id: id, author_id: null })),
        }],
        unflagCriterionIds: [],
      }],
    );
  };

  beforeAll(async () => {
    // PIRs are an Enterprise Edition feature.
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    m1 = await createEntity(
      testContext,
      ADMIN_USER,
      {
        name: `${PREFIX} M1`,
        malware_types: ['spyware'],
      },
      ENTITY_TYPE_MALWARE,
    );
    m2 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M2` }, ENTITY_TYPE_MALWARE);
    m3 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} M3` }, ENTITY_TYPE_MALWARE);
    a1 = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} A1` }, ENTITY_TYPE_INTRUSION_SET);
    a1UsesM1 = await createRelation(
      testContext,
      ADMIN_USER,
      {
        fromId: a1.id,
        toId: m1.id,
        relationship_type: 'uses',
      },
    );
    a1UsesM3 = await createRelation(
      testContext,
      ADMIN_USER,
      {
        fromId: a1.id,
        toId: m3.id,
        relationship_type: 'uses',
      },
    );
    past = new Date(Date.now() - HOUR_MS).toISOString();
    future = new Date(Date.now() + HOUR_MS).toISOString();
  });

  afterAll(async () => {
    for (const stored of storedPirs) {
      await deletePir(testContext, ADMIN_USER, stored.id);
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
    // Deleting the entities deletes their relationships. Skipped when beforeAll failed before creating them.
    const created: [BasicStoreEntity | undefined, string][] = [
      [m1, ENTITY_TYPE_MALWARE],
      [m2, ENTITY_TYPE_MALWARE],
      [m3, ENTITY_TYPE_MALWARE],
      [a1, ENTITY_TYPE_INTRUSION_SET],
    ];
    for (const [entity, type] of created) {
      if (entity) {
        await deleteElementById(testContext, ADMIN_USER, entity.id, type);
      }
    }
    vi.restoreAllMocks();
  });

  it('flags entities to flag whose evidence is in the period, not the older ones', async () => {
    const { pir, c1Id, c2Id } = await addScanPir('period pir');

    const late = recordingHooks();
    const lateRun = await runPirScan(testContext, pir, newState(future), late.hooks);

    expect(lateRun.stopped).toBe(false);
    expect(flaggedFor(late.published, m1.id)).toEqual([]);
    expect(lateRun.state.flagged).toBe(0);
    expect(lateRun.state.out_of_period).toBeGreaterThanOrEqual(3);
    expect(lateRun.state.step).toBe(lateRun.state.step_count);

    const early = recordingHooks();
    const earlyRun = await runPirScan(testContext, pir, newState(past), early.hooks);

    expect(flaggedFor(early.published, m1.id)).toEqual([c1Id, c2Id].sort());
    expect(flaggedFor(early.published, m3.id)).toEqual([c2Id]);
    expect(flaggedFor(early.published, m2.id)).toEqual([]);
    expect(early.published.every((input) => input.fromRescan === true)).toBe(true);
    // The scan lists every malware of the shared dataset: others may be flagged or checked too, hence >=.
    expect(earlyRun.state.flagged).toBeGreaterThanOrEqual(3);
    expect(earlyRun.state.checked).toBeGreaterThanOrEqual(3);
    expect(early.saved[early.saved.length - 1]).toEqual(earlyRun.state);
  });

  it('refreshes an explained pair whose evidence is out of the period', async () => {
    const { pir, c2Id } = await addScanPir('refresh pir');
    // C2 of M1 stored with a stale explanation (A1 instead of the relationship).
    await applyFlag(pir, m1.id, c2Id, [a1.id]);

    const hooks = recordingHooks();
    const { state } = await runPirScan(testContext, pir, newState(future), hooks.hooks);

    expect(state.refreshed).toBe(1);
    expect(publishedFor(hooks.published, m1.id)).toEqual([{
      sourceId: m1.id,
      explanations: [{
        criterion_id: c2Id,
        dependencies: [{ element_id: a1UsesM1.id, author_id: null }],
      }],
      unflagCriterionIds: [],
      seenExplanations: [{
        criterion_id: c2Id,
        dependencies: [{ element_id: a1.id, author_id: null }],
      }],
      seenUnexplainedCriterionIds: [],
      fromRescan: true,
    }]);
  });

  it('a new criterion on a flagged entity is gated by the period', async () => {
    const { pir, c1Id, c2Id } = await addScanPir('gated pir');
    await applyFlag(pir, m1.id, c1Id, [m1.id]);

    const hooks = recordingHooks();
    const { state } = await runPirScan(testContext, pir, newState(future), hooks.hooks);

    expect(flaggedFor(hooks.published, m1.id)).not.toContain(c2Id);
    expect(flaggedFor(hooks.published, m1.id)).not.toContain(c1Id);
    expect(unflaggedFor(hooks.published, m1.id)).toEqual([]);
    // C1 of M1 is read by its entity step, then by the flagged step.
    expect(state.unchanged).toBe(2);
    expect(state.out_of_period).toBeGreaterThanOrEqual(1);
  });

  it('unflags an entity whose only evidence was deleted while no event reached the PIR', async () => {
    const { pir, c2Id } = await addScanPir('unflag pir');
    await applyFlag(pir, m3.id, c2Id, [a1UsesM3.id]);
    const stored = await fullRelationsList<BasicStoreRelationPir>(
      testContext,
      ADMIN_USER,
      RELATION_IN_PIR,
      {
        fromId: m3.id,
        toId: pir.id,
      },
    );
    expect(stored).toHaveLength(1);
    // The PIR manager is not started by the integration tests: the deletion reaches no PIR.
    await deleteElementById(testContext, ADMIN_USER, a1UsesM3.id, 'uses');

    const hooks = recordingHooks();
    const { state } = await runPirScan(testContext, pir, newState(past), hooks.hooks);

    expect(publishedFor(hooks.published, m3.id)).toEqual([{
      sourceId: m3.id,
      explanations: [],
      unflagCriterionIds: [c2Id],
      seenExplanations: [{
        criterion_id: c2Id,
        dependencies: [{ element_id: a1UsesM3.id, author_id: null }],
      }],
      seenUnexplainedCriterionIds: [],
      fromRescan: true,
    }]);
    expect(state.unflagged).toBe(1);
  });

  it('unflags an entity that no longer matches the entity filters of its criterion, through the flagged step', async () => {
    // C1 lists the spyware malware only: M2 is not one, so only the flagged step reads it.
    const { stored, parsed: entityPir } = await addPir('flagged pir', [scanCriteria()[0]]);
    storedPirs.push(stored);
    const c1Id = entityPir.pir_criteria[0].id;
    await applyFlag(entityPir, m2.id, c1Id, [m2.id]);

    const hooks = recordingHooks();
    const { state } = await runPirScan(testContext, entityPir, newState(past), hooks.hooks);

    expect(state.step_count).toBe(2);
    expect(publishedFor(hooks.published, m2.id)).toEqual([{
      sourceId: m2.id,
      explanations: [],
      unflagCriterionIds: [c1Id],
      seenExplanations: [{
        criterion_id: c1Id,
        dependencies: [{ element_id: m2.id, author_id: null }],
      }],
      seenUnexplainedCriterionIds: [],
      fromRescan: true,
    }]);
    expect(state.unflagged).toBe(1);
    // The flagged step lists the only flagged source: it is checked once, after the whole entity step.
    const flaggedStepStart = hooks.saved.find((saved) => saved.step === 1);
    expect(flaggedStepStart).toBeDefined();
    expect(state.checked - (flaggedStepStart?.checked ?? 0)).toBe(1);
  });

  /**
   * Create a PIR whose only criterion is an entity rule on the names of M1 and M2: its entity step lists M1 then M2,
   * in creation order, then its flagged step lists the flagged ones.
   *
   * @param name The name of the PIR.
   * @returns The parsed PIR.
   */
  const addNamePir = async (name: string) => {
    const { stored, parsed } = await addPir(
      name,
      [{
        name: 'By name',
        weight: 1,
        entity_types_to_flag: [ENTITY_TYPE_MALWARE],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Entity,
          filters: buildFilters([['name', [m1.name, m2.name]]]),
        }],
      }],
    );
    storedPirs.push(stored);

    return parsed;
  };

  it('resumes from the saved step and cursor', async () => {
    const namePir = await addNamePir('resume pir');
    await applyFlag(namePir, m1.id, namePir.pir_criteria[0].id, [m1.id]);

    const initial = newState(past);
    const full = recordingHooks();
    const fullRun = await runPirScan(testContext, namePir, initial, full.hooks, { pageSize: 1 });
    expect(fullRun.state.step_count).toBe(2);

    const firstRun = recordingHooks(2);
    const stoppedRun = await runPirScan(testContext, namePir, initial, firstRun.hooks, { pageSize: 1 });
    expect(stoppedRun.stopped).toBe(true);
    expect(stoppedRun.state.step).toBe(0);
    expect(stoppedRun.state.after).not.toBeNull();
    expect(stoppedRun.state.checked).toBe(1);

    const secondRun = recordingHooks();
    const resumedRun = await runPirScan(testContext, namePir, { ...stoppedRun.state }, secondRun.hooks, { pageSize: 1 });

    expect(resumedRun.stopped).toBe(false);
    // The pages before the saved cursor are not read again: the two runs together do what the full run does.
    expect(resumedRun.state).toEqual(fullRun.state);
    expect([...firstRun.published, ...secondRun.published]).toEqual(full.published);
  });

  it('a cursor between two entities created at the same time skips neither, even when the standard id of one changes', async () => {
    const x = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} same date X` }, ENTITY_TYPE_MALWARE);
    const y = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} same date Y` }, ENTITY_TYPE_MALWARE);
    try {
      const yStored = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, y.id) as BasicStoreEntity;
      await elReplace(testContext, yStored._index, y.internal_id, { doc: { created_at: x.created_at } });
      const { stored, parsed } = await addPir('same date pir', [{
        name: 'X or Y',
        weight: 1,
        entity_types_to_flag: [ENTITY_TYPE_MALWARE],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Entity,
          filters: buildFilters([['id', [x.id, y.id]]]),
        }],
      }]);
      storedPirs.push(stored);
      const { published, hooks } = recordingHooks();
      let changed = false;

      await runPirScan(testContext, parsed, newState(past), {
        ...hooks,
        publish: async (inputs) => {
          if (!changed) {
            // Once the first page is published, the other entity is renamed: the standard id of a malware comes from
            // its name, the new name is one giving a standard id sorted before the one of the first page.
            changed = true;
            const [first, other] = inputs[0].sourceId === x.id ? [x, y] : [y, x];
            let index = 0;
            while (generateStandardId(ENTITY_TYPE_MALWARE, { name: `${PREFIX} same date renamed ${index}` }) >= first.standard_id) {
              index += 1;
            }
            await patchAttribute(testContext, ADMIN_USER, other.id, ENTITY_TYPE_MALWARE, { name: `${PREFIX} same date renamed ${index}` });
          }

          return hooks.publish(inputs);
        },
      }, { pageSize: 1 });

      expect(published.map(({ sourceId }) => sourceId).sort()).toEqual([x.id, y.id].sort());
    } finally {
      await deleteElementById(testContext, ADMIN_USER, x.id, ENTITY_TYPE_MALWARE);
      await deleteElementById(testContext, ADMIN_USER, y.id, ENTITY_TYPE_MALWARE);
    }
  });

  it('keeps the flag of an entity to flag whose evaluation fails', async () => {
    const namePir = await addNamePir('failing pir');
    const criterionId = namePir.pir_criteria[0].id;
    // Both flagged: the flagged step lists them together, so the evaluation of M2 still goes through.
    await applyFlag(namePir, m1.id, criterionId, [m1.id]);
    await applyFlag(namePir, m2.id, criterionId, [m2.id]);
    const originalEvaluateRule = evaluateModule.evaluateRule;
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      const [, , , , , candidates] = args;
      if (candidates.some((candidate) => candidate.id === m1.id)) {
        throw FunctionalError('Evaluation failure for the test');
      }

      return originalEvaluateRule(...args);
    });
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    try {
      const hooks = recordingHooks();
      const { state } = await runPirScan(testContext, namePir, newState(past), hooks.hooks);

      expect(publishedFor(hooks.published, m1.id)).toEqual([]);
      expect(state.unflagged).toBe(0);
      // M2 is read by the entity step, then by the flagged step.
      expect(state.unchanged).toBe(2);
      expect(warnSpy).toHaveBeenCalledWith(
        '[PIR] Rescan pairs skipped, their evaluation failed',
        expect.objectContaining({
          pirId: namePir.id,
          skipped: 1,
        }),
      );
    } finally {
      evaluateSpy.mockRestore();
      errorSpy.mockRestore();
      warnSpy.mockRestore();
    }
  });

  it('waits for room before evaluating each chunk', async () => {
    const namePir = await addNamePir('throttled pir');
    await applyFlag(namePir, m1.id, namePir.pir_criteria[0].id, [m1.id]);
    const calls: string[] = [];
    const originalEvaluateRule = evaluateModule.evaluateRule;
    const evaluateSpy = vi.spyOn(evaluateModule, 'evaluateRule').mockImplementation(async (...args) => {
      calls.push('evaluate');

      return originalEvaluateRule(...args);
    });
    try {
      const { hooks } = recordingHooks();
      await runPirScan(
        testContext,
        namePir,
        newState(past),
        {
          ...hooks,
          waitForRoom: async () => {
            calls.push('wait');
          },
        },
        { pageSize: 1 },
      );

      // Pages of one entity to flag: M1 then M2 in the entity step, M1 in the flagged step.
      const collapsed = calls.filter((call, index) => index === 0 || call !== calls[index - 1]);
      expect(collapsed).toEqual(['wait', 'evaluate', 'wait', 'evaluate', 'wait', 'evaluate']);
    } finally {
      evaluateSpy.mockRestore();
    }
  });

  it('builds the rule profiles once for the scan, not on each page', async () => {
    const namePir = await addNamePir('profiles pir');
    const evaluateSpy = vi.spyOn(engineModule, 'evaluatePirEntitiesToFlag');
    try {
      const { hooks } = recordingHooks();
      await runPirScan(testContext, namePir, newState(past), hooks, { pageSize: 1 });

      // Pages of one entity to flag: M1 then M2 in the entity step, each evaluated with the same profiles.
      const profiles = evaluateSpy.mock.calls.map((call) => call[2]);
      expect(profiles.length).toBeGreaterThan(1);
      expect(profiles[0]).toBeInstanceOf(Map);
      expect(profiles.every((pageProfiles) => pageProfiles === profiles[0])).toBe(true);
    } finally {
      evaluateSpy.mockRestore();
    }
  });

  it('reads the stored explanations before evaluating: an unflag carries what was stored then, not a live write', async () => {
    const { pir, c1Id } = await addScanPir('live during evaluation pir');
    // M2 matches no criterion; it is explained for C1 by itself (X), so the flagged step evaluates it for C1.
    await applyFlag(pir, m2.id, c1Id, [m2.id]);
    const originalEvaluate = engineModule.evaluatePirEntitiesToFlag;
    let rewritten = false;
    // While the scan evaluates M2 for C1, a live write explains it by M1 instead (Y).
    const evaluateSpy = vi.spyOn(engineModule, 'evaluatePirEntitiesToFlag').mockImplementation(async (...args) => {
      const result = await originalEvaluate(...args);
      const [, stepPir, , entitiesToFlag] = args;
      const evaluatesC1 = stepPir.pir_criteria.some((criterion) => criterion.id === c1Id);
      if (!rewritten && evaluatesC1 && entitiesToFlag.some((entityToFlag) => entityToFlag.id === m2.id)) {
        rewritten = true;
        await applyFlag(pir, m2.id, c1Id, [m1.id]);
      }

      return result;
    });
    try {
      const { published, hooks } = recordingHooks();
      await runPirScan(testContext, pir, newState(past), hooks);

      expect(rewritten).toBe(true);
      // The unflag carries X: the guard skips it, since Y is stored now.
      expect(publishedFor(published, m2.id)).toEqual([expect.objectContaining({
        unflagCriterionIds: [c1Id],
        seenExplanations: [{
          criterion_id: c1Id,
          dependencies: [{ element_id: m2.id, author_id: null }],
        }],
      })]);
    } finally {
      evaluateSpy.mockRestore();
    }
  });

  it('stops before the next page when shouldStop is true', async () => {
    const { pir } = await addScanPir('stop pir');
    const { published, hooks } = recordingHooks(1);

    const { state, stopped } = await runPirScan(testContext, pir, newState(past), hooks);

    expect(stopped).toBe(true);
    expect(published).toEqual([]);
    expect(state.checked).toBe(0);
    expect(state.step).toBe(0);
    expect(state.after).toBeNull();
  });
});
