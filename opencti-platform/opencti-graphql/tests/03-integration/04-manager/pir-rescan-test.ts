import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { createEntity, createRelation, deleteElementById, patchAttribute } from '../../../src/database/middleware';
import { fullRelationsList, internalLoadById } from '../../../src/database/middleware-loader';
import { resetCacheForEntity } from '../../../src/database/cache';
import { deletePir, pirAdd } from '../../../src/modules/pir/pir-domain';
import { pirApplyDecisions } from '../../../src/modules/pir/pir-apply-decisions';
import { parsePir } from '../../../src/modules/pir/pir-utils';
import { PIR_MANAGER_USER } from '../../../src/utils/access';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';
import { type FilterGroup, FilterMode, FilterOperator, type PirAddInput, type PirDecisionInput, PirRuleKind, PirSubjectSide } from '../../../src/generated/graphql';
import { ENTITY_TYPE_INTRUSION_SET, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { RELATION_IN_PIR } from '../../../src/schema/internalRelationship';
import { ENTITY_TYPE_PIR, type BasicStoreEntityPir, type BasicStoreRelationPir, type ParsedPir } from '../../../src/modules/pir/pir-types';
import type { BasicStoreEntity, BasicStoreRelation } from '../../../src/types/store';
import type { PirRescanMode, PirRescanState } from '../../../src/modules/pir/rescan/pir-rescan-types';
import { runPirScan } from '../../../src/modules/pir/rescan/pir-rescan';

const PREFIX = 'pir-rescan';

/**
 * Build a filter group whose filters are AND-ed, each filter given as [key, values, operator?].
 *
 * @param filters The filters of the group.
 * @returns A filter group.
 */
const buildFilters = (filters: [string, string[], FilterOperator?][]): FilterGroup => ({
  mode: FilterMode.And,
  filterGroups: [],
  filters: filters.map(([key, values, operator]) => ({
    key: [key],
    values,
    operator: operator ?? FilterOperator.Eq,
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
 * @param startDate The start date of the period, null for none.
 * @param mode 'recheck' to re-check the flagged entities.
 * @returns The state.
 */
const newState = (startDate: string | null, mode: PirRescanMode = 'flag'): PirRescanState => ({
  status: 'running',
  mode,
  start_date: startDate,
  requested_at: new Date().toISOString(),
  started_at: new Date().toISOString(),
  ended_at: null,
  step: 0,
  after: null,
  expected: 0,
  processed: 0,
  flagged: 0,
  decisions: 0,
  published: 0,
  unchanged: 0,
  out_of_period: 0,
  removed: 0,
  removed_ids: [],
  error: null,
});

/**
 * Build hooks recording what a scan publishes and saves: the decisions passed to publish, flattened in call order,
 * and the number of publish calls. Each call counts as one message pushed.
 *
 * @param stopFrom The call of shouldStop from which it answers true, none when omitted.
 * @returns The hooks and what they recorded.
 */
const recordingHooks = (stopFrom?: number) => {
  const published: PirDecisionInput[] = [];
  let calls = 0;
  const saved: PirRescanState[] = [];
  let stopCalls = 0;

  return {
    published,
    saved,
    getCalls: () => calls,
    hooks: {
      publish: async (inputs: PirDecisionInput[]) => {
        published.push(...inputs);
        calls += 1;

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
 * Give the criterion ids of the inputs published for a source, one list per input.
 *
 * @param published The published inputs.
 * @param sourceId The source.
 * @returns The criterion ids, per input.
 */
const criteriaPublishedFor = (published: PirDecisionInput[], sourceId: string) => published
  .filter((input) => input.sourceId === sourceId)
  .map((input) => input.explanations.map((explanation) => explanation.criterion_id));

describe('Pir rescan: runPirScan()', () => {
  let m1: BasicStoreEntity;
  let m2: BasicStoreEntity;
  let a1: BasicStoreEntity;
  let a1UsesM1: BasicStoreRelation;
  const storedPirs: BasicStoreEntityPir[] = [];
  let pir: ParsedPir;
  let c1Id: string;
  let c2Id: string;

  /**
   * The criteria of the scanned PIRs: C1 = entity malware_types spyware, C2 = A1 uses the subject.
   *
   * @returns The criteria.
   */
  const scanCriteria = (): PirAddInput['pir_criteria'] => [
    {
      weight: 1,
      subject_types: [ENTITY_TYPE_MALWARE],
      mode: FilterMode.And,
      rules: [{
        kind: PirRuleKind.Entity,
        filters: buildFilters([['malware_types', ['spyware']]]),
      }],
    },
    {
      weight: 1,
      subject_types: [ENTITY_TYPE_MALWARE],
      mode: FilterMode.And,
      rules: [{
        kind: PirRuleKind.Relationship,
        subject_side: PirSubjectSide.To,
        filters: buildFilters([['entity_type', ['uses']], ['fromId', [a1.id]]]),
      }],
    },
  ];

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

    const { stored, parsed } = await addPir('stored pir', scanCriteria());
    storedPirs.push(stored);
    pir = parsed;
    [c1Id, c2Id] = pir.pir_criteria.map((criterion) => criterion.id);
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
      [a1, ENTITY_TYPE_INTRUSION_SET],
    ];
    for (const [entity, type] of created) {
      if (entity) {
        await deleteElementById(testContext, ADMIN_USER, entity.id, type);
      }
    }
    vi.restoreAllMocks();
  });

  it('a full scan publishes one decision per step for M1 and nothing for M2', async () => {
    const { published, saved, getCalls, hooks } = recordingHooks();

    const { state, stopped } = await runPirScan(testContext, pir, newState(null), hooks);

    expect(stopped).toBe(false);
    expect(criteriaPublishedFor(published, m1.id)).toEqual([[c1Id], [c2Id]]);
    expect(published.filter((input) => input.sourceId === m1.id)).toEqual([
      {
        sourceId: m1.id,
        explanations: [{ criterion_id: c1Id, dependencies: [{ element_id: m1.id, author_id: null }], scoring_rule_ids: [] }],
        unflagCriterionIds: [],
      },
      {
        sourceId: m1.id,
        explanations: [{ criterion_id: c2Id, dependencies: [{ element_id: a1UsesM1.id, author_id: null }], scoring_rule_ids: [] }],
        unflagCriterionIds: [],
      },
    ]);
    expect(criteriaPublishedFor(published, m2.id)).toEqual([]);
    expect(state.step).toBe(2);
    expect(state.after).toBeNull();
    expect(state.processed).toBeGreaterThanOrEqual(3);
    expect(state.expected).toBeGreaterThanOrEqual(state.processed);
    expect(state.flagged).toBeGreaterThanOrEqual(2);
    expect(state.decisions).toBe(published.length);
    expect(state.decisions).toBeGreaterThanOrEqual(2);
    expect(state.published).toBe(getCalls());
    expect(state.published).toBeGreaterThanOrEqual(1);
    expect(saved.length).toBeGreaterThan(0);
    expect(saved[saved.length - 1]).toEqual(state);
  });

  it('applied in turn, both explanations land on M1, and a second scan sends nothing for it (R6)', async () => {
    const first = recordingHooks();
    await runPirScan(testContext, pir, newState(null), first.hooks);
    await pirApplyDecisions(
      testContext,
      PIR_MANAGER_USER,
      pir.id,
      first.published.filter(({ sourceId }) => sourceId === m1.id),
    );

    const inPirs = await fullRelationsList<BasicStoreRelationPir>(
      testContext,
      ADMIN_USER,
      RELATION_IN_PIR,
      {
        fromId: m1.id,
        toId: pir.id,
      },
    );
    expect(inPirs).toHaveLength(1);
    expect(inPirs[0].pir_explanation.map((explanation) => explanation.criterion.id).sort()).toEqual([c1Id, c2Id].sort());

    const second = recordingHooks();
    const { state } = await runPirScan(testContext, pir, newState(null), second.hooks);

    expect(criteriaPublishedFor(second.published, m1.id)).toEqual([]);
    expect(state.unchanged).toBeGreaterThanOrEqual(2);
    expect(state.decisions).toBe(0);
    expect(state.published).toBe(0);
  });

  it('shouldStop true stops the scan before its first page', async () => {
    const { published, hooks } = recordingHooks(1);

    const { state, stopped } = await runPirScan(testContext, pir, newState(null), hooks);

    expect(stopped).toBe(true);
    expect(published).toEqual([]);
    expect(state.processed).toBe(0);
    expect(state.step).toBe(0);
    expect(state.after).toBeNull();
  });

  it('a resumed scan does not list again the entity listed before it stopped, even updated meanwhile', async () => {
    // A PIR whose only step lists M1 then M2, in creation order.
    const {
      stored,
      parsed: namePir,
    } = await addPir(
      'resume pir',
      [{
        weight: 1,
        subject_types: [ENTITY_TYPE_MALWARE],
        mode: FilterMode.And,
        rules: [{
          kind: PirRuleKind.Entity,
          filters: buildFilters([['name', [m1.name, m2.name]]]),
        }],
      }],
    );
    storedPirs.push(stored);
    const full = recordingHooks();
    const fullRun = await runPirScan(testContext, namePir, newState(null), full.hooks, { pageSize: 1 });
    expect(fullRun.state.processed).toBe(2);
    expect(full.published.map(({ sourceId }) => sourceId)).toEqual([m1.id, m2.id]);

    const firstRun = recordingHooks(2);
    const stoppedRun = await runPirScan(testContext, namePir, newState(null), firstRun.hooks, { pageSize: 1 });

    expect(stoppedRun.stopped).toBe(true);
    expect(stoppedRun.state.step).toBe(0);
    expect(stoppedRun.state.after).not.toBeNull();
    expect(firstRun.published.map(({ sourceId }) => sourceId)).toEqual([m1.id]);

    // M1 is updated between the two runs: listing by creation date, the resumed scan does not list it again.
    await patchAttribute(testContext, ADMIN_USER, m1.id, ENTITY_TYPE_MALWARE, { description: `${PREFIX} updated` });
    const secondRun = recordingHooks();
    const resumedRun = await runPirScan(testContext, namePir, { ...stoppedRun.state }, secondRun.hooks, { pageSize: 1 });

    expect(resumedRun.stopped).toBe(false);
    expect(secondRun.published.map(({ sourceId }) => sourceId)).toEqual([m2.id]);
    expect(resumedRun.state.processed).toBe(fullRun.state.processed);
    expect(resumedRun.state.expected).toBe(fullRun.state.expected);
  });

  it('period: only matches with evidence updated since the start date are published (R1, ruling R2-1)', async () => {
    // A PIR whose matches are not flagged yet: skip-unchanged cannot hide the period check.
    const { stored, parsed: periodPir } = await addPir('period pir', scanCriteria());
    storedPirs.push(stored);
    // Every write on the fixture happened before: reload to make sure, then start after the last one.
    const reloadedM1 = await internalLoadById<BasicStoreEntity>(testContext, ADMIN_USER, m1.id);
    const after = new Date(Date.now() + 1000).toISOString();
    expect(new Date(reloadedM1.updated_at).getTime()).toBeLessThan(new Date(after).getTime());

    const late = recordingHooks();
    const lateRun = await runPirScan(testContext, periodPir, newState(after), late.hooks);

    expect(criteriaPublishedFor(late.published, m1.id)).toEqual([]);
    expect(lateRun.state.out_of_period).toBeGreaterThanOrEqual(2);

    const before = new Date(Date.now() - 3600 * 1000).toISOString();
    const early = recordingHooks();
    await runPirScan(testContext, periodPir, newState(before), early.hooks);

    expect(criteriaPublishedFor(early.published, m1.id)).toEqual([[periodPir.pir_criteria[0].id], [periodPir.pir_criteria[1].id]]);
  });
});

describe('Pir rescan: re-check of the flagged entities', () => {
  let e: BasicStoreEntity;
  let a: BasicStoreEntity;
  let aUsesE: BasicStoreRelation;
  const storedPirs: BasicStoreEntityPir[] = [];

  // X: E is a ransomware. Y: A uses E. Z: matches nothing (backdoor).
  const X = () => ({
    weight: 1,
    subject_types: [ENTITY_TYPE_MALWARE],
    mode: FilterMode.And,
    rules: [{ kind: PirRuleKind.Entity, filters: buildFilters([['malware_types', ['ransomware']]]) }],
  });
  const Y = () => ({
    weight: 1,
    subject_types: [ENTITY_TYPE_MALWARE],
    mode: FilterMode.And,
    rules: [{
      kind: PirRuleKind.Relationship,
      subject_side: PirSubjectSide.To,
      filters: buildFilters([['entity_type', ['uses']], ['fromId', [a.id]]]),
    }],
  });
  const Z = () => ({
    weight: 1,
    subject_types: [ENTITY_TYPE_MALWARE],
    mode: FilterMode.And,
    rules: [{ kind: PirRuleKind.Entity, filters: buildFilters([['malware_types', ['backdoor']]]) }],
  });

  /**
   * Create a PIR, kept for the cleanup.
   *
   * @param name The name.
   * @param criteria The criteria.
   * @returns The stored PIR.
   */
  const createPir = async (name: string, criteria: PirAddInput['pir_criteria']) => {
    const { stored } = await addPir(`recheck ${name}`, criteria);
    storedPirs.push(stored);

    return stored;
  };

  /**
   * Replace the stored criteria of a PIR, as an edit does, and give the PIR parsed again.
   *
   * @param pirId The PIR.
   * @param criteria The stored criteria.
   * @returns The PIR, parsed.
   */
  const replaceCriteria = async (pirId: string, criteria: BasicStoreEntityPir['pir_criteria']) => {
    await patchAttribute(testContext, ADMIN_USER, pirId, ENTITY_TYPE_PIR, { pir_criteria: criteria });
    resetCacheForEntity(ENTITY_TYPE_PIR);

    return parsePir(await internalLoadById<BasicStoreEntityPir>(testContext, ADMIN_USER, pirId));
  };

  /**
   * Flag E for criteria of a PIR through the decisions worker.
   *
   * @param pirId The PIR.
   * @param explanations The criterion id and the dependency of each explanation.
   */
  const flagE = async (pirId: string, explanations: [string, string][]) => {
    await pirApplyDecisions(testContext, PIR_MANAGER_USER, pirId, [{
      sourceId: e.id,
      explanations: explanations.map(([criterionId, elementId]) => ({
        criterion_id: criterionId,
        dependencies: [{ element_id: elementId, author_id: null }],
        scoring_rule_ids: [],
      })),
      unflagCriterionIds: [],
    }]);
  };

  /**
   * Load the in-pir relationship of E to a PIR.
   *
   * @param pirId The PIR.
   * @returns The relationship, undefined when E is not flagged.
   */
  const inPirOfE = async (pirId: string) => {
    const inPirs = await fullRelationsList<BasicStoreRelationPir>(testContext, ADMIN_USER, RELATION_IN_PIR, { fromId: e.id, toId: pirId });

    return inPirs[0];
  };

  /**
   * Run a re-check scan and apply what it publishes.
   *
   * @param pir The PIR, parsed.
   * @param startDate The start of the period.
   * @returns The state reached and the published decisions.
   */
  const recheck = async (pir: ParsedPir, startDate: string | null) => {
    const { published, hooks } = recordingHooks();
    const { state, stopped } = await runPirScan(testContext, pir, newState(startDate, 'recheck'), hooks);
    expect(stopped).toBe(false);
    if (published.length > 0) {
      await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, published);
    }

    return { state, published };
  };

  beforeAll(async () => {
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);

    e = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} recheck E`, malware_types: ['ransomware'] }, ENTITY_TYPE_MALWARE);
    a = await createEntity(testContext, ADMIN_USER, { name: `${PREFIX} recheck A` }, ENTITY_TYPE_INTRUSION_SET);
    aUsesE = await createRelation(testContext, ADMIN_USER, { fromId: a.id, toId: e.id, relationship_type: 'uses' });
  });

  afterAll(async () => {
    for (const stored of storedPirs) {
      await deletePir(testContext, ADMIN_USER, stored.id);
    }
    resetCacheForEntity(ENTITY_TYPE_PIR);
    if (e) {
      await deleteElementById(testContext, ADMIN_USER, e.id, ENTITY_TYPE_MALWARE);
    }
    if (a) {
      await deleteElementById(testContext, ADMIN_USER, a.id, ENTITY_TYPE_INTRUSION_SET);
    }
    vi.restoreAllMocks();
  });

  it('unflags E once the criterion that flagged it is removed', async () => {
    const stored = await createPir('removed criterion', [X()]);
    const xId = stored.pir_criteria[0].id;
    await flagE(stored.id, [[xId, e.id]]);
    expect(await inPirOfE(stored.id)).toBeDefined();
    const other = await createPir('removed criterion new criteria', [Z()]);

    const pir = await replaceCriteria(stored.id, other.pir_criteria);
    const { state, published } = await recheck(pir, null);

    expect(published.filter(({ sourceId }) => sourceId === e.id)).toEqual([
      { sourceId: e.id, explanations: [], unflagCriterionIds: [xId] },
    ]);
    expect(state.removed).toBe(1);
    expect(state.removed_ids).toEqual([e.id]);
    expect(await inPirOfE(stored.id)).toBeUndefined();
  });

  it('a creation scan never unflags E', async () => {
    const stored = await createPir('creation scan', [X()]);
    await flagE(stored.id, [[stored.pir_criteria[0].id, e.id]]);
    const other = await createPir('creation scan new criteria', [Z()]);

    const pir = await replaceCriteria(stored.id, other.pir_criteria);
    const { published, hooks } = recordingHooks();
    const { state } = await runPirScan(testContext, pir, newState(null), hooks);

    expect(published.filter(({ sourceId }) => sourceId === e.id)).toEqual([]);
    expect(state.removed).toBe(0);
  });

  it('re-checks E flagged long before the period: kept with its new score while it still matches (ruling 7)', async () => {
    const stored = await createPir('period kept', [X(), Y()]);
    const [xId, yId] = stored.pir_criteria.map((criterion) => criterion.id);
    await flagE(stored.id, [[xId, e.id], [yId, aUsesE.id]]);
    const other = await createPir('period kept new criteria', [Z()]);
    // Y is removed and Z added; every evidence of E is older than the period.
    const pir = await replaceCriteria(stored.id, [stored.pir_criteria[0], ...other.pir_criteria]);
    const after = new Date(Date.now() + 1000).toISOString();

    const { state } = await recheck(pir, after);

    const inPir = await inPirOfE(stored.id);
    expect(inPir.pir_explanation.map((explanation) => explanation.criterion.id)).toEqual([xId]);
    // X out of X and Z.
    expect(inPir.pir_score).toBe(50);
    expect(state.removed).toBe(0);
  });

  it('re-checks E flagged long before the period: removed once it no longer matches (ruling 7)', async () => {
    const stored = await createPir('period removed', [X()]);
    await flagE(stored.id, [[stored.pir_criteria[0].id, e.id]]);
    const other = await createPir('period removed new criteria', [Z()]);
    const pir = await replaceCriteria(stored.id, other.pir_criteria);
    const after = new Date(Date.now() + 1000).toISOString();

    const { state } = await recheck(pir, after);

    expect(state.removed).toBe(1);
    expect(await inPirOfE(stored.id)).toBeUndefined();
  });

  it('keeps the flag of E while it still matches, with its score recomputed for the new criteria', async () => {
    const stored = await createPir('still matching', [X()]);
    const xId = stored.pir_criteria[0].id;
    await flagE(stored.id, [[xId, e.id]]);
    expect((await inPirOfE(stored.id)).pir_score).toBe(100);
    const other = await createPir('still matching new criteria', [Z()]);

    const pir = await replaceCriteria(stored.id, [...stored.pir_criteria, ...other.pir_criteria]);
    const { state } = await recheck(pir, null);

    const inPir = await inPirOfE(stored.id);
    expect(inPir.pir_explanation.map((explanation) => explanation.criterion.id)).toEqual([xId]);
    // X out of X and Z.
    expect(inPir.pir_score).toBe(50);
    expect(state.removed).toBe(0);
  });

  it('keeps a flag the live manager added under the new criteria after the rescan was requested', async () => {
    const stored = await createPir('live flag', [X()]);
    const xId = stored.pir_criteria[0].id;
    await flagE(stored.id, [[xId, e.id]]);
    const other = await createPir('live flag new criteria', [Y()]);
    const pir = await replaceCriteria(stored.id, [...stored.pir_criteria, ...other.pir_criteria]);
    const yId = other.pir_criteria[0].id;
    const { published, hooks } = recordingHooks();
    let liveFlagged = false;
    // The live manager flags E for Y while the rescan runs, before the flagged step lists E.
    const scanHooks = {
      ...hooks,
      shouldStop: async () => {
        if (!liveFlagged) {
          liveFlagged = true;
          await flagE(stored.id, [[yId, aUsesE.id]]);
        }

        return false;
      },
    };

    const { state } = await runPirScan(testContext, pir, newState(null, 'recheck'), scanHooks);
    if (published.length > 0) {
      await pirApplyDecisions(testContext, PIR_MANAGER_USER, pir.id, published);
    }

    expect(published.flatMap((input) => input.unflagCriterionIds)).toEqual([]);
    expect(state.removed).toBe(0);
    const inPir = await inPirOfE(stored.id);
    expect(inPir.pir_explanation.map((explanation) => explanation.criterion.id).sort()).toEqual([xId, yId].sort());
    expect(inPir.pir_score).toBe(100);
  });
});
