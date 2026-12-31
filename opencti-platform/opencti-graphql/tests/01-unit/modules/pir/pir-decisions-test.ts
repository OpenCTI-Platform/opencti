import { describe, expect, it } from 'vitest';
import { chunkPirDecisionInputs, guardPirRescanInputs, mergePirDecisionInputs, planPirDecisionWrites, toPirDecisionInputs } from '../../../../src/modules/pir/pir-decisions';
import type { PirDecisionInput } from '../../../../src/generated/graphql';
import type { BasicStoreObject } from '../../../../src/types/store';
import type { BasicStoreEntityPir, BasicStoreRelationPir, PirExplanation } from '../../../../src/modules/pir/pir-types';
import type { PirDecision } from '../../../../src/modules/pir/engine/pir-engine';

const C1 = 'criterion-1';
const C2 = 'criterion-2';

// A PIR of two criteria: C1 weighs 1 and C2 weighs 3, hence 25 and 75 out of 100.
const PIR = {
  id: 'pir-id',
  pir_criteria: [
    { id: C1, weight: 1, entity_types_to_flag: [], mode: 'and', rules: [] },
    { id: C2, weight: 3, entity_types_to_flag: [], mode: 'and', rules: [] },
  ],
} as unknown as BasicStoreEntityPir;

/**
 * Build the input explanation of a criterion, with one dependency.
 *
 * @param criterionId The criterion explained.
 * @param elementId The element the explanation depends on.
 * @returns A PirExplanationInput.
 */
const buildInputExplanation = (criterionId: string, elementId: string) => ({
  criterion_id: criterionId,
  dependencies: [{ element_id: elementId }],
});

/**
 * Build the stored explanation of a criterion, with one dependency.
 *
 * @param criterionId The criterion explained.
 * @param elementId The element the explanation depends on.
 * @returns A PirExplanation.
 */
const buildExplanation = (criterionId: string, elementId: string): PirExplanation => ({
  criterion: { id: criterionId },
  dependencies: [{ element_id: elementId }],
});

/**
 * Build a stored in-pir relationship.
 *
 * @param sourceId The id of the entity.
 * @param explanations The stored explanations.
 * @param score The stored score of the relationship.
 * @returns A relationship.
 */
const buildRelation = (sourceId: string, explanations: PirExplanation[], score = 0) => ({
  id: `rel-${sourceId}`,
  fromId: sourceId,
  toId: PIR.id,
  pir_explanation: explanations,
  pir_score: score,
}) as unknown as BasicStoreRelationPir;

describe('Pir decisions: mergePirDecisionInputs()', () => {
  it('merges the entries of a source, the later decision winning per criterion', () => {
    const merged = mergePirDecisionInputs([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e2')], unflagCriterionIds: [C2] },
    ]);

    expect(merged).toEqual([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e2')], unflagCriterionIds: [C2] },
    ]);
  });

  it('flags a criterion flagged after having been unflagged', () => {
    const merged = mergePirDecisionInputs([
      { sourceId: 'S1', explanations: [], unflagCriterionIds: [C2] },
      { sourceId: 'S1', explanations: [buildInputExplanation(C2, 'e1')], unflagCriterionIds: [] },
    ]);

    expect(merged).toEqual([
      { sourceId: 'S1', explanations: [buildInputExplanation(C2, 'e1')], unflagCriterionIds: [] },
    ]);
  });

  it('unflags a criterion unflagged after having been flagged', () => {
    const merged = mergePirDecisionInputs([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S1', explanations: [], unflagCriterionIds: [C1] },
    ]);

    expect(merged).toEqual([{ sourceId: 'S1', explanations: [], unflagCriterionIds: [C1] }]);
  });

  it('keeps the explanation of a criterion both flagged and unflagged in one entry', () => {
    const merged = mergePirDecisionInputs([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [C1] },
    ]);

    expect(merged).toEqual([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
    ]);
  });

  it('drops the earlier flag of a criterion unflagged by a later entry', () => {
    const merged = mergePirDecisionInputs([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S1', explanations: [], unflagCriterionIds: [C1] },
    ]);

    expect(merged[0].explanations).toEqual([]);
    expect(merged[0].unflagCriterionIds).toEqual([C1]);
  });

  it('keeps the order of the sources, a source standing at its first entry', () => {
    const merged = mergePirDecisionInputs([
      { sourceId: 'S2', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S2', explanations: [buildInputExplanation(C2, 'e2')], unflagCriterionIds: [] },
    ]);

    expect(merged.map((entry) => entry.sourceId)).toEqual(['S2', 'S1']);
    expect(merged[0].explanations).toEqual([buildInputExplanation(C1, 'e1'), buildInputExplanation(C2, 'e2')]);
  });

  it('merges two rescan entries of a source, with their seen explanations, and keeps them from the rescan', () => {
    const merged = mergePirDecisionInputs([
      {
        sourceId: 'S1',
        explanations: [buildInputExplanation(C1, 'e1')],
        unflagCriterionIds: [],
        fromRescan: true,
      },
      {
        sourceId: 'S1',
        explanations: [],
        unflagCriterionIds: [C2],
        fromRescan: true,
        seenExplanations: [buildInputExplanation(C2, 'e2')],
      },
    ]);

    expect(merged).toEqual([{
      sourceId: 'S1',
      explanations: [buildInputExplanation(C1, 'e1')],
      unflagCriterionIds: [C2],
      fromRescan: true,
      seenExplanations: [buildInputExplanation(C2, 'e2')],
      seenUnexplainedCriterionIds: [],
    }]);
  });

  it('keeps per criterion what the later rescan entry of a source read: explained or not', () => {
    const merged = mergePirDecisionInputs([
      {
        sourceId: 'S1',
        explanations: [buildInputExplanation(C1, 'e1')],
        unflagCriterionIds: [],
        fromRescan: true,
        seenUnexplainedCriterionIds: [C1],
        seenExplanations: [buildInputExplanation(C2, 'e2')],
      },
      {
        sourceId: 'S1',
        explanations: [buildInputExplanation(C1, 'e3'), buildInputExplanation(C2, 'e4')],
        unflagCriterionIds: [],
        fromRescan: true,
        seenUnexplainedCriterionIds: [C2],
        seenExplanations: [buildInputExplanation(C1, 'e1')],
      },
    ]);

    expect(merged).toEqual([{
      sourceId: 'S1',
      explanations: [buildInputExplanation(C1, 'e3'), buildInputExplanation(C2, 'e4')],
      unflagCriterionIds: [],
      fromRescan: true,
      seenExplanations: [buildInputExplanation(C1, 'e1')],
      seenUnexplainedCriterionIds: [C2],
    }]);
  });

  it('refuses entries mixing a rescan and live ones', () => {
    expect(() => mergePirDecisionInputs([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [], fromRescan: true },
      { sourceId: 'S1', explanations: [buildInputExplanation(C2, 'e2')], unflagCriterionIds: [] },
    ])).toThrow('cannot be applied together');
  });
});

describe('Pir decisions: guardPirRescanInputs()', () => {
  const rescan = (input: Partial<PirDecisionInput>): PirDecisionInput => ({
    sourceId: 'S1',
    explanations: [],
    unflagCriterionIds: [],
    fromRescan: true,
    ...input,
  });
  const stored = (explanations: PirExplanation[]): Map<string, BasicStoreRelationPir[]> => new Map([[
    'S1',
    [{ pir_explanation: explanations } as unknown as BasicStoreRelationPir],
  ]]);

  it('keeps the dependencies that exist and drops an explanation left empty', () => {
    const { entries, emptied } = guardPirRescanInputs(
      [rescan({
        explanations: [
          { criterion_id: C1, dependencies: [{ element_id: 'e1' }, { element_id: 'gone' }] },
          { criterion_id: C2, dependencies: [{ element_id: 'gone' }] },
        ],
        seenUnexplainedCriterionIds: [C1, C2],
      })],
      new Set(['e1']),
      new Map(),
    );

    expect(entries).toEqual([rescan({
      explanations: [buildInputExplanation(C1, 'e1')],
      seenUnexplainedCriterionIds: [C1, C2],
    })]);
    expect(emptied).toBe(0);
  });

  it('drops and counts an entry the guard left with nothing to apply', () => {
    const { entries, emptied } = guardPirRescanInputs(
      [rescan({
        explanations: [buildInputExplanation(C1, 'gone')],
        seenUnexplainedCriterionIds: [C1],
      })],
      new Set(),
      new Map(),
    );

    expect(entries).toEqual([]);
    expect(emptied).toBe(1);
  });

  it('skips an unflag whose stored explanation is not the one seen, or without seen explanation', () => {
    const { entries } = guardPirRescanInputs(
      [rescan({
        unflagCriterionIds: [C1, C2],
        seenExplanations: [buildInputExplanation(C1, 'old')],
      })],
      new Set(),
      stored([buildExplanation(C1, 'new'), buildExplanation(C2, 'e2')]),
    );

    expect(entries).toEqual([]);
  });

  it('keeps an unflag of the explanation seen, or of a criterion not stored', () => {
    const { entries } = guardPirRescanInputs(
      [rescan({
        unflagCriterionIds: [C1, C2],
        seenExplanations: [buildInputExplanation(C1, 'e1')],
      })],
      new Set(),
      stored([buildExplanation(C1, 'e1')]),
    );

    expect(entries[0].unflagCriterionIds).toEqual([C1, C2]);
  });

  it('skips a flag of a criterion explained since the scan read it as not explained', () => {
    const { entries, emptied } = guardPirRescanInputs(
      [rescan({
        explanations: [buildInputExplanation(C1, 'e1')],
        seenUnexplainedCriterionIds: [C1],
      })],
      new Set(['e1']),
      stored([buildExplanation(C1, 'live')]),
    );

    expect(entries).toEqual([]);
    expect(emptied).toBe(1);
  });

  it('skips a refresh whose stored explanation is not the one seen, or is gone', () => {
    const refresh = rescan({
      explanations: [buildInputExplanation(C1, 'e1')],
      seenExplanations: [buildInputExplanation(C1, 'old')],
    });

    expect(guardPirRescanInputs([refresh], new Set(['e1']), stored([buildExplanation(C1, 'live')])).entries).toEqual([]);
    expect(guardPirRescanInputs([refresh], new Set(['e1']), stored([])).entries).toEqual([]);
  });

  it('keeps a refresh of the explanation seen and a flag of a criterion still not explained', () => {
    const entry = rescan({
      explanations: [buildInputExplanation(C1, 'e1'), buildInputExplanation(C2, 'e2')],
      seenExplanations: [buildInputExplanation(C1, 'old')],
      seenUnexplainedCriterionIds: [C2],
    });

    expect(guardPirRescanInputs([entry], new Set(['e1', 'e2']), stored([buildExplanation(C1, 'old')])).entries)
      .toEqual([entry]);
  });

  it('skips a flag without what the scan read', () => {
    const { entries } = guardPirRescanInputs(
      [rescan({ explanations: [buildInputExplanation(C1, 'e1')] })],
      new Set(['e1']),
      new Map(),
    );

    expect(entries).toEqual([]);
  });

  it('returns the live entries as they are', () => {
    const live = { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'gone')], unflagCriterionIds: [C2] };

    expect(guardPirRescanInputs([live], new Set(), stored([])).entries).toEqual([live]);
  });
});

describe('Pir decisions: toPirDecisionInputs()', () => {
  it('maps the flag explanations to inputs and keeps the unflagged criteria', () => {
    const decisions: PirDecision[] = [
      { sourceId: 'S1', flag: [buildExplanation(C1, 'e1')], unflagCriterionIds: [C2] },
    ];

    expect(toPirDecisionInputs(decisions)).toEqual([
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [C2] },
    ]);
  });
});

describe('Pir decisions: chunkPirDecisionInputs()', () => {
  const MAX_BYTES = 4 * 1024 * 1024;

  /**
   * Build an entry whose JSON weighs about the given number of bytes.
   *
   * @param sourceId The id of the source.
   * @param bytes The approximate size.
   * @returns An entry.
   */
  const buildEntry = (sourceId: string, bytes: number): PirDecisionInput => ({
    sourceId,
    explanations: [buildInputExplanation(C1, 'x'.repeat(bytes))],
    unflagCriterionIds: [],
  });

  it('cuts small entries by number of entries', () => {
    const inputs = Array.from({ length: 450 }, (_, index) => buildEntry(`S${index}`, 10));

    const chunks = chunkPirDecisionInputs(inputs, 200, MAX_BYTES);

    expect(chunks.map((chunk) => chunk.length)).toEqual([200, 200, 50]);
  });

  it('cuts big entries by size', () => {
    const inputs = Array.from({ length: 4 }, (_, index) => buildEntry(`S${index}`, 1.5 * 1024 * 1024));

    const chunks = chunkPirDecisionInputs(inputs, 200, MAX_BYTES);

    expect(chunks.map((chunk) => chunk.length)).toEqual([2, 2]);
    chunks.forEach((chunk) => expect(JSON.stringify(chunk).length).toBeLessThanOrEqual(MAX_BYTES));
  });

  it('puts an entry larger than the size in a chunk of its own', () => {
    const inputs = [buildEntry('S0', 10), buildEntry('S1', 5 * 1024 * 1024), buildEntry('S2', 10)];

    const chunks = chunkPirDecisionInputs(inputs, 200, MAX_BYTES);

    expect(chunks.map((chunk) => chunk.map((entry) => entry.sourceId))).toEqual([['S0'], ['S1'], ['S2']]);
  });

  it('keeps the order of the sources across chunks', () => {
    const inputs = Array.from({ length: 5 }, (_, index) => buildEntry(`S${index}`, 10));

    const chunks = chunkPirDecisionInputs(inputs, 2, MAX_BYTES);

    expect(chunks.flat().map((entry) => entry.sourceId)).toEqual(['S0', 'S1', 'S2', 'S3', 'S4']);
  });

  it('returns no chunk for no entry', () => {
    expect(chunkPirDecisionInputs([], 200, MAX_BYTES)).toEqual([]);
  });
});

describe('Pir decisions: planPirDecisionWrites()', () => {
  /**
   * Build a loaded source.
   *
   * @param refs The in-pir refs the source holds.
   * @param score The score of its pir_information for the PIR, none when undefined.
   * @returns A source.
   */
  const buildSource = (refs: string[], score?: number) => ({
    'in-pir': refs,
    pir_information: score === undefined ? [] : [{ pir_id: PIR.id, pir_score: score, last_pir_score_date: 'date' }],
  }) as unknown as BasicStoreObject;

  const flagC1: PirDecisionInput = {
    sourceId: 'S1',
    explanations: [buildInputExplanation(C1, 'e1')],
    unflagCriterionIds: [],
  };
  const unflagC1: PirDecisionInput = { sourceId: 'S1', explanations: [], unflagCriterionIds: [C1] };

  /**
   * Plan one entry for S1.
   *
   * @param entry The entry.
   * @param relation The stored relationship, if any.
   * @param source The loaded source.
   * @param duplicates The other stored relationships of S1 with the PIR.
   * @returns The plan.
   */
  const planOne = (
    entry: PirDecisionInput,
    relation: BasicStoreRelationPir | undefined,
    source: BasicStoreObject,
    duplicates: BasicStoreRelationPir[] = [],
  ) => {
    return planPirDecisionWrites(
      PIR,
      [entry],
      new Map(relation ? [['S1', [relation, ...duplicates]]] : []),
      new Map([['S1', source]]),
    );
  };

  it('creates when there is something to flag and no relationship', () => {
    const plan = planOne(flagC1, undefined, buildSource([]));

    expect(plan.creates).toEqual([{ sourceId: 'S1', explanations: [buildExplanation(C1, 'e1')], score: 25 }]);
    expect(plan.updates).toEqual([]);
  });

  it('creates whatever the leftover state of the source', () => {
    const plan = planOne(flagC1, undefined, buildSource([PIR.id], 25));

    expect(plan.creates).toHaveLength(1);
  });

  it('leaves unchanged an entry whose whole state matches', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')], 25);

    const plan = planOne(flagC1, relation, buildSource([PIR.id], 25));

    expect(plan.unchanged).toEqual(['S1']);
    expect(plan.updates).toEqual([]);
  });

  it('leaves unchanged an unflag-only entry on a source flagged for other criteria', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')], 25);
    const unflagC2: PirDecisionInput = { sourceId: 'S1', explanations: [], unflagCriterionIds: [C2] };

    const plan = planOne(unflagC2, relation, buildSource([PIR.id], 25));

    expect(plan.unchanged).toEqual(['S1']);
    expect(plan.creates).toEqual([]);
    expect(plan.updates).toEqual([]);
    expect(plan.deletes).toEqual([]);
    expect(plan.cleanups).toEqual([]);
  });

  it('updates with refAction none when only the score of the relationship differs', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')], 50);

    const plan = planOne(flagC1, relation, buildSource([PIR.id], 25));

    expect(plan.unchanged).toEqual([]);
    expect(plan.updates).toEqual([
      { relation, explanations: [buildExplanation(C1, 'e1')], score: 25, refAction: 'none' },
    ]);
  });

  it('updates with refAction set when the ref is missing', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')]);

    const plan = planOne(flagC1, relation, buildSource([], 25));

    expect(plan.unchanged).toEqual([]);
    expect(plan.updates).toEqual([
      { relation, explanations: [buildExplanation(C1, 'e1')], score: 25, refAction: 'set' },
    ]);
  });

  it('updates with refAction set when the refs hold the PIR id twice', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')]);

    const plan = planOne(flagC1, relation, buildSource([PIR.id, PIR.id], 25));

    expect(plan.unchanged).toEqual([]);
    expect(plan.updates[0].refAction).toBe('set');
  });

  it('updates with refAction none when only the score of pir_information differs', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')]);

    const plan = planOne(flagC1, relation, buildSource([PIR.id], 10));

    expect(plan.updates).toEqual([
      { relation, explanations: [buildExplanation(C1, 'e1')], score: 25, refAction: 'none' },
    ]);
  });

  it('updates with refAction none when pir_information is missing but the ref is there', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')]);

    const plan = planOne(flagC1, relation, buildSource([PIR.id]));

    expect(plan.updates[0].refAction).toBe('none');
  });

  it('updates when the explanations differ, refAction following the refs', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'old')]);

    const same = planOne(flagC1, relation, buildSource([PIR.id], 25));
    const missing = planOne(flagC1, relation, buildSource([], 25));

    expect(same.updates[0]).toMatchObject({ explanations: [buildExplanation(C1, 'e1')], refAction: 'none' });
    expect(missing.updates[0].refAction).toBe('set');
  });

  it('deletes a relationship left with no explanation', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')]);

    const plan = planOne(unflagC1, relation, buildSource([PIR.id], 25));

    expect(plan.deletes).toEqual([{ relation }]);
  });

  it('deletes every relationship of a source left with no explanation', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')], 25);
    const duplicate = {
      ...buildRelation('S1', [buildExplanation(C1, 'e2')], 25),
      id: 'rel-S1-duplicate',
    } as BasicStoreRelationPir;

    const plan = planOne(unflagC1, relation, buildSource([PIR.id, PIR.id], 25), [duplicate]);

    expect(plan.deletes).toEqual([{ relation }]);
    expect(plan.duplicates).toEqual([duplicate]);
  });

  it('updates a source holding two relationships, keeping the first one and deleting the other', () => {
    const relation = buildRelation('S1', [buildExplanation(C1, 'e1')], 25);
    const duplicate = {
      ...buildRelation('S1', [buildExplanation(C1, 'e2')], 25),
      id: 'rel-S1-duplicate',
    } as BasicStoreRelationPir;

    // The whole state matches but for the duplicate, the PIR id left once in the refs.
    const plan = planOne(flagC1, relation, buildSource([PIR.id], 25), [duplicate]);

    expect(plan.unchanged).toEqual([]);
    expect(plan.updates).toEqual([
      { relation, explanations: [buildExplanation(C1, 'e1')], score: 25, refAction: 'none' },
    ]);
    expect(plan.duplicates).toEqual([duplicate]);
  });

  it('cleans up a source left with a ref but no relationship', () => {
    const plan = planOne(unflagC1, undefined, buildSource([PIR.id]));

    expect(plan.cleanups).toEqual(['S1']);
  });

  it('cleans up a source left with pir_information but no relationship', () => {
    const plan = planOne(unflagC1, undefined, buildSource([], 25));

    expect(plan.cleanups).toEqual(['S1']);
  });

  it('does nothing for a source with no relationship and nothing stored', () => {
    const plan = planOne(unflagC1, undefined, buildSource(['other-pir']));

    expect(plan.noops).toEqual(['S1']);
    expect(plan.cleanups).toEqual([]);
  });

  describe('at a score of 0', () => {
    // C1 weighs 1 out of 301: its share rounds down to a score of 0.
    const TINY_PIR = {
      id: PIR.id,
      pir_criteria: [
        {
          id: C1,
          weight: 1,
          entity_types_to_flag: [],
          mode: 'and',
          rules: [],
        },
        {
          id: C2,
          weight: 300,
          entity_types_to_flag: [],
          mode: 'and',
          rules: [],
        },
      ],
    } as unknown as BasicStoreEntityPir;

    /**
     * Plan one entry for S1 against the PIR whose C1 scores 0.
     *
     * @param relation The stored relationship, if any.
     * @param source The loaded source.
     * @returns The plan.
     */
    const planTiny = (relation: BasicStoreRelationPir | undefined, source: BasicStoreObject) => {
      return planPirDecisionWrites(
        TINY_PIR,
        [flagC1],
        new Map(relation ? [['S1', [relation]]] : []),
        new Map([['S1', source]]),
      );
    };

    it('creates the relationship with a score of 0', () => {
      const plan = planTiny(undefined, buildSource([]));

      expect(plan.creates).toEqual([{
        sourceId: 'S1',
        explanations: [buildExplanation(C1, 'e1')],
        score: 0,
      }]);
    });

    it('leaves unchanged a relationship whose source holds the ref and no pir_information', () => {
      const relation = buildRelation('S1', [buildExplanation(C1, 'e1')]);

      const plan = planTiny(relation, buildSource([PIR.id]));

      expect(plan.unchanged).toEqual(['S1']);
      expect(plan.updates).toEqual([]);
    });

    it('updates to drop a pir_information of score 0', () => {
      const relation = buildRelation('S1', [buildExplanation(C1, 'e1')]);

      const plan = planTiny(relation, buildSource([PIR.id], 0));

      expect(plan.unchanged).toEqual([]);
      expect(plan.updates).toEqual([{
        relation,
        explanations: [buildExplanation(C1, 'e1')],
        score: 0,
        refAction: 'none',
      }]);
    });
  });

  it('plans several entries at once', () => {
    const s2 = buildRelation('S2', [buildExplanation(C1, 'e1')]);
    const entries: PirDecisionInput[] = [
      flagC1,
      { sourceId: 'S2', explanations: [buildInputExplanation(C2, 'e2')], unflagCriterionIds: [] },
    ];

    const plan = planPirDecisionWrites(
      PIR,
      entries,
      new Map([['S2', [s2]]]),
      new Map([['S1', buildSource([])], ['S2', buildSource([PIR.id], 25)]]),
    );

    expect(plan.creates.map((item) => item.sourceId)).toEqual(['S1']);
    expect(plan.updates[0].explanations).toEqual([buildExplanation(C1, 'e1'), buildExplanation(C2, 'e2')]);
    expect(plan.updates[0].score).toBe(100);
  });
});
