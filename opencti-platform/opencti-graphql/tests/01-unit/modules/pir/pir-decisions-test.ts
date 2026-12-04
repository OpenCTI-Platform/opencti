import { describe, expect, it } from 'vitest';
import { mergePirDecisionInputs, type PirDecisionInput, planPirDecisionWrites, toPirDecisionInputs } from '../../../../src/modules/pir/pir-decisions';
import type { BasicStoreEntityPir, BasicStoreRelationPir, PirExplanation } from '../../../../src/modules/pir/pir-types';
import type { PirDecision } from '../../../../src/modules/pir/engine/pir-engine';

const C1 = 'criterion-1';
const C2 = 'criterion-2';

// A PIR of two criteria flagging malwares: C1 weighs 1 and C2 weighs 3, C2 has a scoring rule of +4.
// Out of 8: C1 alone is 13, C2 alone 38, C1 and C2 50, C1 and C2 with the rule 100.
const PIR = {
  id: 'pir-id',
  pir_criteria: [
    { id: C1, weight: 1, subject_types: ['Malware'], mode: 'and', rules: [], scoring_rules: [] },
    { id: C2, weight: 3, subject_types: ['Malware'], mode: 'and', rules: [], scoring_rules: [{ id: 'rule-1', points: 4, applies_to_type: 'Malware', condition: { kind: 'property', filters: '{}' } }] },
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
  scoring_rule_ids: [],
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
  scoring_rule_ids: [],
  dependencies: [{ element_id: elementId }],
});

// The type of every source.
const ENTITY_TYPES = new Map(['S1', 'S2', 'S3', 'S4', 'S5', 'S6'].map((id) => [id, 'Malware']));

/**
 * Build a stored in-pir relationship.
 *
 * @param sourceId The id of the entity.
 * @param explanations The stored explanations.
 * @returns A relationship.
 */
const buildRelation = (sourceId: string, explanations: PirExplanation[]) => ({
  id: `rel-${sourceId}`,
  fromId: sourceId,
  toId: PIR.id,
  pir_explanation: explanations,
  pir_score: 0,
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

  it('keeps the order of the sources, a source standing at its first entry', () => {
    const merged = mergePirDecisionInputs([
      { sourceId: 'S2', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S2', explanations: [buildInputExplanation(C2, 'e2')], unflagCriterionIds: [] },
    ]);

    expect(merged.map((entry) => entry.sourceId)).toEqual(['S2', 'S1']);
    expect(merged[0].explanations).toEqual([buildInputExplanation(C1, 'e1'), buildInputExplanation(C2, 'e2')]);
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

describe('Pir decisions: planPirDecisionWrites()', () => {
  it('plans the creations, updates, deletions and no-ops', () => {
    const entries: PirDecisionInput[] = [
      { sourceId: 'S1', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S2', explanations: [buildInputExplanation(C2, 'e2')], unflagCriterionIds: [] },
      { sourceId: 'S3', explanations: [], unflagCriterionIds: [C1] },
      { sourceId: 'S4', explanations: [], unflagCriterionIds: [C1] },
    ];
    const s2 = buildRelation('S2', [buildExplanation(C1, 'e1')]);
    const s3 = buildRelation('S3', [buildExplanation(C1, 'e1')]);
    const current = new Map([['S2', s2], ['S3', s3]]);

    const plan = planPirDecisionWrites(PIR, entries, current, ENTITY_TYPES);

    expect(plan.creates).toEqual([{ sourceId: 'S1', explanations: [buildExplanation(C1, 'e1')], score: 13 }]);
    expect(plan.updates).toEqual([
      { relation: s2, explanations: [buildExplanation(C1, 'e1'), buildExplanation(C2, 'e2')], score: 50 },
    ]);
    expect(plan.deletes).toEqual([{ relation: s3 }]);
    expect(plan.noops).toEqual(['S4']);
  });

  it('plans an update with the same explanations for a decision already applied', () => {
    const s5 = buildRelation('S5', [buildExplanation(C1, 'e1')]);
    const entries: PirDecisionInput[] = [
      { sourceId: 'S5', explanations: [buildInputExplanation(C1, 'e1')], unflagCriterionIds: [] },
    ];

    const plan = planPirDecisionWrites(PIR, entries, new Map([['S5', s5]]), ENTITY_TYPES);

    expect(plan.creates).toEqual([]);
    expect(plan.deletes).toEqual([]);
    expect(plan.updates).toEqual([{ relation: s5, explanations: [buildExplanation(C1, 'e1')], score: 13 }]);
  });

  it('scores with the scoring rules of the decision', () => {
    const entries: PirDecisionInput[] = [{
      sourceId: 'S6',
      explanations: [buildInputExplanation(C1, 'e1'), { ...buildInputExplanation(C2, 'e2'), scoring_rule_ids: ['rule-1'] }],
      unflagCriterionIds: [],
    }];

    const plan = planPirDecisionWrites(PIR, entries, new Map(), ENTITY_TYPES);

    expect(plan.creates).toEqual([{
      sourceId: 'S6',
      explanations: [buildExplanation(C1, 'e1'), { ...buildExplanation(C2, 'e2'), scoring_rule_ids: ['rule-1'] }],
      score: 100,
    }]);
  });

  it('drops the explanations of criteria and scoring rules no longer on the PIR', () => {
    // A decision queued before an edit removed criterion-gone and rule-gone, applied after it.
    const s1 = buildRelation('S1', [buildExplanation('criterion-gone', 'e0')]);
    const s2 = buildRelation('S2', [buildExplanation('criterion-gone', 'e0')]);
    const entries: PirDecisionInput[] = [
      { sourceId: 'S1', explanations: [buildInputExplanation('criterion-gone', 'e1')], unflagCriterionIds: [] },
      { sourceId: 'S2', explanations: [{ ...buildInputExplanation(C2, 'e2'), scoring_rule_ids: ['rule-1', 'rule-gone'] }], unflagCriterionIds: [] },
      { sourceId: 'S3', explanations: [buildInputExplanation('criterion-gone', 'e3')], unflagCriterionIds: [] },
    ];

    const plan = planPirDecisionWrites(PIR, entries, new Map([['S1', s1], ['S2', s2]]), ENTITY_TYPES);

    expect(plan.deletes).toEqual([{ relation: s1 }]);
    expect(plan.updates).toEqual([
      { relation: s2, explanations: [{ ...buildExplanation(C2, 'e2'), scoring_rule_ids: ['rule-1'] }], score: 88 },
    ]);
    expect(plan.creates).toEqual([]);
    expect(plan.noops).toEqual(['S3']);
  });
});
