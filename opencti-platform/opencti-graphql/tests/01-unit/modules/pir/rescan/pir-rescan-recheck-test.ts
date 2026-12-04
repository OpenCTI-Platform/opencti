import { describe, expect, it } from 'vitest';
import { decideRecheck, PIR_RESCAN_REMOVED_IDS_MAX, recordRemoved } from '../../../../../src/modules/pir/rescan/pir-rescan-recheck';
import type { ParsedPir, PirExplanation } from '../../../../../src/modules/pir/pir-types';
import { buildCriterion, buildPir, buildRule, buildFilterGroup } from '../engine/pir-engine-fixtures';
import { newPirRescanState } from '../../../../../src/modules/pir/rescan/pir-rescan-state';

const RULE = buildRule('entity', buildFilterGroup('malware_types', ['ransomware']));

/**
 * Build an explanation of a criterion with one dependency.
 *
 * @param criterionId The criterion.
 * @param elementId The dependency.
 * @param scoringRuleIds The scoring rules applied.
 * @returns The explanation.
 */
const explanation = (criterionId: string, elementId = 'e1', scoringRuleIds: string[] = []): PirExplanation => ({
  criterion: { id: criterionId },
  dependencies: [{ element_id: elementId, author_id: null }],
  scoring_rule_ids: scoringRuleIds,
});

// Y and Z are the criteria of the PIR now; X was dropped by an edit.
const pir: ParsedPir = buildPir([
  buildCriterion('y', 'and', ['Malware'], [RULE]),
  buildCriterion('z', 'and', ['Malware'], [RULE]),
]);
const subject = { id: 'e1', entityType: 'Malware', standardId: 'malware--e1', updatedAt: '2026-01-01T00:00:00.000Z' };

describe('decideRecheck()', () => {
  it('unflags a criterion the PIR no longer has, and removes an entity left with nothing', () => {
    const outcome = decideRecheck(pir, { subject, explanations: [explanation('x')], score: 100 }, []);

    expect(outcome).toEqual({
      decision: { sourceId: 'e1', flag: [], unflagCriterionIds: ['x'] },
      removed: true,
    });
  });

  it('replaces the explanations whole: drops what no longer matches, keeps what still does', () => {
    const outcome = decideRecheck(
      pir,
      { subject, explanations: [explanation('x'), explanation('y')], score: 100 },
      [explanation('y')],
    );

    expect(outcome).toEqual({
      decision: { sourceId: 'e1', flag: [explanation('y')], unflagCriterionIds: ['x'] },
      removed: false,
    });
  });

  it('sends nothing for an entity whose explanations and score are unchanged', () => {
    // Y matched out of Y and Z: 1 / 2.
    const outcome = decideRecheck(pir, { subject, explanations: [explanation('y')], score: 50 }, [explanation('y')]);

    expect(outcome).toEqual({ decision: null, removed: false });
  });

  it('sends the same explanations again when the score changed: the apply recomputes it', () => {
    // Stored at 100 when Y was the only criterion; the PIR now has Z too.
    const outcome = decideRecheck(pir, { subject, explanations: [explanation('y')], score: 100 }, [explanation('y')]);

    expect(outcome).toEqual({
      decision: { sourceId: 'e1', flag: [explanation('y')], unflagCriterionIds: [] },
      removed: false,
    });
  });

  it('never unflags a criterion missing from the snapshot read with the page, even when the fresh evaluation lacks it', () => {
    // Z was flagged by the live manager after the page was listed: the snapshot only has Y.
    const outcome = decideRecheck(pir, { subject, explanations: [explanation('y')], score: 0 }, [explanation('y')]);

    expect(outcome.decision?.unflagCriterionIds).toEqual([]);
  });

  it('flags a criterion the entity now matches', () => {
    const outcome = decideRecheck(pir, { subject, explanations: [explanation('x')], score: 100 }, [explanation('z')]);

    expect(outcome).toEqual({
      decision: { sourceId: 'e1', flag: [explanation('z')], unflagCriterionIds: ['x'] },
      removed: false,
    });
  });
});

describe('recordRemoved()', () => {
  it('counts every removed entity and keeps the first ids only', () => {
    const state = newPirRescanState(null, 'recheck');
    const ids = Array.from({ length: PIR_RESCAN_REMOVED_IDS_MAX + 2 }, (_, index) => `e${index}`);

    recordRemoved(state, ids);

    expect(state.removed).toBe(PIR_RESCAN_REMOVED_IDS_MAX + 2);
    expect(state.removed_ids).toHaveLength(PIR_RESCAN_REMOVED_IDS_MAX);
    expect(state.removed_ids[0]).toBe('e0');
  });
});
