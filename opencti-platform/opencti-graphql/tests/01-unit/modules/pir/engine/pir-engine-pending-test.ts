import { describe, expect, it } from 'vitest';
import { createPirPendingDecisions, mergePendingExplanations, PIR_PENDING_GRACE_MS } from '../../../../../src/modules/pir/engine/pir-engine-pending';
import type { PirExplanation } from '../../../../../src/modules/pir/pir-types';

/**
 * Build an explanation.
 *
 * @param criterionId The criterion id.
 * @param elementIds The element ids of its dependencies.
 * @returns The explanation.
 */
const explanation = (criterionId: string, elementIds: string[]): PirExplanation => ({
  criterion: { id: criterionId },
  scoring_rule_ids: [],
  dependencies: elementIds.map((elementId) => ({
    element_id: elementId,
    author_id: null,
  })),
});

describe('Pir engine: pending decisions', () => {
  describe('mergePendingExplanations()', () => {
    it('returns the stored explanations when nothing is pending', () => {
      const stored = new Map([['m1', [explanation('c1', ['r1'])]]]);

      expect(mergePendingExplanations(stored, undefined)).toEqual(stored);
    });

    it('lets a pending flag replace the stored explanation of its criterion, the others are kept', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [explanation('c1', ['r2'])],
        unflagCriterionIds: [],
      });
      const stored = new Map([['m1', [explanation('c1', ['r1']), explanation('c2', ['r3'])]]]);

      const merged = mergePendingExplanations(stored, pending.get('pir'));

      expect(merged.get('m1')).toEqual([explanation('c2', ['r3']), explanation('c1', ['r2'])]);
      // The stored map is left as is.
      expect(stored.get('m1')).toEqual([explanation('c1', ['r1']), explanation('c2', ['r3'])]);
    });

    it('flags a source known only from a pending flag (failure A)', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [explanation('c1', ['r1'])],
        unflagCriterionIds: [],
      });

      expect(mergePendingExplanations(new Map(), pending.get('pir')).get('m1')).toEqual([explanation('c1', ['r1'])]);
    });

    it('unflags a source whose last explanation has a pending unflag (failure B)', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      });
      const stored = new Map([['m1', [explanation('c1', ['r1'])]]]);

      expect(mergePendingExplanations(stored, pending.get('pir')).has('m1')).toBe(false);
    });

    it('keeps the last decision of a (source, criterion)', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [explanation('c1', ['r1'])],
        unflagCriterionIds: [],
      });
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      });

      expect(mergePendingExplanations(new Map(), pending.get('pir')).has('m1')).toBe(false);
    });
  });

  describe('createPirPendingDecisions()', () => {
    it('keeps the decisions of a PIR while its queue holds messages', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      }, 0);

      expect(pending.clearIfDrained('pir', 3, PIR_PENDING_GRACE_MS * 10)).toBe(false);
      expect(pending.get('pir')?.size).toBe(1);
    });

    it('keeps the decisions of a PIR pushed within the grace period, even with an empty queue', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      }, 1000);

      expect(pending.clearIfDrained('pir', 0, 1000 + PIR_PENDING_GRACE_MS - 1)).toBe(false);
      expect(pending.get('pir')).toBeDefined();
    });

    it('forgets the decisions of a PIR once its queue is drained after the grace period', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      }, 1000);
      pending.record('other-pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      }, 1000);

      expect(pending.clearIfDrained('pir', 0, 1000 + PIR_PENDING_GRACE_MS)).toBe(true);
      expect(pending.get('pir')).toBeUndefined();
      expect(pending.get('other-pir')).toBeDefined();
    });

    it('forgets the decisions of the PIRs that no longer exist', () => {
      const pending = createPirPendingDecisions();
      pending.record('kept', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      });
      pending.record('deleted', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      });

      pending.forgetDeleted(['kept']);

      expect(pending.get('kept')).toBeDefined();
      expect(pending.get('deleted')).toBeUndefined();
    });
  });
});
