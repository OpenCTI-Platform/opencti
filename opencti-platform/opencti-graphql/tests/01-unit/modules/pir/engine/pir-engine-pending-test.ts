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
  dependencies: elementIds.map((elementId) => ({
    element_id: elementId,
    author_id: null,
  })),
});

describe('Pir engine: pending decisions', () => {
  describe('mergePendingExplanations()', () => {
    it('returns the stored explanations when nothing is pending', () => {
      const stored = new Map([['m1', [explanation('c1', ['r1'])]]]);

      expect(mergePendingExplanations(stored, undefined, ['m1'])).toEqual(stored);
    });

    it('lets a pending flag replace the stored explanation of its criterion, the others are kept', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [explanation('c1', ['r2'])],
        unflagCriterionIds: [],
      });
      const stored = new Map([['m1', [explanation('c1', ['r1']), explanation('c2', ['r3'])]]]);

      const merged = mergePendingExplanations(stored, pending.get('pir'), ['m1']);

      expect(merged.get('m1')).toEqual([explanation('c2', ['r3']), explanation('c1', ['r2'])]);
      // The stored map is left as is.
      expect(stored.get('m1')).toEqual([explanation('c1', ['r1']), explanation('c2', ['r3'])]);
    });

    it('flags a source known only from a pending flag', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [explanation('c1', ['r1'])],
        unflagCriterionIds: [],
      });

      expect(mergePendingExplanations(new Map(), pending.get('pir'), ['m1']).get('m1')).toEqual([explanation('c1', ['r1'])]);
    });

    it('unflags a source whose last explanation has a pending unflag', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      });
      const stored = new Map([['m1', [explanation('c1', ['r1'])]]]);

      expect(mergePendingExplanations(stored, pending.get('pir'), ['m1']).has('m1')).toBe(false);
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

      expect(mergePendingExplanations(new Map(), pending.get('pir'), ['m1']).has('m1')).toBe(false);
    });

    it('only reads the pending decisions of the given sources', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [explanation('c1', ['r1'])],
        unflagCriterionIds: [],
      });
      pending.record('pir', {
        sourceId: 'm2',
        flag: [explanation('c1', ['r2'])],
        unflagCriterionIds: [],
      });

      const merged = mergePendingExplanations(new Map(), pending.get('pir'), ['m1']);

      expect([...merged.keys()]).toEqual(['m1']);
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

      expect(pending.forgetApplied('pir', 3, PIR_PENDING_GRACE_MS * 10)).toBe(0);
      expect(pending.get('pir')?.size).toBe(1);
    });

    it('keeps the decisions pushed within the grace period, even with an empty queue', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      }, 1000);

      expect(pending.forgetApplied('pir', 0, 1000 + PIR_PENDING_GRACE_MS - 1)).toBe(0);
      expect(pending.get('pir')?.get('m1')?.has('c1')).toBe(true);
    });

    it('forgets the decisions pushed before the grace period once the queue is empty, and keeps the recent ones', () => {
      const pending = createPirPendingDecisions();
      pending.record('pir', {
        sourceId: 'm1',
        flag: [],
        unflagCriterionIds: ['c1'],
      }, 1000);
      pending.record('pir', {
        sourceId: 'm2',
        flag: [explanation('c1', ['r1'])],
        unflagCriterionIds: [],
      }, 1000);
      // The PIR keeps pushing: its latest decisions are recent.
      pending.record('pir', {
        sourceId: 'm2',
        flag: [],
        unflagCriterionIds: ['c2'],
      }, 1000 + PIR_PENDING_GRACE_MS);
      pending.record('pir', {
        sourceId: 'm3',
        flag: [explanation('c1', ['r3'])],
        unflagCriterionIds: [],
      }, 1000 + PIR_PENDING_GRACE_MS);

      expect(pending.forgetApplied('pir', 0, 1000 + PIR_PENDING_GRACE_MS)).toBe(2);

      const decisions = pending.get('pir');
      expect(decisions?.has('m1')).toBe(false);
      expect([...(decisions?.get('m2')?.keys() ?? [])]).toEqual(['c2']);
      expect([...(decisions?.get('m3')?.keys() ?? [])]).toEqual(['c1']);
    });

    it('forgets a PIR whose decisions are all applied, not the other PIRs', () => {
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

      expect(pending.forgetApplied('pir', 0, 1000 + PIR_PENDING_GRACE_MS)).toBe(1);
      expect(pending.get('pir')).toBeUndefined();
      expect(pending.get('other-pir')).toBeDefined();
    });

    it('forgets nothing for a PIR without pending decisions', () => {
      const pending = createPirPendingDecisions();

      expect(pending.forgetApplied('pir', 0, PIR_PENDING_GRACE_MS)).toBe(0);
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
