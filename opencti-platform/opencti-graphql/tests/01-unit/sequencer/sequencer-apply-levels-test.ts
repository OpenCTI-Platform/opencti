import { describe, expect, it } from 'vitest';
import { computeApplyLevels, groupIndicesByLevel, producerOutcome, refusalReason, runBounded, runLevel } from '../../../src/database/sequencer/sequencer-apply-levels';
import { SequencerRefChangeInBatchError, SEQUENCER_UPSERT_BASIS_KEY } from '../../../src/config/errors';

describe('sequencer apply levels', () => {
  it('gives level 0 to groups without in-batch producers and one more than the deepest producer otherwise', () => {
    const order = [{}, { dependsOn: [0] }, { dependsOn: [0] }, { dependsOn: [1, 2] }, {}];
    expect(computeApplyLevels(order)).toEqual([0, 1, 1, 2, 0]);
  });

  it('ignores forward or invalid producer positions', () => {
    expect(computeApplyLevels([{ dependsOn: [3] }, { dependsOn: [-1] }, { dependsOn: [1] }])).toEqual([0, 0, 1]);
  });

  it('keeps planner phases as barriers when a phase function is given', () => {
    // two entities (phase 0), two relations (phase 1) without recorded edges, one container (phase 2)
    const order = [{}, {}, {}, {}, {}];
    const phases = [0, 0, 1, 1, 2];
    expect(computeApplyLevels(order, { phaseOf: (i) => phases[i] })).toEqual([0, 0, 1, 1, 2]);
    // a recorded edge inside a phase still deepens: relation 3 depends on relation 2
    const withEdge = [{}, {}, {}, { dependsOn: [2] }, {}];
    expect(computeApplyLevels(withEdge, { phaseOf: (i) => phases[i] })).toEqual([0, 0, 1, 2, 3]);
    expect(computeApplyLevels([{}, {}], { phaseOf: () => 1 })).toEqual([0, 0]);
  });

  it('serializes groups that own a common identity and lets unrelated ones run together', () => {
    // groups 0 and 2 are the same malware under two STIX ids (shared standard id); group 1 is another entity
    const own = [['malware--std', 'malware--stix-a'], ['tool--x'], ['malware--std', 'malware--stix-b'], ['tool--y']];
    expect(computeApplyLevels([{}, {}, {}, {}], { ownIdsOf: (i) => own[i] })).toEqual([0, 0, 1, 0]);
  });

  it('orders a group after the in-batch owner of an id it references, and keeps hub readers parallel', () => {
    // group 0 creates technique T; groups 1, 2, 3 are relations to T (they reference T, they do not own it)
    const own = [['attack-pattern--T'], ['relationship--1'], ['relationship--2'], ['relationship--3']];
    const refs = [[], ['malware--m1', 'attack-pattern--T'], ['malware--m2', 'attack-pattern--T'], ['malware--m3', 'attack-pattern--T']];
    expect(computeApplyLevels([{}, {}, {}, {}], { ownIdsOf: (i) => own[i], refIdsOf: (i) => refs[i] })).toEqual([0, 1, 1, 1]);
    // a reference to an id nobody in the batch owns adds nothing
    expect(computeApplyLevels([{}, {}], { ownIdsOf: () => [], refIdsOf: () => ['identity--elsewhere'] })).toEqual([0, 0]);
  });

  it('groups indices by contiguous level, in plan order inside a level', () => {
    expect(groupIndicesByLevel([0, 1, 1, 2, 0])).toEqual([[0, 4], [1, 2], [3]]);
    expect(groupIndicesByLevel([])).toEqual([]);
  });

  it('runBounded never exceeds the limit, overlaps tasks, and keeps result order', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const items = Array.from({ length: 20 }, (_, i) => i);
    const results = await runBounded(items, 4, async (i) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => {
        setTimeout(r, (20 - i) % 5);
      });
      inFlight -= 1;
      return i * 2;
    });
    expect(maxInFlight).toBeLessThanOrEqual(4);
    expect(maxInFlight).toBeGreaterThan(1);
    expect(results).toEqual(items.map((i) => i * 2));
  });

  it('runBounded with limit 1 is sequential and ordered', async () => {
    const seen: number[] = [];
    await runBounded([3, 1, 2], 1, async (i) => {
      await Promise.resolve();
      seen.push(i);
    });
    expect(seen).toEqual([3, 1, 2]);
  });

  // task 0050: a group refused before for an element another running apply held applies alone, after the others
  it('runLevel applies the solo groups one by one, each alone, after the others of the level', async () => {
    let inFlight = 0;
    const events: string[] = [];
    await runLevel([0, 1, 2, 3, 4], 4, (i) => i === 1 || i === 3, async (i) => {
      inFlight += 1;
      events.push(`start ${i} with ${inFlight}`);
      await new Promise((resolve) => {
        setTimeout(resolve, 5);
      });
      inFlight -= 1;
    });
    expect(events.slice(0, 3).map((e) => e.split(' ')[1]).sort()).toEqual(['0', '2', '4']);
    expect(events.slice(1, 3).some((e) => !e.endsWith('with 1')), 'the others overlap').toBe(true);
    expect(events.slice(3)).toEqual(['start 1 with 1', 'start 3 with 1']);
  });

  it('runLevel without a solo group overlaps them all, and with only solo groups applies them one by one in order', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const seen: number[] = [];
    const task = async (i: number) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((resolve) => {
        setTimeout(resolve, 5);
      });
      seen.push(i);
      inFlight -= 1;
    };
    await runLevel([0, 1, 2], 4, () => false, task);
    expect(maxInFlight).toBe(3);
    expect(seen.sort()).toEqual([0, 1, 2]);
    maxInFlight = 0;
    seen.length = 0;
    await runLevel([2, 0, 1], 4, () => true, task);
    expect(maxInFlight).toBe(1);
    expect(seen).toEqual([2, 0, 1]);
  });
});

describe('what a group does behind its in-batch producers (s9.9, task 0050)', () => {
  const LIMIT = 2;

  it('should follow a refused producer to the lanes without spending its budget, even at the limit', () => {
    // a refused group is also marked failed by the loop: the refusal decides
    expect(producerOutcome([0], [true], [true], 0, LIMIT)).toBe('refused_producer');
    expect(producerOutcome([0], [true], [false], LIMIT, LIMIT)).toBe('refused_producer');
  });

  it('should defer behind a failed producer while its budget lasts, then apply', () => {
    expect(producerOutcome([0], [false], [true], 0, LIMIT)).toBe('failed_producer');
    expect(producerOutcome([0], [false], [true], LIMIT - 1, LIMIT)).toBe('failed_producer');
    expect(producerOutcome([0], [false], [true], LIMIT, LIMIT)).toBe('apply');
  });

  it('should apply with no producer, or producers that applied', () => {
    expect(producerOutcome(undefined, [], [], 0, LIMIT)).toBe('apply');
    expect(producerOutcome([0, 1], [false, false], [false, false], 0, LIMIT)).toBe('apply');
  });

  it('should send a whole chain behind a refused head to the lanes, the loop marking each one it defers', () => {
    // head 0 refused; 1 depends on 0, 2 on 1, 3 on nothing
    const order = [{ dependsOn: [] }, { dependsOn: [0] }, { dependsOn: [1] }, { dependsOn: [] }];
    const refusedAt = [true, false, false, false];
    const failedAt = [true, false, false, false];
    const outcomes = order.map((group, i) => {
      if (i === 0) return 'refused';
      const outcome = producerOutcome(group.dependsOn, refusedAt, failedAt, LIMIT, LIMIT);
      if (outcome === 'refused_producer') {
        refusedAt[i] = true;
        failedAt[i] = true;
      }
      return outcome;
    });
    expect(outcomes).toEqual(['refused', 'refused_producer', 'refused_producer', 'apply']);
  });

  it('should tell a stale upsert basis from a ref change', () => {
    expect(refusalReason(SequencerRefChangeInBatchError({ id: 'x', key: SEQUENCER_UPSERT_BASIS_KEY }))).toBe('stale_basis_in_batch');
    expect(refusalReason(SequencerRefChangeInBatchError({ id: 'x', key: 'objectLabel' }))).toBe('ref_change_in_batch');
  });
});
