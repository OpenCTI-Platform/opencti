import { describe, expect, it, vi } from 'vitest';
import { createNoopFastLane, type NoopFastLaneDeps } from '../../../src/database/sequencer/sequencer-noop-fast-lane';
import type { SequencerIntent } from '../../../src/database/sequencer/sequencer-intent';
import type { NoopMemoHit } from '../../../src/database/sequencer/sequencer-noop-memo';

// An intent of the test: its own ids and the target ids of its memo entry (null: no entry any more)
const intentOf = (name: string, own: string[], target: string[] | null) => ({ name, own, target }) as unknown as SequencerIntent;
const ownOf = (intent: SequencerIntent) => (intent as any).own as string[];
const targetOf = (intent: SequencerIntent) => (intent as any).target as string[] | null;
const nameOf = (intent: SequencerIntent) => (intent as any).name as string;

const laneWith = (overrides: Partial<NoopFastLaneDeps> = {}, hitNames: Set<string> | null = null) => {
  const settled: string[] = [];
  const checked: string[][] = [];
  const deps: NoopFastLaneDeps = {
    targetIdsOf: targetOf,
    ownIdsOf: ownOf,
    pendingSnapshot: () => () => false,
    check: async (intents) => {
      checked.push(intents.map(nameOf));
      const hits: NoopMemoHit[] = intents.filter((intent) => !hitNames || hitNames.has(nameOf(intent))).map((intent) => ({ intent, result: { name: nameOf(intent) } }));
      return { hits, rest: intents.filter((intent) => !hits.some((hit) => hit.intent === intent)) };
    },
    settle: (hits) => hits.forEach((hit) => settled.push(nameOf(hit.intent))),
    maxGroup: 100,
    ...overrides,
  };
  return { lane: createNoopFastLane(deps), settled, checked };
};

describe('no-op fast lane (task 0050)', () => {
  it('should settle the hits of a group and hand the misses back', async () => {
    const { lane, settled, checked } = laneWith({}, new Set(['a']));
    const a = intentOf('a', ['a1'], ['t1']);
    const b = intentOf('b', ['b1'], ['t2']);
    expect(await Promise.all([lane.offer(a), lane.offer(b)])).toEqual([true, false]);
    expect(checked).toEqual([['a', 'b']]);
    expect(settled).toEqual(['a']);
  });

  it('should hand back, unchecked, an intent whose target is pending or which has no entry', async () => {
    const { lane, checked } = laneWith({ pendingSnapshot: () => (id) => id === 't1' });
    const onPending = intentOf('pending', ['p1'], ['t0', 't1']);
    const noEntry = intentOf('gone', ['g1'], null);
    const free = intentOf('free', ['f1'], ['t2']);
    expect(await Promise.all([lane.offer(onPending), lane.offer(noEntry), lane.offer(free)])).toEqual([false, false, true]);
    expect(checked).toEqual([['free']]);
  });

  it('should take the pending snapshot before the version read', async () => {
    const order: string[] = [];
    const { lane } = laneWith({
      pendingSnapshot: () => {
        order.push('snapshot');
        return () => false;
      },
      check: async (intents) => {
        order.push('check');
        return { hits: intents.map((intent) => ({ intent, result: {} })), rest: [] };
      },
    });
    await lane.offer(intentOf('a', ['a1'], ['t1']));
    expect(order).toEqual(['snapshot', 'check']);
  });

  it('should hold an intent behind a blocked intent of its group on the same ids', async () => {
    const { lane, checked } = laneWith({ pendingSnapshot: () => (id) => id === 't9' });
    // the writer is blocked (its target pending): the no-op on the writer's own id waits behind it
    const writer = intentOf('writer', ['x1'], ['t9']);
    const behind = intentOf('behind', ['b1'], ['x1']);
    expect(await Promise.all([lane.offer(writer), lane.offer(behind)])).toEqual([false, false]);
    expect(checked).toEqual([]);
  });

  it('should keep a miss pending for the next groups until it is queued', async () => {
    const { lane } = laneWith({}, new Set(['later', 'after']));
    const miss = intentOf('miss', ['m1'], ['t1']);
    expect(await lane.offer(miss)).toBe(false);
    // handed back, not queued yet: a later no-op on its id is blocked
    expect(await lane.offer(intentOf('later', ['l1'], ['m1']))).toBe(false);
    lane.queued(miss);
    // the miss counted once per hand-back: the later one handed back too must be told queued
    lane.queued(intentOf('later', ['l1'], ['m1']));
    expect(await lane.offer(intentOf('after', ['a1'], ['m1']))).toBe(true);
  });

  it('should run one group at a time', async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const starts: string[][] = [];
    const { lane } = laneWith({
      maxGroup: 1,
      check: async (intents) => {
        starts.push(intents.map(nameOf));
        if (nameOf(intents[0]) === 'first') await gate;
        return { hits: intents.map((intent) => ({ intent, result: {} })), rest: [] };
      },
    });
    const tick = () => new Promise((resolve) => {
      setImmediate(resolve);
    });
    const first = lane.offer(intentOf('first', ['f1'], ['t1']));
    await tick();
    // offered while the first group waits for its check
    const second = lane.offer(intentOf('second', ['s1'], ['t2']));
    await tick();
    await tick();
    expect(starts).toEqual([['first']]);
    release();
    expect(await Promise.all([first, second])).toEqual([true, true]);
    expect(starts).toEqual([['first'], ['second']]);
  });

  it('should hand the whole group back when the check fails', async () => {
    const { lane } = laneWith({
      check: vi.fn(async () => {
        throw new Error('es down');
      }),
    });
    expect(await Promise.all([lane.offer(intentOf('a', ['a1'], ['t1'])), lane.offer(intentOf('b', ['b1'], ['t2']))])).toEqual([false, false]);
  });

  it('should answer every offer even when the settlement throws', async () => {
    const { lane } = laneWith({
      settle: () => {
        throw new Error('settle');
      },
    });
    expect(await lane.offer(intentOf('a', ['a1'], ['t1']))).toBe(false);
  });
});
