import { describe, expect, it } from 'vitest';
import settleWithConcurrency from './settleWithConcurrency';

// A task the test finishes by hand, to see how many run at the same time
const deferred = () => {
  let resolve: () => void = () => {};
  let reject: (error: Error) => void = () => {};
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
};

const flushPromises = () => new Promise((resolve) => {
  setTimeout(resolve, 0);
});

describe('settleWithConcurrency', () => {
  it('never runs more tasks than the limit at once', async () => {
    const tasks = Array.from({ length: 12 }, deferred);
    let running = 0;
    let maxRunning = 0;
    const settled = settleWithConcurrency(tasks, 5, async (task) => {
      running += 1;
      maxRunning = Math.max(maxRunning, running);
      await task.promise;
      running -= 1;
    });

    await flushPromises();
    expect(running).toBe(5);
    for (const task of tasks) {
      task.resolve();
      // eslint-disable-next-line no-await-in-loop
      await flushPromises();
    }
    await settled;

    expect(maxRunning).toBe(5);
  });

  it('returns the results in the order of the items, whatever order they finish in', async () => {
    const tasks = [deferred(), deferred(), deferred()];
    const settled = settleWithConcurrency(tasks, 3, async (task, index) => {
      await task.promise;
      return index;
    });

    tasks[2].resolve();
    tasks[0].resolve();
    tasks[1].resolve();

    expect((await settled).map((result) => result.status === 'fulfilled' && result.value)).toEqual([0, 1, 2]);
  });

  it('keeps going after a failure, and reports it for that item only', async () => {
    const error = new Error('locked');
    const results = await settleWithConcurrency(['a', 'b', 'c'], 1, async (item) => {
      if (item === 'b') throw error;
      return item;
    });

    expect(results).toEqual([
      { status: 'fulfilled', value: 'a' },
      { status: 'rejected', reason: error },
      { status: 'fulfilled', value: 'c' },
    ]);
  });

  it('settles at once with no items', async () => {
    expect(await settleWithConcurrency([], 5, async () => 'never')).toEqual([]);
  });
});
