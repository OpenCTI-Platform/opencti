import { describe, expect, it } from 'vitest';
import { MAX_CONCURRENT_FEED_TESTS, runFeedTest } from '../../../../src/modules/ingestion/ingestion-common';

// A feed test that runs until it is released
const pendingTest = () => {
  let release: (value: string) => void = () => undefined;
  let fail: (error: Error) => void = () => undefined;
  const promise = new Promise<string>((resolve, reject) => {
    release = resolve;
    fail = reject;
  });
  return { run: () => promise, release, fail };
};

const userNumber = (index: number) => ({ id: `user--${index}` });

describe('ingestion-common: runFeedTest', () => {
  it('should refuse a feed test while the maximum number of feed tests are running', async () => {
    const tests = Array.from({ length: MAX_CONCURRENT_FEED_TESTS }, () => pendingTest());
    const running = tests.map((test, index) => runFeedTest(userNumber(index), test.run));

    await expect(runFeedTest(userNumber(MAX_CONCURRENT_FEED_TESTS), async () => 'extra')).rejects.toThrow('Too many feed tests are running, try again in a moment');

    tests.forEach((test) => test.release('done'));
    expect(await Promise.all(running)).toEqual(tests.map(() => 'done'));
  });

  it('should free the place of a feed test once it ends, in success or in error', async () => {
    const succeeding = pendingTest();
    const failing = pendingTest();
    const running = [runFeedTest(userNumber(1), succeeding.run), runFeedTest(userNumber(2), failing.run).catch((error) => error.message)];

    succeeding.release('done');
    failing.fail(new Error('feed unavailable'));

    expect(await Promise.all(running)).toEqual(['done', 'feed unavailable']);
    expect(await runFeedTest(userNumber(1), async () => 'next')).toBe('next');
    expect(await runFeedTest(userNumber(2), async () => 'other')).toBe('other');
  });

  it('should run one feed test at a time per user, leaving the other places to other users', async () => {
    const first = pendingTest();
    const running = runFeedTest(userNumber(1), first.run);

    await expect(runFeedTest(userNumber(1), async () => 'second')).rejects.toThrow('A feed test of yours is already running, wait for it to end');
    expect(await runFeedTest(userNumber(2), async () => 'other user')).toBe('other user');

    first.release('done');
    expect(await running).toBe('done');
    expect(await runFeedTest(userNumber(1), async () => 'again')).toBe('again');
  });
});
