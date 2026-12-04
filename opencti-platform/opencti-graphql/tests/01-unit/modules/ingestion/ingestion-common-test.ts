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

describe('ingestion-common: runFeedTest', () => {
  it('should refuse a feed test while the maximum number of feed tests are running', async () => {
    const tests = Array.from({ length: MAX_CONCURRENT_FEED_TESTS }, () => pendingTest());
    const running = tests.map((test) => runFeedTest(test.run));

    await expect(runFeedTest(async () => 'extra')).rejects.toThrow('Too many feed tests are running, try again in a moment');

    tests.forEach((test) => test.release('done'));
    expect(await Promise.all(running)).toEqual(tests.map(() => 'done'));
  });

  it('should free the place of a feed test once it ends, in success or in error', async () => {
    const succeeding = pendingTest();
    const failing = pendingTest();
    const running = [runFeedTest(succeeding.run), runFeedTest(failing.run).catch((error) => error.message)];

    succeeding.release('done');
    failing.fail(new Error('feed unavailable'));

    expect(await Promise.all(running)).toEqual(['done', 'feed unavailable']);
    expect(await runFeedTest(async () => 'next')).toBe('next');
    expect(await runFeedTest(async () => 'other')).toBe('other');
  });
});
