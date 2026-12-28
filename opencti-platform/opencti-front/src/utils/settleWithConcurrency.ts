/**
 * Like `Promise.allSettled(items.map(task))`, but with at most `limit` tasks running at once.
 *
 * Use it for requests that would otherwise all hit the server together, such as one mutation per object on the
 * same container: each of them locks the container, so too many at once run out of lock retries.
 *
 * @param items The items to process, in order.
 * @param limit The most tasks running at the same time (at least 1).
 * @param task Starts the work for one item.
 * @returns One settled result per item, in the order of `items`, whatever order the tasks finish in.
 */
const settleWithConcurrency = async <T, R>(
  items: readonly T[],
  limit: number,
  task: (item: T, index: number) => Promise<R>,
): Promise<PromiseSettledResult<R>[]> => {
  const results: PromiseSettledResult<R>[] = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const index = next;
      next += 1;
      try {
        results[index] = { status: 'fulfilled', value: await task(items[index], index) };
      } catch (reason) {
        results[index] = { status: 'rejected', reason };
      }
    }
  };
  const workers = Math.max(1, Math.min(limit, items.length));
  await Promise.all(Array.from({ length: workers }, worker));
  return results;
};

export default settleWithConcurrency;
