// How many items of a family that allows it (concurrent) a real import writes at the same time. Each item still goes through the domain
// (lock per entity, history, stream event): the bound keeps a live platform from being flooded, as the workers' own writes do. With 8,
// the 53K labels of a large bundle keep the pool full (7.9 items running on average) and take 80 s instead of most of 15 min.
export const CONFIG_PRESET_IMPORT_CONCURRENCY = 8;

// Runs the items at these positions, at most `concurrency` at a time, started in the order given.
// - Two items with the same key run one after the other: the second starts once the first ended, whether it failed or not, and finds
//   what the first wrote as an item that exists. A bundle never holds the same item twice (it is refused when read), so this only guards
//   a caller that would pass one: the domain's lock per entity would not, as an import writes without a refresh and the lookup under the
//   lock is a search, which does not see an entity written a moment before.
// - shouldStop is read before each item starts: once it answers true, no item starts, the ones running finish.
// - An item that throws stops the next ones from starting too; once the running ones finished, its error is thrown. An item that only
//   fails is not an error: processItem records it.
export const runConfigPresetImportPool = async (
  indexes: number[],
  concurrency: number,
  keyOf: (index: number) => string,
  shouldStop: () => boolean,
  processItem: (index: number) => Promise<void>,
): Promise<void> => {
  let next = 0;
  let failure: { error: unknown } | null = null;
  const running = new Map<string, Promise<void>>();
  const worker = async () => {
    while (!failure && next < indexes.length && !shouldStop()) {
      const index = indexes[next];
      next += 1;
      const key = keyOf(index);
      const previous = running.get(key);
      const run = (async () => {
        if (previous) {
          await previous.catch(() => undefined);
        }
        await processItem(index);
      })();
      running.set(key, run);
      try {
        await run;
      } catch (error) {
        failure = failure ?? { error };
      } finally {
        if (running.get(key) === run) {
          running.delete(key);
        }
      }
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, indexes.length)) }, worker));
  if (failure) {
    throw (failure as { error: unknown }).error;
  }
};
