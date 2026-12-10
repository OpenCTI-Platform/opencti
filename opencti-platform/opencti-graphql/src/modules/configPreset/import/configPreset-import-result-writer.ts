import { logApp } from '../../../config/conf';
import type { AuthContext, AuthUser } from '../../../types/user';
import { updateConfigPresetImportRunning } from './configPreset-import-running';
import { applyConfigPresetImportRunEvent } from './configPreset-import-session-domain';
import type { ConfigPresetImportItemResult } from './configPreset-import-session';

// The results of a real import reach the session and the running record by batch, not one item at a time: a write per item cost three
// Redis round trips (the ownership check, the append, the running record), more than the write of a small item itself.
// The wizard's progress then moves by batch, at most a second behind.
export const CONFIG_PRESET_IMPORT_RESULTS_BATCH_SIZE = 100;
export const CONFIG_PRESET_IMPORT_RESULTS_BATCH_MS = 1000;

export interface ConfigPresetImportResultWriterStats {
  session_ms: number;
  running_ms: number;
  writes: number;
}

export interface ConfigPresetImportResultWriter {
  // The result of each item at the position of the item; a hole while the item is not processed
  results: ConfigPresetImportItemResult[];
  // How many items have a result
  count: () => number;
  // Records the result of the item at this position, and writes the batch when it is due. A failed write is thrown.
  set: (index: number, result: ConfigPresetImportItemResult) => Promise<void>;
  // Writes the results ready now. A failed write is thrown.
  flush: () => Promise<void>;
  // Writes what is left, once the import is over: a failure is only logged
  close: () => Promise<void>;
  stats: ConfigPresetImportResultWriterStats;
}

export const createConfigPresetImportResultWriter = (
  context: AuthContext,
  user: AuthUser,
  startedAt: string,
  { batchSize = CONFIG_PRESET_IMPORT_RESULTS_BATCH_SIZE, batchMs = CONFIG_PRESET_IMPORT_RESULTS_BATCH_MS } = {},
): ConfigPresetImportResultWriter => {
  const results: ConfigPresetImportItemResult[] = [];
  const stats: ConfigPresetImportResultWriterStats = { session_ms: 0, running_ms: 0, writes: 0 };
  let count = 0;
  // The results before this position are written, or were lost with a failed write: a batch is never sent twice. A failed write leaves
  // its results out of the session's list only: the counts and the report come from `results`, in memory, and the import stops on it.
  let written = 0;
  let lastWriteAt = performance.now();
  // One write at a time, in the order of the batches: the next one starts once the one before ended, whether it failed or not
  let chain: Promise<void> = Promise.resolve();

  // The session keeps the results in the order of the items: a batch is the results with no hole after the last written one. A result
  // that comes after a hole waits for the item before it.
  const readyEnd = () => {
    let end = written;
    while (end < results.length && results[end] !== undefined) {
      end += 1;
    }
    return end;
  };

  const flush = () => {
    const end = readyEnd();
    if (end === written) {
      // Nothing new: waits for the write in flight. Its failure was thrown to the caller whose write it was.
      return chain.catch(() => undefined);
    }
    const batch = results.slice(written, end);
    written = end;
    lastWriteAt = performance.now();
    const write = async () => {
      const sessionAt = performance.now();
      try {
        await applyConfigPresetImportRunEvent(context, user, startedAt, 'ITEM_PROCESSED', { results: batch });
      } finally {
        stats.session_ms += performance.now() - sessionAt;
        stats.writes += 1;
      }
      const runningAt = performance.now();
      // Never throws: a failure is logged
      await updateConfigPresetImportRunning(user, startedAt, end);
      stats.running_ms += performance.now() - runningAt;
    };
    chain = chain.catch(() => undefined).then(write);
    return chain;
  };

  const set = async (index: number, result: ConfigPresetImportItemResult) => {
    if (results[index] === undefined) {
      count += 1;
    }
    results[index] = result;
    const ready = readyEnd() - written;
    if (ready >= batchSize || (ready > 0 && performance.now() - lastWriteAt >= batchMs)) {
      await flush();
    }
  };

  const close = async () => {
    try {
      await flush();
    } catch (err) {
      logApp.warn('[CONFIG PRESET] The last results of the import could not be written in the session', { cause: err });
    }
  };

  return { results, count: () => count, set, flush, close, stats };
};
