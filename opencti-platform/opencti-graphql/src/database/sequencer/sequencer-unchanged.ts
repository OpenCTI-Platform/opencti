// task 0050: the results the sequencer settled as recorded no-ops (sequencer-noop-memo.ts). The stored document
// did not change, so the live update and the cache refresh of its creation (notify on an ADDED topic) would carry
// nothing new: under noop_skip_notify they are left out; any other topic still publishes. Kept apart from the loop so
// that redis.ts reads it without importing it.
import { SEQUENCER_CONFIG } from './sequencer-config';

const unchanged = new WeakSet<object>();

// A complete result carries the element under `element`: both are what a caller may notify
export const markUnchangedResult = (result: unknown) => {
  if (result === null || typeof result !== 'object') return;
  unchanged.add(result);
  const { element } = result as { element?: unknown };
  if (element !== null && typeof element === 'object') unchanged.add(element);
};

// A result the sequencer settled from its memo: marked under noop_skip_notify only
export const markSettledNoop = (result: unknown) => {
  if (SEQUENCER_CONFIG.noopSkipNotify) markUnchangedResult(result);
};

export const isUnchangedResult = (instance: unknown): boolean => instance !== null && typeof instance === 'object' && unchanged.has(instance);
