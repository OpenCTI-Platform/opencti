import type { Response } from 'express';
import { logApp } from '../../../config/conf';
import { getRequestId } from '../../../http/httpUtils';
import type { AuthContext, AuthUser } from '../../../types/user';
import type { ConfigPresetBundle, ConfigPresetBundleItem } from './configPreset-import-types';

// What the preview or a dry run tells the logs: one line when the items are computed, with the time per
// type, and one warning naming the item (or the family read ahead) a failure comes from. Nothing per item: a bundle can hold tens of
// thousands. Read with the GraphQL line of the same request (request_id).

export type ConfigPresetImportLogSource = 'preview' | 'dry_run';

// A dry run is sent after each change of the selection: its end is worth an info line only when it was slow
const SLOW_DRY_RUN_MS = 5000;
const SHAPE_DEPTH = 2;
const SHAPE_MAX_KEYS = 40;

interface ConfigPresetImportTypeStats {
  items: number;
  existing: number;
  ms: number;
  max_ms: number;
  slowest_id?: string;
}

export interface ConfigPresetImportLog {
  source: ConfigPresetImportLogSource;
  startedAt: number;
  // The request, the bundle and the time of each step, added as they run
  meta: Record<string, unknown>;
  types: Map<string, ConfigPresetImportTypeStats>;
}

const elapsedMs = (startedAt: number) => Math.round(performance.now() - startedAt);

// The keys of a value and the type of each, never a value: what differs between two exports (a field absent, null instead of a list)
// without what a configuration can hold (credentials, tokens in a URI, headers). A string, so that a log collector does not map its keys.
export const describeConfigPresetItemShape = (value: unknown, depth = SHAPE_DEPTH): string => {
  if (value === null) {
    return 'null';
  }
  if (Array.isArray(value)) {
    if (value.length === 0 || depth <= 0) {
      return `array(${value.length})`;
    }
    // The elements are described at the level of the array (a list of objects shows their keys), a list in a list one level down
    const kinds = [...new Set(value.map((element) => describeConfigPresetItemShape(element, Array.isArray(element) ? depth - 1 : depth)))];
    return `array(${value.length}) of ${kinds.length === 1 ? kinds[0] : `mixed(${kinds.slice(0, 3).join(' | ')})`}`;
  }
  if (typeof value === 'object') {
    if (depth <= 0) {
      return 'object';
    }
    const keys = Object.keys(value).sort();
    const fields = keys.slice(0, SHAPE_MAX_KEYS).map((key) => `${key}: ${describeConfigPresetItemShape((value as Record<string, unknown>)[key], depth - 1)}`);
    const more = keys.length > SHAPE_MAX_KEYS ? [`…${keys.length - SHAPE_MAX_KEYS} more`] : [];
    return `{ ${[...fields, ...more].join(', ')} }`;
  }
  return typeof value;
};

// The id the HTTP layer gave the request, the one of its GraphQL line: the authenticated context keeps the response (untyped in AuthContext)
const requestIdOf = (context: AuthContext) => {
  const { res } = context as AuthContext & { res?: Response };
  return res ? getRequestId(res) : undefined;
};

// runId: the run of the wizard that computes it, which the lines of the run (started, done, read) carry too
export const startConfigPresetImportLog = (
  context: AuthContext,
  user: AuthUser,
  source: ConfigPresetImportLogSource,
  fileId: string,
  runId?: string,
): ConfigPresetImportLog => ({
  source,
  startedAt: performance.now(),
  meta: { source, request_id: requestIdOf(context), run_id: runId, user_id: user.id, file_id: fileId },
  types: new Map(),
});

// The bundle as it was exported, once it is read: where it comes from says a lot about what it holds
export const recordConfigPresetImportBundle = (log: ConfigPresetImportLog, bundle: ConfigPresetBundle) => {
  log.meta.bundle = {
    openCTI_version: bundle.metadata.openCTI_version,
    bundle_name: bundle.metadata.bundle_name,
    generated_at: bundle.metadata.generated_at,
    items: bundle.items.length,
    ignored: bundle.ignored.length,
  };
};

// The time of a step since it started
type ConfigPresetImportLogStep = 'read_ms' | 'prepare_ms' | 'compute_ms' | 'build_ms';

export const recordConfigPresetImportStep = (log: ConfigPresetImportLog | undefined, step: ConfigPresetImportLogStep, startedAt: number) => {
  if (log) {
    log.meta[step] = elapsedMs(startedAt);
  }
};

export const recordConfigPresetImportItem = (log: ConfigPresetImportLog | undefined, item: ConfigPresetBundleItem, ms: number, exists: boolean) => {
  if (!log) {
    return;
  }
  const stats = log.types.get(item.type) ?? { items: 0, existing: 0, ms: 0, max_ms: 0 };
  stats.items += 1;
  stats.ms += ms;
  if (exists) {
    stats.existing += 1;
  }
  if (ms > stats.max_ms) {
    stats.max_ms = ms;
    stats.slowest_id = item.id;
  }
  log.types.set(item.type, stats);
};

// Everything known so far: the request, the bundle, the steps and the time per type. The logger keeps the first 100 keys of a line and
// drops false and 0 (prepareLogMetadata): one string per type costs no key and keeps its zeros, whatever the number of types.
const summaryOf = (log: ConfigPresetImportLog) => ({
  ...log.meta,
  duration_ms: elapsedMs(log.startedAt),
  types: [...log.types.entries()].map(([type, stats]) => {
    const avg = Math.round((stats.ms / stats.items) * 10) / 10;
    return `${type}: ${stats.items} items, ${stats.existing} existing, ${Math.round(stats.ms)} ms, avg ${avg} ms, max ${Math.round(stats.max_ms)} ms (${stats.slowest_id})`;
  }),
});

export const endConfigPresetImportLog = (log: ConfigPresetImportLog) => {
  const summary = summaryOf(log);
  if (log.source === 'dry_run' && summary.duration_ms < SLOW_DRY_RUN_MS) {
    logApp.debug('[CONFIG PRESET] Bundle items computed', summary);
  } else {
    logApp.info('[CONFIG PRESET] Bundle items computed', summary);
  }
};

// The real import: one info line per family once its items are processed, to tell where the time of a large import goes. An item's time
// is the importer's (lookups and writes); the bookkeeping (the results in the session, the running record, written by batch) is counted
// apart. Nothing per item: a family can hold tens of thousands.

// What the results writer spent so far, summed over the import
export interface ConfigPresetImportBookkeeping {
  session_ms: number;
  running_ms: number;
  writes: number;
}

interface ConfigPresetImportFamilyTimings {
  type: string;
  startedAt: number;
  items: number[];
  // The bookkeeping when the family started: the family's is the difference at its end
  bookkeeping: ConfigPresetImportBookkeeping;
}

export interface ConfigPresetImportTimings {
  meta: Record<string, unknown>;
  readBookkeeping: () => ConfigPresetImportBookkeeping;
  family?: ConfigPresetImportFamilyTimings;
}

const roundMs = (ms: number) => Math.round(ms * 10) / 10;

// Nearest rank: the value under which p percent of the sorted values are
const percentileOf = (sorted: number[], p: number) => sorted[Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)];

// durationMs: from the first item of the family to the end of the bookkeeping of its last one (the read-ahead of a slice included)
export const summarizeConfigPresetImportFamily = (items: number[], durationMs: number, bookkeeping: ConfigPresetImportBookkeeping) => {
  const sorted = [...items].sort((a, b) => a - b);
  return {
    items: items.length,
    duration_ms: Math.round(durationMs),
    ms_per_item: roundMs(durationMs / items.length),
    item_p50_ms: roundMs(percentileOf(sorted, 50)),
    item_p95_ms: roundMs(percentileOf(sorted, 95)),
    item_max_ms: roundMs(sorted[sorted.length - 1]),
    item_ms: Math.round(items.reduce((sum, ms) => sum + ms, 0)),
    session_ms: Math.round(bookkeeping.session_ms),
    running_ms: Math.round(bookkeeping.running_ms),
    writes: bookkeeping.writes,
  };
};

export const startConfigPresetImportTimings = (
  meta: Record<string, unknown>,
  readBookkeeping: () => ConfigPresetImportBookkeeping,
): ConfigPresetImportTimings => ({ meta, readBookkeeping });

// The line of the family in progress, once its results are written. Called again with no family in progress, it writes nothing.
export const endConfigPresetImportFamilyTimings = (timings: ConfigPresetImportTimings) => {
  const { family } = timings;
  if (family && family.items.length > 0) {
    const now = timings.readBookkeeping();
    const bookkeeping = {
      session_ms: now.session_ms - family.bookkeeping.session_ms,
      running_ms: now.running_ms - family.bookkeeping.running_ms,
      writes: now.writes - family.bookkeeping.writes,
    };
    const summary = summarizeConfigPresetImportFamily(family.items, performance.now() - family.startedAt, bookkeeping);
    logApp.info('[CONFIG PRESET] Import family processed', { ...timings.meta, family: family.type, ...summary });
  }
  timings.family = undefined;
};

// startedAt: when the item started (performance.now()). An item of another family ends the line of the one before, if it was not ended.
export const recordConfigPresetImportItemTiming = (timings: ConfigPresetImportTimings, type: string, startedAt: number, itemMs: number) => {
  if (timings.family && timings.family.type !== type) {
    endConfigPresetImportFamilyTimings(timings);
  }
  const family = timings.family ?? { type, startedAt, items: [], bookkeeping: { ...timings.readBookkeeping() } };
  family.items.push(itemMs);
  timings.family = family;
};

// A warning: the GraphQL line of the request records the failure already, this one says where it happened; the user can retry.
// cancelled is read from the request, not from the error: a cut request fails as whatever database call was running. It is written only
// when true (the logger drops false). Where the failure happened and why come first: they are what the line is for.
export const logConfigPresetImportFailure = (
  log: ConfigPresetImportLog | undefined,
  context: AuthContext,
  message: string,
  err: unknown,
  details: Record<string, unknown>,
) => {
  if (log) {
    const cancelled = context.requestAbortSignal?.aborted ? { cancelled: true } : {};
    logApp.warn(`[CONFIG PRESET] ${message}`, { ...details, ...cancelled, cause: err, ...summaryOf(log) });
  }
};
