// A run of the wizard computed in the background: a preview, or the dry run of a selection. No request waits for it longer than a few
// seconds: the start answers with the state of the run, the wizard asks for the state every second, then for the result once it is ready.
// Any node answers: the state and the result are in Redis.
//
// One run is followed per user and kind (one pending upload per user): the pointer names it, and only a start writes it. A run writes only
// its own keys (its state, its result), so a run that was replaced can never overwrite what the newer one wrote. It stops itself when the
// pointer names another run or is gone (a new start, a new upload, the import). Two tabs of the same user replace each other's runs.
//
// A running run tells it is alive every few seconds (the heartbeat). A run whose state was not refreshed for LOST_AFTER_MS is read as lost:
// its node died or restarted. The heartbeat is a timer: it is late when the run keeps the node busy without a pause, which is measured and
// logged (max_timer_lag_ms), so that a lost run that was in fact alive can be told from the logs.
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import { logApp, NODE_INSTANCE_ID } from '../../../config/conf';
import {
  redisDeleteConfigPresetImportRun,
  redisDeleteConfigPresetImportRunPointer,
  redisExpireConfigPresetImportRun,
  redisExpireConfigPresetImportRunPointer,
  redisFinishConfigPresetImportRun,
  redisGetConfigPresetImportRunPointer,
  redisGetConfigPresetImportRunResult,
  redisGetConfigPresetImportRunState,
  redisSetConfigPresetImportRunPointer,
  redisSetConfigPresetImportRunState,
} from './configPreset-import-run-redis';
import type { AuthContext, AuthUser } from '../../../types/user';
import { getConfigPresetPlatformId } from './configPreset-import-utils';

const gzip = promisify(zlib.gzip);
const gunzip = promisify(zlib.gunzip);

const RUN_VERSION = 1;

// The same values as the GraphQL enum ConfigPresetImportRunKind
export type ConfigPresetImportRunKind = 'PREVIEW' | 'DRY_RUN';
// LOST is never stored: it is read from a running state that was not refreshed for too long
export type ConfigPresetImportRunStatus = 'RUNNING' | 'DONE' | 'FAILED' | 'LOST';

export const CONFIG_PRESET_IMPORT_RUN_KINDS: ConfigPresetImportRunKind[] = ['PREVIEW', 'DRY_RUN'];

// The reason of a run that failed because its result is too big to be kept: the wizard tells the user to export fewer families
export const CONFIG_PRESET_REASON_PREVIEW_TOO_LARGE = 'preview_too_large';

export const CONFIG_PRESET_IMPORT_RUN_TIMING = {
  // How long a start waits for its run: a small bundle is answered at once, as before
  startWaitMs: 3000,
  // How often a running run writes its progress, when it moved
  progressMs: 1000,
  // How often a running run checks that it is still the one followed and tells it is alive
  heartbeatMs: 5000,
  // A running state older than this is read as lost (the slowest steps seen on a big bundle take about 5 s between two progress writes)
  lostAfterMs: 30000,
};
// In seconds, renewed by every read and by the heartbeat: it counts from the last use of the run
export const CONFIG_PRESET_IMPORT_RUN_TTL = 15 * 60;
// The size of a result once compressed. Bigger, the run fails with preview_too_large
export const CONFIG_PRESET_IMPORT_RUN_MAX_RESULT_BYTES = 16 * 1024 * 1024;

interface ConfigPresetImportRunPointer {
  v: typeof RUN_VERSION;
  platform_id: string;
  run_id: string;
  file_id: string;
}

export interface ConfigPresetImportRunState {
  v: typeof RUN_VERSION;
  run_id: string;
  kind: ConfigPresetImportRunKind;
  file_id: string;
  status: ConfigPresetImportRunStatus;
  // 0 to 100, only goes up; 100 once the result is ready
  percent: number;
  started_at: string;
  updated_at: string;
  // The node that computes the run
  node_id: string;
  // A failed run: the reason the front reads (extensions.data.reason of the error), and the message
  error_reason: string | null;
  error_message: string | null;
}

export interface ConfigPresetImportRunTools {
  // For the logs of the computation
  runId: string;
  // How far the run has got, from 0 to 1
  onProgress: (fraction: number) => void;
}

export interface ConfigPresetImportRunOptions<T> {
  kind: ConfigPresetImportRunKind;
  fileId: string;
  // The computation. Its context is not tied to the request that started it: its abort signal is the run's, raised when it is replaced
  compute: (runContext: AuthContext, tools: ConfigPresetImportRunTools) => Promise<T>;
  // What the start line of the logs says of the run (a selection size), never a value of the bundle
  meta?: Record<string, unknown>;
  // The run followed for this file, when it runs or is done, is answered instead of starting another one (the wizard opened again,
  // another tab, a page that needs the preview): only a run that failed or was lost is started again
  reuse?: boolean;
  timing?: Partial<typeof CONFIG_PRESET_IMPORT_RUN_TIMING>;
  maxResultBytes?: number;
}

const errorReasonOf = (err: unknown): string | null => {
  const reason = (err as { extensions?: { data?: { reason?: unknown } } })?.extensions?.data?.reason;
  return typeof reason === 'string' ? reason : null;
};

const readPointer = async (context: AuthContext, user: AuthUser, kind: ConfigPresetImportRunKind): Promise<ConfigPresetImportRunPointer | null> => {
  const pointer = (await redisGetConfigPresetImportRunPointer(user.id, kind)) as Partial<ConfigPresetImportRunPointer> | null;
  if (!pointer || pointer.v !== RUN_VERSION || pointer.platform_id !== await getConfigPresetPlatformId(context) || !pointer.run_id) {
    return null;
  }
  return pointer as ConfigPresetImportRunPointer;
};

const readState = async (runId: string): Promise<ConfigPresetImportRunState | null> => {
  const state = (await redisGetConfigPresetImportRunState(runId)) as Partial<ConfigPresetImportRunState> | null;
  if (!state || state.v !== RUN_VERSION || state.run_id !== runId) {
    return null;
  }
  return state as ConfigPresetImportRunState;
};

// A running state that was not refreshed for too long is lost
const withLost = (state: ConfigPresetImportRunState, now = Date.now()): ConfigPresetImportRunState => {
  if (state.status === 'RUNNING' && now - Date.parse(state.updated_at) > CONFIG_PRESET_IMPORT_RUN_TIMING.lostAfterMs) {
    return { ...state, status: 'LOST' };
  }
  return state;
};

// The state of the run followed for this user, kind and file; null when there is none (none started, expired, another file, another
// platform). A read renews the expiry of the run.
export const readConfigPresetImportRunState = async (
  context: AuthContext,
  user: AuthUser,
  kind: ConfigPresetImportRunKind,
  fileId: string,
): Promise<ConfigPresetImportRunState | null> => {
  const pointer = await readPointer(context, user, kind);
  if (!pointer || pointer.file_id !== fileId) {
    return null;
  }
  const stored = await readState(pointer.run_id);
  const state: ConfigPresetImportRunState = stored ? withLost(stored) : {
    // The pointer outlived its state: the run is gone with its node
    v: RUN_VERSION,
    run_id: pointer.run_id,
    kind,
    file_id: fileId,
    status: 'LOST',
    percent: 0,
    started_at: '',
    updated_at: '',
    node_id: '',
    error_reason: null,
    error_message: null,
  };
  await Promise.all([
    redisExpireConfigPresetImportRunPointer(user.id, kind, CONFIG_PRESET_IMPORT_RUN_TTL),
    redisExpireConfigPresetImportRun(pointer.run_id, CONFIG_PRESET_IMPORT_RUN_TTL),
  ]).catch((err) => logApp.warn('[CONFIG PRESET] The expiry of a run could not be renewed', { run_id: pointer.run_id, cause: err }));
  if (state.status !== 'RUNNING') {
    logApp.debug('[CONFIG PRESET] Run read', { run_id: state.run_id, kind, status: state.status, node_id: NODE_INSTANCE_ID, run_node_id: state.node_id });
  }
  return state;
};

// Starts a run and replaces the one followed for this user and kind, which stops at its next heartbeat. Waits up to startWaitMs for it:
// the answer is its state, done when it was quick. The result is always read with readConfigPresetImportRunResult.
export const startConfigPresetImportRun = async <T>(
  context: AuthContext,
  user: AuthUser,
  { kind, fileId, compute, meta = {}, reuse = false, timing = {}, maxResultBytes = CONFIG_PRESET_IMPORT_RUN_MAX_RESULT_BYTES }: ConfigPresetImportRunOptions<T>,
): Promise<ConfigPresetImportRunState> => {
  const { startWaitMs, progressMs, heartbeatMs } = { ...CONFIG_PRESET_IMPORT_RUN_TIMING, ...timing };
  if (reuse) {
    const current = await readConfigPresetImportRunState(context, user, kind, fileId);
    if (current?.status === 'RUNNING' || current?.status === 'DONE') {
      return current;
    }
  }
  const runId = crypto.randomUUID();
  const platformId = await getConfigPresetPlatformId(context);
  const startedAt = performance.now();
  const now = new Date().toISOString();
  let state: ConfigPresetImportRunState = {
    v: RUN_VERSION,
    run_id: runId,
    kind,
    file_id: fileId,
    status: 'RUNNING',
    percent: 0,
    started_at: now,
    updated_at: now,
    node_id: NODE_INSTANCE_ID,
    error_reason: null,
    error_message: null,
  };
  const logMeta = { run_id: runId, kind, user_id: user.id, file_id: fileId, node_id: NODE_INSTANCE_ID };
  // The state first: a pointer is never read without the state of its run
  await redisSetConfigPresetImportRunState(runId, state, CONFIG_PRESET_IMPORT_RUN_TTL);
  const previous = (await redisGetConfigPresetImportRunPointer(user.id, kind)) as Partial<ConfigPresetImportRunPointer> | null;
  await redisSetConfigPresetImportRunPointer(user.id, kind, { v: RUN_VERSION, platform_id: platformId, run_id: runId, file_id: fileId }, CONFIG_PRESET_IMPORT_RUN_TTL);
  // The run replaced is no longer read: its keys go now rather than at their expiry
  if (previous?.run_id && previous.run_id !== runId) {
    await redisDeleteConfigPresetImportRun(previous.run_id)
      .catch((err) => logApp.warn('[CONFIG PRESET] The keys of a replaced run could not be deleted', { ...logMeta, previous_run_id: previous.run_id, cause: err }));
  }
  logApp.info('[CONFIG PRESET] Run started', { ...logMeta, ...meta });

  const controller = new AbortController();
  const runContext: AuthContext = { ...context, requestAbortSignal: controller.signal };
  let percent = 0;
  let writtenPercent = 0;
  let isEnded = false;
  let lastHeartbeat = performance.now();
  let lastTick = performance.now();
  let maxTimerLagMs = 0;
  // The writes of a run are made one after the other: a heartbeat never lands after the end and sends the state back to running
  let writes: Promise<void> = Promise.resolve();
  const write = (doWrite: () => Promise<void>) => {
    writes = writes.then(doWrite).catch((err) => logApp.warn('[CONFIG PRESET] A run could not write its state', { ...logMeta, cause: err }));
    return writes;
  };
  const writeRunning = () => write(async () => {
    if (isEnded) {
      return;
    }
    state = { ...state, percent: writtenPercent, updated_at: new Date().toISOString() };
    await redisSetConfigPresetImportRunState(runId, state, CONFIG_PRESET_IMPORT_RUN_TTL);
  });
  // Whether the pointer still names this run; a read that fails says yes: a run is not stopped because Redis did not answer once
  const isFollowed = async () => {
    try {
      const pointer = (await redisGetConfigPresetImportRunPointer(user.id, kind)) as Partial<ConfigPresetImportRunPointer> | null;
      return pointer?.run_id === runId;
    } catch (err) {
      logApp.warn('[CONFIG PRESET] A run could not read whether it is still followed', { ...logMeta, cause: err });
      return true;
    }
  };
  const stop = (why: string) => {
    if (isEnded) {
      return;
    }
    isEnded = true;
    controller.abort();
    logApp.info('[CONFIG PRESET] Run stopped', { ...logMeta, why, run_ms: Math.round(performance.now() - startedAt) });
  };
  const tick = async () => {
    const tickAt = performance.now();
    maxTimerLagMs = Math.max(maxTimerLagMs, Math.round(tickAt - lastTick - progressMs));
    lastTick = tickAt;
    if (isEnded) {
      return;
    }
    if (tickAt - lastHeartbeat >= heartbeatMs) {
      lastHeartbeat = tickAt;
      if (!await isFollowed()) {
        stop('replaced');
        return;
      }
      writtenPercent = percent;
      await writeRunning();
      // The pointer lives as long as its run: a run longer than the TTL would otherwise stop itself
      await redisExpireConfigPresetImportRunPointer(user.id, kind, CONFIG_PRESET_IMPORT_RUN_TTL)
        .catch((err) => logApp.warn('[CONFIG PRESET] A run could not renew its pointer', { ...logMeta, cause: err }));
    } else if (percent > writtenPercent) {
      writtenPercent = percent;
      await writeRunning();
    }
  };
  const timer = setInterval(() => {
    tick().catch((err) => logApp.warn('[CONFIG PRESET] The heartbeat of a run failed', { ...logMeta, cause: err }));
  }, progressMs);
  timer.unref();

  const run = (async () => {
    try {
      const result = await compute(runContext, {
        runId,
        onProgress: (fraction) => {
          percent = Math.max(percent, Math.min(99, Math.round(fraction * 100)));
        },
      });
      if (isEnded) {
        return;
      }
      const compressed = await gzip(Buffer.from(JSON.stringify(result)));
      if (isEnded) {
        return;
      }
      if (compressed.length > maxResultBytes) {
        throw Object.assign(new Error('The result of the run is too large to be kept'), {
          extensions: { data: { reason: CONFIG_PRESET_REASON_PREVIEW_TOO_LARGE, size: compressed.length } },
        });
      }
      await write(async () => {
        isEnded = true;
        state = { ...state, status: 'DONE', percent: 100, updated_at: new Date().toISOString() };
        await redisFinishConfigPresetImportRun(runId, state, compressed, CONFIG_PRESET_IMPORT_RUN_TTL);
      });
      logApp.info('[CONFIG PRESET] Run done', { ...logMeta, run_ms: Math.round(performance.now() - startedAt), result_bytes: compressed.length, max_timer_lag_ms: maxTimerLagMs });
    } catch (err) {
      if (isEnded) {
        // Replaced: what it throws is the abort it was asked for
        return;
      }
      const reason = errorReasonOf(err);
      const size = (err as { extensions?: { data?: { size?: number } } })?.extensions?.data?.size;
      await write(async () => {
        isEnded = true;
        state = {
          ...state,
          status: 'FAILED',
          updated_at: new Date().toISOString(),
          error_reason: reason,
          error_message: err instanceof Error ? err.message : String(err),
        };
        await redisSetConfigPresetImportRunState(runId, state, CONFIG_PRESET_IMPORT_RUN_TTL);
      });
      logApp.warn('[CONFIG PRESET] Run failed', {
        ...logMeta,
        cause: err,
        reason,
        result_bytes: size,
        run_ms: Math.round(performance.now() - startedAt),
        max_timer_lag_ms: maxTimerLagMs,
      });
    } finally {
      // A run that threw stops telling it is alive: it is read as failed, or lost if even its end could not be written
      clearInterval(timer);
    }
  })();

  let waitTimer: NodeJS.Timeout | undefined;
  await Promise.race([run, new Promise((resolve) => {
    waitTimer = setTimeout(resolve, startWaitMs);
  })]);
  clearTimeout(waitTimer);
  // What the writes queued so far hold: a run done within the wait answers done
  await writes;
  return state;
};

// The result of the run, when it is the one followed for this file and it is done; null otherwise (replaced, expired, not done).
export const readConfigPresetImportRunResult = async <T>(
  context: AuthContext,
  user: AuthUser,
  kind: ConfigPresetImportRunKind,
  fileId: string,
  runId: string,
): Promise<T | null> => {
  const state = await readConfigPresetImportRunState(context, user, kind, fileId);
  if (!state || state.run_id !== runId || state.status !== 'DONE') {
    return null;
  }
  const startedAt = performance.now();
  const compressed = await redisGetConfigPresetImportRunResult(runId);
  if (!compressed) {
    return null;
  }
  const result = JSON.parse((await gunzip(compressed)).toString()) as T;
  logApp.info('[CONFIG PRESET] Run result read', {
    run_id: runId,
    kind,
    user_id: user.id,
    node_id: NODE_INSTANCE_ID,
    run_node_id: state.node_id,
    result_bytes: compressed.length,
    read_ms: Math.round(performance.now() - startedAt),
  });
  return result;
};

// The file of the user is deleted or replaced (a new upload, start over, the import): the runs followed for it are forgotten, and a run
// still computing stops at its next heartbeat. Its own keys expire. A failure is logged: a run of a file that is gone is read as no run.
export const dropConfigPresetImportRunsOfUser = async (userId: string) => {
  try {
    await Promise.all(CONFIG_PRESET_IMPORT_RUN_KINDS.map((kind) => redisDeleteConfigPresetImportRunPointer(userId, kind)));
  } catch (err) {
    logApp.warn('[CONFIG PRESET] The runs of the wizard could not be forgotten', { user_id: userId, cause: err });
  }
};
