import { afterEach, describe, expect, it, vi } from 'vitest';
import { setTimeout as sleep } from 'node:timers/promises';
import { ADMIN_USER, testContext } from '../../../../utils/testQuery';
import { logApp } from '../../../../../src/config/conf';
import { FunctionalError } from '../../../../../src/config/errors';
import * as runRedis from '../../../../../src/modules/configPreset/import/configPreset-import-run-redis';
import { getClientBase } from '../../../../../src/database/redis';
import {
  CONFIG_PRESET_IMPORT_RUN_TIMING,
  CONFIG_PRESET_IMPORT_RUN_TTL,
  CONFIG_PRESET_REASON_PREVIEW_TOO_LARGE,
  type ConfigPresetImportRunState,
  dropConfigPresetImportRunsOfUser,
  readConfigPresetImportRunResult,
  readConfigPresetImportRunState,
  startConfigPresetImportRun,
} from '../../../../../src/modules/configPreset/import/configPreset-import-run';

const FILE_ID = 'import/config_preset/run-test-file';
const OTHER_FILE_ID = 'import/config_preset/run-test-other-file';
// Fast timings: a test waits milliseconds, not seconds
const FAST = { startWaitMs: 50, progressMs: 20, heartbeatMs: 50 };

const deferred = <T>() => {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
};

const readState = () => readConfigPresetImportRunState(testContext, ADMIN_USER, 'PREVIEW', FILE_ID);

const waitForStatus = async (status: string, timeoutMs = 3000): Promise<ConfigPresetImportRunState> => {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const state = await readState();
    if (state?.status === status || Date.now() > until) {
      expect(state?.status).toBe(status);
      return state!;
    }
    await sleep(10);
  }
};

describe('Config preset import: runs of the wizard', () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    await dropConfigPresetImportRunsOfUser(ADMIN_USER.id);
  });

  it('should answer a quick run as done at once, its result read once', async () => {
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, compute: async () => ({ answer: 42 }) });
    expect(started.status).toBe('DONE');
    expect(started.percent).toBe(100);
    expect(await readConfigPresetImportRunResult(testContext, ADMIN_USER, 'PREVIEW', FILE_ID, started.run_id)).toEqual({ answer: 42 });
  });

  it('should answer a slow run as running, then show its progress and its result', async () => {
    const step = deferred<void>();
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW',
      fileId: FILE_ID,
      timing: FAST,
      compute: async (_, { onProgress }) => {
        onProgress(0.4);
        await step.promise;
        return { done: true };
      },
    });
    expect(started.status).toBe('RUNNING');
    // Not ready: no result
    expect(await readConfigPresetImportRunResult(testContext, ADMIN_USER, 'PREVIEW', FILE_ID, started.run_id)).toBeNull();
    await vi.waitFor(async () => expect((await readState())?.percent).toBe(40));
    step.resolve();
    const done = await waitForStatus('DONE');
    expect(done.run_id).toBe(started.run_id);
    expect(await readConfigPresetImportRunResult(testContext, ADMIN_USER, 'PREVIEW', FILE_ID, started.run_id)).toEqual({ done: true });
  });

  it('should keep a run that waits on a long step alive with its heartbeat', async () => {
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW',
      fileId: FILE_ID,
      timing: FAST,
      // Ten heartbeats long, waiting (as a read of Elasticsearch does): the timer fires meanwhile
      compute: async () => {
        await sleep(500);
        return {};
      },
    });
    const first = (await readState())!;
    await sleep(250);
    const later = (await readState())!;
    expect(later.status).toBe('RUNNING');
    expect(Date.parse(later.updated_at)).toBeGreaterThan(Date.parse(first.updated_at));
    expect(later.run_id).toBe(started.run_id);
    await waitForStatus('DONE');
  });

  it('should measure how late the heartbeat is when a step keeps the node busy', async () => {
    const info = vi.spyOn(logApp, 'info');
    await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW',
      fileId: FILE_ID,
      timing: FAST,
      compute: async () => {
        // A step that never pauses: the timer cannot fire during it, which is the limit of the heartbeat
        await sleep(30);
        const until = Date.now() + 300;
        while (Date.now() < until) { /* busy */ }
        await sleep(60);
        return {};
      },
    });
    await waitForStatus('DONE');
    const doneLine = info.mock.calls.find(([message]) => message === '[CONFIG PRESET] Run done');
    expect((doneLine?.[1] as { max_timer_lag_ms: number }).max_timer_lag_ms).toBeGreaterThanOrEqual(200);
  });

  it('should follow the newer run when the older one ends between the newer start and its first write', async () => {
    const older = deferred<void>();
    const newer = deferred<void>();
    const first = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW', fileId: FILE_ID, timing: FAST, compute: async () => {
        await older.promise;
        return { run: 'older' };
      },
    });
    const second = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW', fileId: FILE_ID, timing: FAST, compute: async () => {
        await newer.promise;
        return { run: 'newer' };
      },
    });
    older.resolve();
    await sleep(100);
    const state = (await readState())!;
    expect(state.run_id).toBe(second.run_id);
    expect(state.status).toBe('RUNNING');
    expect(await readConfigPresetImportRunResult(testContext, ADMIN_USER, 'PREVIEW', FILE_ID, first.run_id)).toBeNull();
    newer.resolve();
    await waitForStatus('DONE');
    expect(await readConfigPresetImportRunResult(testContext, ADMIN_USER, 'PREVIEW', FILE_ID, second.run_id)).toEqual({ run: 'newer' });
  });

  it('should stop a run at its next heartbeat once it is replaced', async () => {
    const aborted = deferred<boolean>();
    await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW',
      fileId: FILE_ID,
      timing: FAST,
      compute: async (runContext) => {
        runContext.requestAbortSignal!.addEventListener('abort', () => aborted.resolve(true));
        await sleep(2000);
        return {};
      },
    });
    await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, timing: FAST, compute: async () => ({}) });
    expect(await Promise.race([aborted.promise, sleep(1000).then(() => false)])).toBe(true);
  });

  it('should stop a run once the file is dropped, and then read no run', async () => {
    const aborted = deferred<boolean>();
    await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW',
      fileId: FILE_ID,
      timing: FAST,
      compute: async (runContext) => {
        runContext.requestAbortSignal!.addEventListener('abort', () => aborted.resolve(true));
        await sleep(2000);
        return {};
      },
    });
    await dropConfigPresetImportRunsOfUser(ADMIN_USER.id);
    expect(await readState()).toBeNull();
    expect(await Promise.race([aborted.promise, sleep(1000).then(() => false)])).toBe(true);
  });

  it('should fail a run with the reason of its error, and stop its heartbeat', async () => {
    const setState = vi.spyOn(runRedis, 'redisSetConfigPresetImportRunState');
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW',
      fileId: FILE_ID,
      timing: FAST,
      compute: async () => {
        await sleep(100);
        throw FunctionalError('The uploaded file no longer exists', { reason: 'file_missing' });
      },
    });
    const failed = await waitForStatus('FAILED');
    expect(failed.run_id).toBe(started.run_id);
    expect(failed.error_reason).toBe('file_missing');
    const writes = setState.mock.calls.length;
    await sleep(200);
    expect(setState.mock.calls.length).toBe(writes);
    expect(await readConfigPresetImportRunResult(testContext, ADMIN_USER, 'PREVIEW', FILE_ID, started.run_id)).toBeNull();
  });

  it('should fail a run whose result is too large to be kept, with its size in the logs', async () => {
    const warn = vi.spyOn(logApp, 'warn');
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW',
      fileId: FILE_ID,
      maxResultBytes: 10,
      compute: async () => ({ items: Array.from({ length: 100 }, (_, i) => `item-${i}`) }),
    });
    expect(started.status).toBe('FAILED');
    expect(started.error_reason).toBe(CONFIG_PRESET_REASON_PREVIEW_TOO_LARGE);
    const failedLine = warn.mock.calls.find(([message]) => message === '[CONFIG PRESET] Run failed');
    expect((failedLine?.[1] as { result_bytes: number }).result_bytes).toBeGreaterThan(10);
  });

  it('should read a running run whose state was not refreshed for too long as lost', async () => {
    const step = deferred<void>();
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW', fileId: FILE_ID, compute: async () => {
        await step.promise;
        return {};
      }, timing: { startWaitMs: 10 },
    });
    // As a dead node leaves it: no heartbeat since long ago (the live run's next write is seconds away)
    const old = new Date(Date.now() - CONFIG_PRESET_IMPORT_RUN_TIMING.lostAfterMs - 1000).toISOString();
    await runRedis.redisSetConfigPresetImportRunState(started.run_id, { ...started, updated_at: old }, CONFIG_PRESET_IMPORT_RUN_TTL);
    expect((await readState())?.status).toBe('LOST');
    step.resolve();
  });

  it('should read a pointer whose state is gone as lost', async () => {
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, compute: async () => ({}) });
    await getClientBase().del(`config_preset_import_run_{${started.run_id}}_state`);
    expect((await readState())?.status).toBe('LOST');
  });

  it('should answer the run followed when asked to reuse it, and start again one that failed', async () => {
    const step = deferred<void>();
    const running = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW', fileId: FILE_ID, timing: FAST, compute: async () => {
        await step.promise;
        return { run: 'first' };
      },
    });
    const compute = vi.fn(async () => ({ run: 'second' }));
    expect((await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, reuse: true, compute })).run_id).toBe(running.run_id);
    step.resolve();
    await waitForStatus('DONE');
    expect((await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, reuse: true, compute })).run_id).toBe(running.run_id);
    // Another file is never reused
    const other = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: OTHER_FILE_ID, reuse: true, compute });
    expect(other.run_id).not.toBe(running.run_id);
    expect(compute).toHaveBeenCalledTimes(1);
    const failed = await startConfigPresetImportRun(testContext, ADMIN_USER, {
      kind: 'PREVIEW', fileId: FILE_ID, compute: async () => {
        throw new Error('broken');
      },
    });
    expect(failed.status).toBe('FAILED');
    const again = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, reuse: true, compute });
    expect(again.run_id).not.toBe(failed.run_id);
    expect(again.status).toBe('DONE');
  });

  it('should read no run for another file or another kind', async () => {
    await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, compute: async () => ({}) });
    expect(await readConfigPresetImportRunState(testContext, ADMIN_USER, 'PREVIEW', OTHER_FILE_ID)).toBeNull();
    expect(await readConfigPresetImportRunState(testContext, ADMIN_USER, 'DRY_RUN', FILE_ID)).toBeNull();
  });

  it('should read no run and no result for another user given the file and the run', async () => {
    const otherUser = { ...ADMIN_USER, id: 'config-preset-run-test-other-user', internal_id: 'config-preset-run-test-other-user' };
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'DRY_RUN', fileId: FILE_ID, compute: async () => ({ secret: 1 }) });
    expect(started.status).toBe('DONE');
    expect(await readConfigPresetImportRunState(testContext, otherUser, 'DRY_RUN', FILE_ID)).toBeNull();
    expect(await readConfigPresetImportRunResult(testContext, otherUser, 'DRY_RUN', FILE_ID, started.run_id)).toBeNull();
    expect(await readConfigPresetImportRunResult(testContext, ADMIN_USER, 'DRY_RUN', FILE_ID, started.run_id)).toEqual({ secret: 1 });
    await dropConfigPresetImportRunsOfUser(otherUser.id);
  });

  it('should delete the keys of the run it replaces', async () => {
    const first = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, compute: async () => ({ run: 'first' }) });
    expect(first.status).toBe('DONE');
    const second = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, compute: async () => ({ run: 'second' }) });
    expect(await getClientBase().exists(`config_preset_import_run_{${first.run_id}}_state`, `config_preset_import_run_{${first.run_id}}_result`)).toBe(0);
    expect(await getClientBase().exists(`config_preset_import_run_{${second.run_id}}_state`)).toBe(1);
  });

  it('should renew the expiry of the run on every read', async () => {
    const started = await startConfigPresetImportRun(testContext, ADMIN_USER, { kind: 'PREVIEW', fileId: FILE_ID, compute: async () => ({}) });
    const keys = [`config_preset_import_run_current_${ADMIN_USER.id}_PREVIEW`, `config_preset_import_run_{${started.run_id}}_state`, `config_preset_import_run_{${started.run_id}}_result`];
    await Promise.all(keys.map((key) => getClientBase().expire(key, 5)));
    await readState();
    const ttls = await Promise.all(keys.map((key) => getClientBase().ttl(key)));
    ttls.forEach((ttl) => expect(ttl).toBeGreaterThan(CONFIG_PRESET_IMPORT_RUN_TTL - 10));
  });
});
