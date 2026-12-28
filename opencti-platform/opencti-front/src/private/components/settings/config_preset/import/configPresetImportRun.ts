import { getConfigPresetErrorReason } from './configPresetImportStep';

// A computation of the wizard that the backend runs in the background (the preview, the dry run of a selection): one request starts it and
// answers within a few seconds, the wizard then asks for its state every second, and for its result once it is done. No request is held
// longer than a few seconds, whatever the size of the bundle.

export interface ConfigPresetImportRun {
  readonly run_id: string;
  // RUNNING, DONE, FAILED, or LOST: the node that computed it stopped (restarted, died)
  readonly status: string;
  readonly percent: number;
  readonly error_reason?: string | null;
  readonly error_message?: string | null;
}

// The reason of a run that was lost again after the restarts it is given
export const CONFIG_PRESET_REASON_RUN_LOST = 'run_lost';

// A run that failed, or was lost too many times: its reason is read as the one of a refusal of the backend (getConfigPresetErrorReason)
export class ConfigPresetImportRunError extends Error {
  readonly reason: string | null;

  constructor(reason: string | null, message: string) {
    super(message);
    this.reason = reason;
  }
}

export interface ConfigPresetImportRunFollower<T> {
  // restart: whether the backend must compute it again even when it has it (the platform changed)
  start: (restart: boolean) => Promise<ConfigPresetImportRun>;
  // The run followed for the file, null when there is none (expired, replaced by a new upload)
  readRun: () => Promise<ConfigPresetImportRun | null>;
  // Null when the run is no longer the one followed, or expired
  readResult: (runId: string) => Promise<T | null>;
  onProgress?: (percent: number) => void;
}

// What follow needs to be told by its caller: a cancelled follow stops asking, and nothing it reads afterwards is given back
export interface ConfigPresetImportRunCancel {
  cancelled: boolean;
}

export const CONFIG_PRESET_IMPORT_RUN_POLL_MS = 1000;
// A lost run is started again this many times, then the follow fails
export const CONFIG_PRESET_IMPORT_RUN_MAX_RESTARTS = 2;

const wait = (ms: number) => new Promise((resolve) => {
  window.setTimeout(resolve, ms);
});

// Starts the run and follows it to its result. A run that is gone (expired, or its result is no longer there) is started again without being
// counted; a lost one is started again at most CONFIG_PRESET_IMPORT_RUN_MAX_RESTARTS times. A request that fails (a network blip, a node
// that restarts), with no reason from the backend, is sent again a second later, as many times. Resolves with the result, rejects with a ConfigPresetImportRunError for a run
// that failed, or with the error of a request that kept failing. A cancelled follow never settles.
export const followConfigPresetImportRun = <T>(
  { start, readRun, readResult, onProgress }: ConfigPresetImportRunFollower<T>,
  cancel: ConfigPresetImportRunCancel,
  restart = false,
): Promise<T> => new Promise<T>((resolve, reject) => {
  const settle = async () => {
    let lostRestarts = 0;
    let failedRequests = 0;
    // No run: the next step starts one, computed again or not
    let run: ConfigPresetImportRun | null = null;
    let restartNext = restart;
    for (;;) {
      if (cancel.cancelled) {
        return;
      }
      try {
        if (run === null) {
          run = await start(restartNext);
        } else if (run.status === 'FAILED') {
          reject(new ConfigPresetImportRunError(run.error_reason ?? null, run.error_message ?? ''));
          return;
        } else if (run.status === 'LOST') {
          lostRestarts += 1;
          if (lostRestarts > CONFIG_PRESET_IMPORT_RUN_MAX_RESTARTS) {
            reject(new ConfigPresetImportRunError(CONFIG_PRESET_REASON_RUN_LOST, 'The computation stopped on the platform'));
            return;
          }
          run = null;
          restartNext = false;
        } else if (run.status === 'DONE') {
          const result = await readResult(run.run_id);
          if (cancel.cancelled) {
            return;
          }
          if (result !== null) {
            resolve(result);
            return;
          }
          // No result: the run was replaced (followed as it is), or it is still the one followed but its result is gone (computed again, or
          // the backend would answer the same run without its result). Neither is a loss
          const current = await readRun();
          restartNext = current?.run_id === run.run_id;
          run = restartNext ? null : current;
        } else {
          onProgress?.(run.percent);
          await wait(CONFIG_PRESET_IMPORT_RUN_POLL_MS);
          if (cancel.cancelled) {
            return;
          }
          // No run any more (expired): started again, which is not a loss
          run = await readRun();
          restartNext = false;
        }
        failedRequests = 0;
      } catch (err) {
        failedRequests += 1;
        // A refusal of the backend (a reason: the file is missing, the bundle is refused) is answered at once: it would come back the same
        if (getConfigPresetErrorReason(err) !== undefined || failedRequests > CONFIG_PRESET_IMPORT_RUN_MAX_RESTARTS) {
          throw err;
        }
        await wait(CONFIG_PRESET_IMPORT_RUN_POLL_MS);
      }
    }
  };
  settle().catch((err) => {
    if (!cancel.cancelled) {
      reject(err);
    }
  });
});
