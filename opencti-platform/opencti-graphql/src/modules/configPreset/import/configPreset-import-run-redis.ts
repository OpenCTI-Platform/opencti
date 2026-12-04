import { logApp } from '../../../config/conf';
import { getClientBase } from '../../../database/redis';

// The runs of the wizard computed in the background (a preview, a dry run). The pointer of a user and a kind names the run the wizard
// follows: only a start writes it. A run writes only its own keys, the state and the result, which share the hash tag of the run id so that
// one transaction writes the result and the state that says it is ready. The pointer is in another slot: no transaction touches it.
// The TTL is in seconds; the readers renew it, so it counts from the last read.
const configPresetImportRunPointerKey = (userId: string, kind: string) => `config_preset_import_run_current_${userId}_${kind}`;
const configPresetImportRunStateKey = (runId: string) => `config_preset_import_run_{${runId}}_state`;
const configPresetImportRunResultKey = (runId: string) => `config_preset_import_run_{${runId}}_result`;

const parseConfigPresetImportRunJson = (raw: string | null, what: string): unknown | null => {
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    logApp.warn('[CONFIG PRESET] A run of the wizard in Redis could not be parsed', { what });
    return null;
  }
};

export const redisSetConfigPresetImportRunPointer = async (userId: string, kind: string, pointer: object, ttl: number) => {
  await getClientBase().set(configPresetImportRunPointerKey(userId, kind), JSON.stringify(pointer), 'EX', ttl);
};

// The parsed pointer, null when absent or unreadable: the caller checks its content
export const redisGetConfigPresetImportRunPointer = async (userId: string, kind: string): Promise<unknown | null> => {
  return parseConfigPresetImportRunJson(await getClientBase().get(configPresetImportRunPointerKey(userId, kind)), 'pointer');
};

// The value is left as it is: only its expiry moves
export const redisExpireConfigPresetImportRunPointer = async (userId: string, kind: string, ttl: number) => {
  await getClientBase().expire(configPresetImportRunPointerKey(userId, kind), ttl);
};

export const redisDeleteConfigPresetImportRunPointer = async (userId: string, kind: string) => {
  await getClientBase().del(configPresetImportRunPointerKey(userId, kind));
};

export const redisSetConfigPresetImportRunState = async (runId: string, state: object, ttl: number) => {
  await getClientBase().set(configPresetImportRunStateKey(runId), JSON.stringify(state), 'EX', ttl);
};

export const redisGetConfigPresetImportRunState = async (runId: string): Promise<unknown | null> => {
  return parseConfigPresetImportRunJson(await getClientBase().get(configPresetImportRunStateKey(runId)), 'state');
};

// The result and the state that says it is ready, in one transaction: a reader never sees a ready state without its result
export const redisFinishConfigPresetImportRun = async (runId: string, state: object, result: Buffer, ttl: number) => {
  await getClientBase().multi()
    .set(configPresetImportRunResultKey(runId), result, 'EX', ttl)
    .set(configPresetImportRunStateKey(runId), JSON.stringify(state), 'EX', ttl)
    .exec();
};

export const redisGetConfigPresetImportRunResult = async (runId: string): Promise<Buffer | null> => {
  return getClientBase().getBuffer(configPresetImportRunResultKey(runId));
};

// A replaced run: nobody reads its keys any more. Both share the hash tag of the run, so one DEL removes them
export const redisDeleteConfigPresetImportRun = async (runId: string) => {
  await getClientBase().del(configPresetImportRunStateKey(runId), configPresetImportRunResultKey(runId));
};

// The state and the result of a run live on while it is read
export const redisExpireConfigPresetImportRun = async (runId: string, ttl: number) => {
  await getClientBase().multi()
    .expire(configPresetImportRunStateKey(runId), ttl)
    .expire(configPresetImportRunResultKey(runId), ttl)
    .exec();
};
