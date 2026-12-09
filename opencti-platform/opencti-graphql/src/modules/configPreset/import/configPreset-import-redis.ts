import { logApp } from '../../../config/conf';
import { CONFIG_PRESET_IMPORT_SESSION_TTL, getClientBase } from '../../../database/redis';

// region background runs of the wizard (preview, dry run)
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
// endregion

// region results of a real import
// The results of the items of an import run, one list per user and run (its start date). The session keeps only its small fields:
// a result is appended with one command, so the cost of a write does not grow with the number of results already stored.
// The keys of a run share the hash tag between braces, so they are in the same slot of a Redis cluster: one transaction writes them all
const configPresetImportRunKey = (userId: string, startedAt: string, name: string) => `config_preset_import_{${userId}_${startedAt}}_${name}`;
const configPresetImportResultsKey = (userId: string, startedAt: string) => configPresetImportRunKey(userId, startedAt, 'results');
// The results that need a look (failed, skipped for a reason), and the counts by type and outcome: what a screen shows of a run of any size
const configPresetImportProblemsKey = (userId: string, startedAt: string, type: string) => configPresetImportRunKey(userId, startedAt, `problems_${type}`);
const configPresetImportCountsKey = (userId: string, startedAt: string) => configPresetImportRunKey(userId, startedAt, 'counts');
const configPresetImportLegacyProblemsKey = (userId: string, startedAt: string) => configPresetImportRunKey(userId, startedAt, 'problems');
export const CONFIG_PRESET_IMPORT_LEGACY_PROBLEMS_LIMIT = 100;

// A batch of results, in their order, in one transaction. counter: the field of the counts hash a result is counted in; problemType: the
// result is also kept in the list of the problems of its type, which keeps its first problemsLimit only
export const redisAppendConfigPresetImportResults = async (
  userId: string,
  startedAt: string,
  entries: { result: object; counter: string; problemType: string | null }[],
  problemsLimit: number,
) => {
  if (entries.length === 0) {
    return;
  }
  const results = configPresetImportResultsKey(userId, startedAt);
  const counts = configPresetImportCountsKey(userId, startedAt);
  const jsons = entries.map(({ result }) => JSON.stringify(result));
  const increments = new Map<string, number>();
  entries.forEach(({ counter }) => increments.set(counter, (increments.get(counter) ?? 0) + 1));
  const problemsByType = new Map<string, string[]>();
  entries.forEach(({ problemType }, i) => {
    if (problemType) {
      problemsByType.set(problemType, [...(problemsByType.get(problemType) ?? []), jsons[i]]);
    }
  });
  const tx = getClientBase().multi().rpush(results, ...jsons);
  increments.forEach((increment, counter) => tx.hincrby(counts, counter, increment));
  problemsByType.forEach((problemJsons, type) => {
    const problems = configPresetImportProblemsKey(userId, startedAt, type);
    tx.rpush(problems, ...problemJsons).ltrim(problems, 0, problemsLimit - 1).expire(problems, CONFIG_PRESET_IMPORT_SESSION_TTL);
  });
  await tx.expire(results, CONFIG_PRESET_IMPORT_SESSION_TTL).expire(counts, CONFIG_PRESET_IMPORT_SESSION_TTL).exec();
};

const parseConfigPresetImportResults = (userId: string, raws: string[]): object[] => {
  const results: object[] = [];
  raws.forEach((raw) => {
    try {
      results.push(JSON.parse(raw));
    } catch {
      logApp.warn('[CONFIG PRESET] A result of the import could not be parsed', { user_id: userId });
    }
  });
  return results;
};

const typesOfCounters = (fields: string[]) => [...new Set(fields.map((field) => field.split('|')[0]))];

// What a screen shows of a run, whatever its number of results: how many, the counts, the first problems of each type, the last results
// Legacy sessions before per-type tracking store all problems in a single global list; read that list as a fallback if no per-type lists exist
export const redisReadConfigPresetImportProgress = async (userId: string, startedAt: string, problemsLimit: number, recentLimit: number) => {
  const answers = await getClientBase().multi()
    .llen(configPresetImportResultsKey(userId, startedAt))
    .hgetall(configPresetImportCountsKey(userId, startedAt))
    .lrange(configPresetImportResultsKey(userId, startedAt), -recentLimit, -1)
    .exec();
  const [processed, counters, recent] = (answers ?? []).map(([, answer]) => answer) as [number, Record<string, string>, string[]];
  const types = typesOfCounters(Object.keys(counters ?? {}));
  let problems: string[] = [];
  if (types.length > 0) {
    const tx = getClientBase().multi();
    types.forEach((type) => tx.lrange(configPresetImportProblemsKey(userId, startedAt, type), 0, problemsLimit - 1));
    (await tx.exec() ?? []).forEach(([, answer]) => problems.push(...(answer as string[] ?? [])));
  }
  // Legacy fallback: sessions from before per-type tracking store problems in a global list; use it if no per-type lists are found
  if (problems.length === 0) {
    const legacyKey = configPresetImportRunKey(userId, startedAt, 'problems');
    const legacyProblems = await getClientBase().lrange(legacyKey, 0, problemsLimit - 1);
    if (legacyProblems.length > 0) {
      problems = legacyProblems;
      // Clean up the legacy key: its problems are now read; expiry will remove it
      await getClientBase().del(legacyKey);
    }
  }
  return {
    processed: processed ?? 0,
    counters: counters ?? {},
    problems: parseConfigPresetImportResults(userId, problems),
    recent: parseConfigPresetImportResults(userId, recent ?? []),
  };
};

// The results of a run in the order they were appended; an entry that cannot be parsed is skipped
export const redisReadConfigPresetImportResults = async (userId: string, startedAt: string): Promise<object[]> => {
  return parseConfigPresetImportResults(userId, await getClientBase().lrange(configPresetImportResultsKey(userId, startedAt), 0, -1));
};

export const redisDeleteConfigPresetImportResults = async (userId: string, startedAt: string) => {
  const types = typesOfCounters(await getClientBase().hkeys(configPresetImportCountsKey(userId, startedAt)));
  const problems = types.map((type) => configPresetImportProblemsKey(userId, startedAt, type));
  const legacyProblemsKey = configPresetImportRunKey(userId, startedAt, 'problems');
  await getClientBase().del(configPresetImportResultsKey(userId, startedAt), configPresetImportCountsKey(userId, startedAt), ...problems, legacyProblemsKey);
};
// endregion
