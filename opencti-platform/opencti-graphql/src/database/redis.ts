import { Cluster, Redis } from 'ioredis';
import type { ChainableCommander, CommonRedisOptions, ClusterOptions, RedisOptions, SentinelAddress, SentinelConnectionOptions } from 'ioredis';
import { Redlock } from '@sesamecare-oss/redlock';
import { v4 as uuidv4 } from 'uuid';
import { RedisPubSub } from 'graphql-redis-subscriptions';
import * as R from 'ramda';
import conf, { booleanConf, configureCA, DEV_MODE, getStoppingState, loadCert, logApp, REDIS_PREFIX, TOPIC_PREFIX } from '../config/conf';
import { isNotEmptyField } from './utils';
import { DatabaseError, LockTimeoutError, TYPE_LOCK_ERROR } from '../config/errors';
import { mergeDeepRightAll, now } from '../utils/format';
import type { BasicStoreCommon } from '../types/store';
import type { AuthUser } from '../types/user';
import type { EditContext } from '../generated/graphql';
import { filterEmpty } from '../types/type-utils';
import type { ClusterConfig } from '../types/clusterConfig';
import type { ExecutionEnvelop } from '../types/playbookExecution';
import { INPUT_OBJECTS } from '../schema/general';
import { enrichWithRemoteCredentials } from '../config/credentials';
import type { ExclusionListCacheItem } from './exclusionListCache';
import { refreshLocalCacheForEntity } from './cache';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import type { DenormBufferStore, DenormTarget } from './sequencer/denorm-buffer';
import { isUnchangedResult } from './sequencer/sequencer-unchanged';

const USE_SSL = booleanConf('redis:use_ssl', false);
// Off until measured (task 0050). The publications keep their order on one connection (single or sentinel mode); in
// cluster mode, where a keyless PUBLISH may go to any node, the order across a pipeline is not verified
export const PUBLISHER_AUTO_PIPELINING = booleanConf('redis:publisher_auto_pipelining', false);
const REDIS_CA = conf.get('redis:ca').map((path: string) => loadCert(path));
const PLAYBOOK_LOG_MAX_SIZE = conf.get('playbook_manager:log_max_size') || 10000;

const connectionName = (provider: string) => `${REDIS_PREFIX}${provider.replaceAll(' ', '_')}`;

const redisOptions = async (provider: string, autoReconnect = false, tlsServername?: string): Promise<RedisOptions> => {
  const baseAuth = { username: conf.get('redis:username'), password: conf.get('redis:password') };
  const userPasswordAuth = await enrichWithRemoteCredentials('redis', baseAuth);
  return {
    connectionName: connectionName(provider),
    keyPrefix: REDIS_PREFIX,
    ...userPasswordAuth,
    tls: USE_SSL ? { ...configureCA(REDIS_CA), ...(tlsServername ? { servername: tlsServername } : {}) } : undefined,
    retryStrategy: /* v8 ignore next */ (times) => {
      if (getStoppingState()) {
        return null;
      }
      if (autoReconnect) {
        return Math.min(times * 50, 2000);
      }
      return null;
    },
    lazyConnect: true,
    enableAutoPipelining: false,
    enableOfflineQueue: true,
    maxRetriesPerRequest: autoReconnect ? null : 1,
    showFriendlyErrorStack: DEV_MODE,
    family: conf.get('redis:host_ip_family') ?? 4,
  };
};

// From "HOST:PORT" to { host, port }
export const generateClusterNodes = (nodes: string[]): { host: string; port: number }[] => {
  return nodes.map((h: string) => {
    const [host, port] = h.split(':');
    return { host, port: parseInt(port, 10) };
  });
};

// From "HOST:PORT>HOST:PORT" to { ["HOST:PORT"]: { host, port } }
export const generateNatMap = (mappings: string[]): Record<string, { host: string; port: number }> => {
  const natMap: Record<string, { host: string; port: number }> = {};
  for (let i = 0; i < mappings.length; i += 1) {
    const mapping = mappings[i];
    const [from, to] = mapping.split('>');
    const [host, port] = to.split(':');
    natMap[from] = { host, port: parseInt(port, 10) };
  }
  return natMap;
};

const clusterOptions = async (provider: string): Promise<ClusterOptions> => {
  const tlsServername = conf.get('redis:tls_servername') || conf.get('redis:hostname');
  const omitTLSServerName = booleanConf('redis:tls_cluster_node_mode');
  const redisOpts = await redisOptions(provider, false, omitTLSServerName ? undefined : tlsServername);
  return {
    keyPrefix: REDIS_PREFIX,
    lazyConnect: true,
    enableAutoPipelining: false,
    enableOfflineQueue: true,
    redisOptions: redisOpts,
    scaleReads: conf.get('redis:scale_reads') ?? 'all',
    natMap: generateNatMap(conf.get('redis:nat_map') ?? []),
    showFriendlyErrorStack: DEV_MODE,
  };
};

const sentinelOptions = async (provider: string, clusterNodes: Partial<SentinelAddress>[]): Promise<SentinelConnectionOptions & CommonRedisOptions> => {
  const baseAuth = {
    sentinelUsername: conf.get('redis:sentinel_username'),
    sentinelPassword: conf.get('redis:sentinel_password'),
    username: conf.get('redis:username'),
    password: conf.get('redis:password'),
  };
  const passwordAuth = await enrichWithRemoteCredentials('redis', baseAuth);
  return {
    connectionName: connectionName(provider),
    ...passwordAuth,
    keyPrefix: REDIS_PREFIX,
    name: conf.get('redis:sentinel_master_name'),
    role: conf.get('redis:sentinel_role'),
    preferredSlaves: conf.get('redis:sentinel_preferred_slaves'),
    sentinels: clusterNodes,
    enableTLSForSentinelMode: conf.get('redis:sentinel_tls') ?? false,
    failoverDetector: conf.get('redis:sentinel_failover_detector') ?? false,
    updateSentinels: conf.get('redis:sentinel_update_sentinels') ?? true,
  };
};

// `autoPipelining`: the commands sent in one tick leave in one write (same commands, same order)
export const createRedisClient = async (provider: string, autoReconnect = false, autoPipelining = false): Promise<Cluster | Redis> => {
  let client: Cluster | Redis;
  const redisMode: string = conf.get('redis:mode');
  const clusterNodes = generateClusterNodes(conf.get('redis:hostnames') ?? []);
  if (redisMode === 'cluster') {
    const clusterOpts = await clusterOptions(provider);
    client = new Redis.Cluster(clusterNodes, { ...clusterOpts, enableAutoPipelining: autoPipelining });
  } else if (redisMode === 'sentinel') {
    const sentinelOpts = await sentinelOptions(provider, clusterNodes);
    client = new Redis({ ...sentinelOpts, enableAutoPipelining: autoPipelining });
  } else {
    const tlsServername = conf.get('redis:tls_servername') || conf.get('redis:hostname');
    const singleOptions = await redisOptions(provider, autoReconnect, tlsServername);
    client = new Redis({ ...singleOptions, enableAutoPipelining: autoPipelining, db: conf.get('redis:database') ?? 0, port: conf.get('redis:port'), host: conf.get('redis:hostname') });
  }

  client.on('close', () => logApp.debug('[REDIS] Redis client closed', { provider }));
  client.on('ready', () => logApp.debug('[REDIS] Redis client ready', { provider }));
  client.on('error', (err) => logApp.error('Redis client connection fail', { cause: err, provider }));
  client.on('reconnecting', () => logApp.debug('[REDIS] Redis client reconnecting', { provider }));
  return client;
};

// region Initialization of clients
type RedisConnection = Cluster | Redis;
interface RedisClients { base: RedisConnection; xrange: RedisConnection; lock: RedisConnection; pubsub: RedisPubSub }

let redisClients: RedisClients;
// Method reserved for lock child process
export const initializeOnlyRedisLockClient = async () => {
  const lock = await createRedisClient('lock', true);
  // Disable typescript check for this specific use case.
  // eslint-disable-next-line @typescript-eslint/ban-ts-comment
  // @ts-ignore
  redisClients = { lock, base: null, pubsub: null, xrange: null };
};
export const initializeRedisClients = async () => {
  const base = await createRedisClient('base', true);
  const xrange = await createRedisClient('xrange', true);
  const lock = await createRedisClient('lock', true);
  // task 0050: one write per tick for the notify publications (a publish per mutation, ingestion sends thousands)
  const publisher = await createRedisClient('publisher', true, PUBLISHER_AUTO_PIPELINING);
  const subscriber = await createRedisClient('subscriber', true);
  redisClients = {
    base,
    xrange,
    lock,
    pubsub: new RedisPubSub({
      publisher,
      subscriber,
      connectionListener: (err) => {
        logApp.info('[REDIS] Redis pubsub client closed', { error: err });
      },
    }),
  };
};
export const shutdownRedisClients = () => {
  redisClients.base?.disconnect();
  redisClients.lock?.disconnect();
  redisClients.pubsub?.getPublisher()?.disconnect();
  redisClients.pubsub?.getSubscriber()?.disconnect();
};
// endregion

// region pubsub
export const getClientBase = (): Cluster | Redis => redisClients.base;
export const getClientXRANGE = (): Cluster | Redis => redisClients.xrange;
const getClientLock = (): Cluster | Redis => redisClients.lock;
const getClientPubSub = (): RedisPubSub => redisClients.pubsub;
export const pubSubAsyncIterator = (topic: string | string[]) => {
  return getClientPubSub().asyncIterator(topic);
};
export const pubSubSubscription = async <T>(topic: string, onMessage: (message: T) => void) => {
  const subscription = await getClientPubSub().subscribe(topic, onMessage, { pattern: true });
  const unsubscribe = () => getClientPubSub().unsubscribe(subscription);
  return { topic, unsubscribe };
};
// endregion

// region basic operations
export const redisTx = async (client: Cluster | Redis, chain: (tx: ChainableCommander) => void) => {
  const tx = client.multi();
  try {
    await chain(tx);
    return await tx.exec();
  } catch (e) {
    throw DatabaseError('Redis transaction error', { cause: e });
  }
};
const updateObjectRaw = async (tx: ChainableCommander, id: string, input: object) => {
  const data = R.flatten(R.toPairs(input));
  await tx.hset(id, data);
};
const updateObjectCounterRaw = async (tx: ChainableCommander, id: string, field: string, number: number) => {
  await tx.hincrby(id, field, number);
};
const deleteOldestKeysFromList = async (listId: string, count: number) => {
  const oldestKeys = await getClientBase().zrange(listId, 0, -(count + 1));
  if (oldestKeys?.length > 0) {
    await getClientBase().zrem(listId, oldestKeys);
    await getClientBase().del(oldestKeys);
  }
};
const setInList = async (listId: string, keyId: string, expirationTime: number, maxLength?: number) => {
  await redisTx(getClientBase(), async (tx) => {
    // add/update the instance with its creation date in the ordered list of instances
    const time = new Date().getTime();
    await tx.zadd(listId, time, keyId);
    // remove the too old keys from the list of instances
    await tx.zremrangebyscore(listId, '-inf', time - (expirationTime * 1000));
  });
  if (maxLength && maxLength > 0) {
    // keep only the top maxLength elements
    await deleteOldestKeysFromList(listId, maxLength);
  }
};
const delKeyWithList = async (keyId: string, listIds: string[]) => {
  const keyPromise = getClientBase().del(keyId);
  const listsPromise = listIds.map((listId) => getClientBase().zrem(listId, keyId));
  await Promise.all([keyPromise, ...listsPromise]);
};
const setKeyWithList = async (keyId: string, listIds: string[], keyData: any, expirationTime: number, maxLength?: number) => {
  const keyPromise = getClientBase().set(keyId, JSON.stringify(keyData), 'EX', expirationTime);
  const listsPromise = listIds.map((listId) => setInList(listId, keyId, expirationTime, maxLength));
  await Promise.all([keyPromise, ...listsPromise]);
  return keyData;
};
const keysFromList = async (listId: string, expirationTime?: number, maxLength?: number) => {
  if (expirationTime) {
    const time = new Date().getTime();
    await getClientBase().zremrangebyscore(listId, '-inf', time - (expirationTime * 1000));
  }
  if (maxLength && maxLength > 0) {
    await deleteOldestKeysFromList(listId, maxLength); // keep only the top maxLength elements
  }
  const instances = await getClientBase().zrange(listId, 0, -1);
  if (instances && instances.length > 0) {
    const fetchKey = (key: string) => getClientBase().multi().ttl(key).get(key).exec();
    const instancesConfig = await Promise.all(instances.map((i) => fetchKey(i)
      .then((results) => {
        if (results === null || results.length !== 2) {
          return null;
        }
        const [, ttl] = results[0];
        const [, data] = results[1] as string[];
        return data ? { id: i, ttl, data } : null;
      })));
    return instancesConfig.filter(filterEmpty).map((n) => {
      return { redis_key_id: n.id, redis_key_ttl: n.ttl, ...JSON.parse(n.data) };
    });
  }
  return [];
};
// endregion

// region session
export const clearSessions = async () => {
  const contextIds = await getClientBase().zrange('platform_sessions', 0, -1);
  return Promise.all(contextIds.map((id) => getClientBase().del(id)));
};
export const getSession = async (key: string) => {
  const sessionInformation = await redisTx(getClientBase(), async (tx) => {
    await tx.get(key);
    await tx.ttl(key);
  });
  const session = sessionInformation?.at(0)?.at(1);
  if (session) {
    const ttl = Number(sessionInformation?.at(1)?.at(1));
    return { ...JSON.parse(String(session)), expiration: ttl };
  }
  return undefined;
};
export const getSessionTtl = (key: string) => {
  return getClientBase().ttl(key);
};
export const setSession = (key: string, value: any, expirationTime: number) => {
  return setKeyWithList(key, ['platform_sessions'], value, expirationTime);
};
export const killSession = async (key: string) => {
  const currentSession = await getSession(key);
  await delKeyWithList(key, ['platform_sessions']);
  return { sessionId: key, session: currentSession };
};
export const getSessionKeys = () => {
  return getClientBase().zrange('platform_sessions', 0, -1);
};
export const getSessions = () => {
  return keysFromList('platform_sessions');
};
export const extendSession = async (sessionId: string, extension: number) => {
  const sessionExtensionPromise = getClientBase().expire(sessionId, extension);
  const refreshListPromise = setInList('platform_sessions', sessionId, extension);
  const [sessionExtension] = await Promise.all([sessionExtensionPromise, refreshListPromise]);
  return sessionExtension;
};
// endregion
export const redisIsAlive = async () => {
  try {
    await getClientBase().get('test-key');
    return true;
  } catch {
    throw DatabaseError('Redis seems down');
  }
};
export const redisInit = async () => {
  logApp.info('[CHECK] Checking if Redis is available');
  try {
    await initializeRedisClients();
    await redisIsAlive();
    const redisMode: string = conf.get('redis:mode');
    logApp.info('[REDIS] Clients initialized, Redis is alive', { redisMode });
    return true;
  } catch {
    throw DatabaseError('Redis seems down');
  }
};
export const getRedisVersion = async () => {
  const serverInfo = await getClientBase().info();
  const versionString = serverInfo.split('\r\n')[1];
  return versionString.split(':')[1];
};

export const CACHE_RESET_TOPIC = `${TOPIC_PREFIX}CACHE_RESET_TOPIC`;

export const publishCacheResetEvent = async (entityType: string) => {
  await getClientPubSub().publish(CACHE_RESET_TOPIC, { entityType });
};

/* v8 ignore next */
export const notify = async (topic: string, instance: any, user: AuthUser) => {
  // Instance can be empty if user is currently looking for a deleted instance; the creation of a no-op the sequencer
  // settled from its memo changed nothing: no live update nor cache refresh to send
  if (isNotEmptyField(instance) && !(topic.endsWith('ADDED_TOPIC') && isUnchangedResult(instance))) {
    let data;
    // Resolved object_refs must be dissoc from original objects as not directly used for live update
    // and can imply very large event message
    if (Array.isArray(instance)) {
      data = (instance as any[]).map(removeResolvedRefs);
    } else {
      data = removeResolvedRefs(instance);
    }
    // Direct refresh the current instance cache
    await refreshLocalCacheForEntity(topic, data as unknown as BasicStoreCommon);
    // Dispatch the event for cluster refresh
    await getClientPubSub().publish(topic, { instance: data, user });
  }
  return instance;
};

// Ref input names are frozen once read (schemaRelationsRefDefinition refuses any registration after
// a first usage), so the set is built once instead of on every notify
let refInputNamesSet: Set<string> | undefined;
const refInputNames = () => {
  if (!refInputNamesSet) {
    refInputNamesSet = new Set([INPUT_OBJECTS, ...schemaRelationsRefDefinition.getAllInputNames()]);
  }
  return refInputNamesSet;
};
// Same object as Object.fromEntries(Object.entries(instance).filter(...)): own enumerable string keys in
// the same order, defined as own data properties (a '__proto__' key stays a plain property)
export const removeResolvedRefs = (instance: any) => {
  const names = refInputNames();
  const data: Record<string, any> = {};
  const keys = Object.keys(instance);
  for (let index = 0; index < keys.length; index += 1) {
    const key = keys[index];
    if (!names.has(key)) {
      if (key === '__proto__') {
        Object.defineProperty(data, key, { value: instance[key], writable: true, enumerable: true, configurable: true });
      } else {
        data[key] = instance[key];
      }
    }
  }
  return data;
};

// region user context (clientContext)
const FIVE_MINUTES = 5 * 60;
export const setEditContext = async (user: AuthUser, instanceId: string, input: EditContext) => {
  const data = R.assoc('name', user.user_email, input);
  const listIds = [`context:instance:${instanceId}`, `context:user:${user.id}`];
  await setKeyWithList(`edit:${instanceId}:${user.id}`, listIds, data, FIVE_MINUTES);
};
export const fetchEditContext = async (instanceId: string) => {
  return keysFromList(`context:instance:${instanceId}`, FIVE_MINUTES);
};
export const delEditContext = async (user: AuthUser, instanceId: string) => {
  const listIds = [`context:instance:${instanceId}`, `context:user:${user.id}`];
  return delKeyWithList(`edit:${instanceId}:${user.id}`, listIds);
};
export const fetchUserContextIds = async (userId: string) => {
  return getClientBase().zrange(`context:user:${userId}`, 0, -1);
};
export const delUserContext = async (user: AuthUser) => {
  const contextIds = await fetchUserContextIds(user.id);
  // Deleting the `edit:` key alone leaves its member in both sorted sets, and nothing prunes
  // `context:user:*` by score the way `keysFromList` does for the instance side — so the user
  // would keep being reported as holding locks it has already released.
  const suffix = `:${user.id}`;
  await Promise.all(contextIds.map((id) => {
    const instanceId = id.slice('edit:'.length, id.length - suffix.length);
    return delKeyWithList(id, [`context:instance:${instanceId}`, `context:user:${user.id}`]);
  }));
  return contextIds;
};
// endregion

// region locking (clientContext)
export const redisAddDeletions = async (internalIds: Array<string>, draftId: string | undefined = undefined) => {
  let ids = Array.isArray(internalIds) ? internalIds : [internalIds];
  if (draftId) {
    ids = ids.map((id) => `${id}${draftId}`);
  }
  await redisTx(getClientLock(), async (tx) => {
    const time = new Date().getTime();
    // remove the too old keys from the list of instances
    await tx.zremrangebyscore('platform-deletions', '-inf', time - (5 * 1000));
    // add/update the instance with its creation date in the ordered list of instances
    await tx.zadd('platform-deletions', time, ...ids);
  });
};
export const redisFetchLatestDeletions = async () => {
  const time = new Date().getTime();
  await getClientLock().zremrangebyscore('platform-deletions', '-inf', time - (5 * 1000));
  return getClientLock().zrange('platform-deletions', 0, -1);
};
interface LockOptions {
  automaticExtension?: boolean;
  retryCount?: number;
  // task 0040 contention diag: the delay between two acquisition attempts (app:concurrency:retry_delay otherwise)
  retryDelay?: number;
  draftId?: string;
  child_operation?: string;
}
const defaultLockOpts: LockOptions = { automaticExtension: true, retryCount: conf.get('app:concurrency:retry_count'), draftId: '' };
const getStackTrace = () => {
  const obj: any = {};
  Error.captureStackTrace(obj, getStackTrace);
  return obj.stack;
};
export interface LockHandle {
  signal: AbortSignal;
  extend: () => Promise<void>;
  acquireWaitMs: number;
  acquireAttempts: number;
  unlock: () => Promise<void>;
}

// The redlock key of a resource: shared by the lock and by the check that tells whether a resource is locked
const buildLockKey = (id: string, draftId = '') => `{locks}:${id}${draftId}`;

// Whether a resource is locked right now, without taking the lock (no draftId: such a lock is platform-wide)
export const isResourceLocked = async (id: string): Promise<boolean> => {
  return (await getClientLock().exists(buildLockKey(id))) > 0;
};

// task 0040 contention diag: the resources of a set locked right now (no draftId), one round trip
export const lockedResources = async (ids: string[]): Promise<string[]> => {
  if (ids.length === 0) return [];
  const pipeline = getClientLock().pipeline();
  ids.forEach((id) => pipeline.exists(buildLockKey(id)));
  const results = (await pipeline.exec()) ?? [];
  return ids.filter((_, i) => Number(results[i]?.[1] ?? 0) > 0);
};

// task 0040 step B2: version stamps of lock resources, in the {locks} slot. A writer sets a fresh
// unique value on each resource it held, after its writes are refreshed and before it releases
// them; a reader compares the values it read before its searches with the values under its lock.
// A unique value (not a counter) so an expiry followed by a new write can never look unchanged.
const buildStampKey = (id: string) => `{locks}:ver:${id}`;
export const readLockStamps = async (ids: string[]): Promise<Map<string, string>> => {
  const stamps = new Map<string, string>();
  if (ids.length === 0) return stamps;
  const values = await getClientLock().mget(ids.map(buildStampKey));
  ids.forEach((id, i) => stamps.set(id, values[i] ?? ''));
  return stamps;
};
// task 0040: a pipeline answers each command apart and exec only rejects on a connection error: the first
// command error is raised, so that a caller never takes a refused write for a done one
export const execStrict = async (pipeline: { exec: () => Promise<[Error | null, unknown][] | null> }) => {
  const results = (await pipeline.exec()) ?? [];
  const failed = results.find(([error]) => error);
  if (failed) throw failed[0];
  return results;
};
const STAMP_PIPELINE_SIZE = 1000;
export const bumpLockStamps = async (ids: string[], ttlS: number): Promise<void> => {
  for (let start = 0; start < ids.length; start += STAMP_PIPELINE_SIZE) {
    const pipeline = getClientLock().pipeline();
    ids.slice(start, start + STAMP_PIPELINE_SIZE).forEach((id) => pipeline.set(buildStampKey(id), uuidv4(), 'EX', ttlS));
    await execStrict(pipeline);
  }
};

// task 0040 defect 1: endpoint shares and merge marks, in the {locks} slot. A batch writing relations
// shares their endpoints (one sorted set of holders per entity, scored by expiry, renewed while the batch
// runs); a merge marks its sources before reading their dependencies, then waits until no other holder
// shares them. A share is refused on a marked entity (checked and added in one script): either the
// relation shared first and the merge reads it after its write, or the merge marked first and the
// relation never lands on the source. Expiries come from the Redis clock, never from a platform's.
const buildShareKey = (id: string) => `{locks}:share:${id}`;
const buildMergeSourceKey = (id: string) => `{locks}:merge-source:${id}`;
// Writes after TIME in a script need effects replication: the default from Redis 5, the only mode from Redis 7
const REDIS_NOW_MS = `local t = redis.call('time')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)`;
// KEYS: the n share keys then the n merge-source keys; ARGV: holder, ttl (ms). Returns the 1-based positions refused.
const ENDPOINT_SHARE_SCRIPT = `${REDIS_NOW_MS}
local n = #KEYS / 2
local refused = {}
for i = 1, n do
  if redis.call('exists', KEYS[n + i]) == 1 then
    table.insert(refused, i)
  else
    redis.call('zadd', KEYS[i], now + tonumber(ARGV[2]), ARGV[1])
    redis.call('pexpire', KEYS[i], ARGV[2])
  end
end
return refused
`;
// KEYS: share keys; ARGV: holder, ttl (ms). Extends the holder's expiry where it still shares.
const ENDPOINT_SHARE_RENEW_SCRIPT = `${REDIS_NOW_MS}
for i = 1, #KEYS do
  if redis.call('zscore', KEYS[i], ARGV[1]) then
    redis.call('zadd', KEYS[i], now + tonumber(ARGV[2]), ARGV[1])
    redis.call('pexpire', KEYS[i], ARGV[2])
  end
end
return 1
`;
// KEYS: share keys; ARGV: the holder to ignore ('' for none). Drops the expired holders, returns the live ones.
const ENDPOINT_SHARE_HOLDERS_SCRIPT = `${REDIS_NOW_MS}
local holders = {}
for i = 1, #KEYS do
  redis.call('zremrangebyscore', KEYS[i], '-inf', now)
  for _, holder in ipairs(redis.call('zrange', KEYS[i], 0, -1)) do
    if holder ~= ARGV[1] then table.insert(holders, holder) end
  end
end
return holders
`;
// KEYS: merge-source keys; ARGV: the marking token. Deletes the marks this merge set, never another's.
const MERGE_SOURCE_UNMARK_SCRIPT = `
for i = 1, #KEYS do
  if redis.call('get', KEYS[i]) == ARGV[1] then redis.call('del', KEYS[i]) end
end
return 1
`;
export const redisShareEndpoints = async (holder: string, ids: string[], ttlMs: number): Promise<string[]> => {
  if (ids.length === 0) return [];
  const keys = [...ids.map(buildShareKey), ...ids.map(buildMergeSourceKey)];
  const refused = await getClientLock().eval(ENDPOINT_SHARE_SCRIPT, keys.length, ...keys, holder, String(ttlMs)) as number[];
  return (refused ?? []).map((position) => ids[Number(position) - 1]);
};
export const redisRenewEndpointShares = async (holder: string, ids: string[], ttlMs: number): Promise<void> => {
  if (ids.length === 0) return;
  await getClientLock().eval(ENDPOINT_SHARE_RENEW_SCRIPT, ids.length, ...ids.map(buildShareKey), holder, String(ttlMs));
};
export const redisReleaseEndpointShares = async (holder: string, ids: string[]): Promise<void> => {
  if (ids.length === 0) return;
  const pipeline = getClientLock().pipeline();
  ids.forEach((id) => pipeline.zrem(buildShareKey(id), holder));
  await execStrict(pipeline);
};
export const redisMarkMergeSources = async (ids: string[], token: string, ttlMs: number): Promise<void> => {
  if (ids.length === 0) return;
  const pipeline = getClientLock().pipeline();
  ids.forEach((id) => pipeline.set(buildMergeSourceKey(id), token, 'PX', ttlMs));
  await execStrict(pipeline);
};
export const redisUnmarkMergeSources = async (ids: string[], token: string): Promise<void> => {
  if (ids.length === 0) return;
  await getClientLock().eval(MERGE_SOURCE_UNMARK_SCRIPT, ids.length, ...ids.map(buildMergeSourceKey), token);
};
// The live holders sharing any of the ids, except one (the merging batch's own shares)
export const redisEndpointShareHolders = async (ids: string[], except?: string): Promise<string[]> => {
  if (ids.length === 0) return [];
  const holders = await getClientLock().eval(ENDPOINT_SHARE_HOLDERS_SCRIPT, ids.length, ...ids.map(buildShareKey), except ?? '') as string[];
  return [...new Set((holders ?? []).map(String))];
};

// the cluster instances (registerClusterInstance), read by the queue lease too
const CLUSTER_LIST_KEY = 'platform_cluster';
const CLUSTER_NODE_EXPIRE = 2 * 60; // 2 minutes

// task 0040 dynamic queue lease (intake/workerless/queue-lease.ts), in the {intake} slot. The scripts
// take the lease key as KEYS[1]: ioredis prefixes the key arguments only.
const QUEUE_LEASE_RENEW_SCRIPT = `
local holder = redis.call('get', KEYS[1])
if holder == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) end
if not holder then redis.call('set', KEYS[1], ARGV[1], 'PX', ARGV[2]) return 1 end
return 0
`;
const QUEUE_LEASE_RELEASE_SCRIPT = `
if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) end
return 0
`;
// the load of each platform, in work (task 0050: objects, bytes x objects per byte of the queue); the previous
// versions publish bytes in '{intake}:nodes:bytes' (task 0040 L3) and message counts in '{intake}:nodes': their
// platforms are counted live during a rolling deploy, their load unknown (null), and this version publishes its
// bytes and message count there too so that they count it (to drop once no node runs a previous version)
const QUEUE_LEASE_NODES_KEY = '{intake}:nodes:work';
const QUEUE_LEASE_BYTES_NODES_KEY = '{intake}:nodes:bytes';
const QUEUE_LEASE_LEGACY_NODES_KEY = '{intake}:nodes';
// objects per byte of each queue (queue-lease.ts), `<ratio>:<published at>`; a queue's ratio not written for a week
// is dropped at its next read (connector removed or idle that long), the hash a week after its last write
const QUEUE_WORK_RATIO_KEY = '{intake}:work_ratio';
const QUEUE_WORK_RATIO_TTL_S = 7 * 86400;
const ORDERED_QUEUE_TTL_S = 86400;
const buildQueueLeaseKey = (queue: string) => `{intake}:lease:${queue}`;
const buildOrderedQueueKey = (queue: string) => `{intake}:ordered:${queue}`;
export const redisQueueLeaseStore = {
  renew: async (queue: string, token: string, ttlMs: number) => {
    return (await getClientBase().eval(QUEUE_LEASE_RENEW_SCRIPT, 1, buildQueueLeaseKey(queue), token, String(ttlMs))) === 1;
  },
  acquire: async (queue: string, token: string, ttlMs: number) => {
    return (await getClientBase().set(buildQueueLeaseKey(queue), token, 'PX', ttlMs, 'NX')) === 'OK';
  },
  release: async (queue: string, token: string) => {
    return (await getClientBase().eval(QUEUE_LEASE_RELEASE_SCRIPT, 1, buildQueueLeaseKey(queue), token)) === 1;
  },
  holders: async (queues: string[]) => {
    const holders = new Map<string, string | null>();
    if (queues.length === 0) return holders;
    const values = await getClientBase().mget(queues.map(buildQueueLeaseKey));
    queues.forEach((queue, i) => holders.set(queue, values[i] ?? null));
    return holders;
  },
  // One field per platform run: `<load>:<published at>`; both hashes in one transaction (same slot)
  publishBacklog: async (token: string, work: number, bytes: number, messages: number) => {
    const at = Date.now();
    await execStrict(getClientBase().multi()
      .hset(QUEUE_LEASE_NODES_KEY, token, `${work}:${at}`)
      .hset(QUEUE_LEASE_BYTES_NODES_KEY, token, `${bytes}:${at}`)
      .hset(QUEUE_LEASE_LEGACY_NODES_KEY, token, `${messages}:${at}`));
  },
  liveBacklogs: async (ttlMs: number, unit: 'work' | 'bytes' = 'work') => {
    const live = new Map<string, number | null>();
    // the fields published within ttlMs, by token; the ones dead for 10 TTLs removed
    const read = async (key: string) => {
      const fields = await getClientBase().hgetall(key);
      const alive = new Map<string, number>();
      const dead: string[] = [];
      Object.entries(fields).forEach(([token, value]) => {
        const [load, at] = value.split(':').map(Number);
        if (Date.now() - at <= ttlMs) alive.set(token, load);
        else if (Date.now() - at > 10 * ttlMs) dead.push(token);
      });
      if (dead.length > 0) await getClientBase().hdel(key, ...dead);
      return alive;
    };
    (await read(QUEUE_LEASE_LEGACY_NODES_KEY)).forEach((_, token) => live.set(token, null));
    // in bytes, the previous versions publishing bytes compare too
    (await read(QUEUE_LEASE_BYTES_NODES_KEY)).forEach((load, token) => live.set(token, unit === 'bytes' ? load : null));
    if (unit === 'work') (await read(QUEUE_LEASE_NODES_KEY)).forEach((load, token) => live.set(token, load));
    return live;
  },
  unpublish: async (token: string) => {
    await execStrict(getClientBase().multi()
      .hdel(QUEUE_LEASE_NODES_KEY, token)
      .hdel(QUEUE_LEASE_BYTES_NODES_KEY, token)
      .hdel(QUEUE_LEASE_LEGACY_NODES_KEY, token));
  },
  workRatios: async (queues: string[]) => {
    const ratios = new Map<string, number>();
    if (queues.length === 0) return ratios;
    const values = await getClientBase().hmget(QUEUE_WORK_RATIO_KEY, ...queues);
    const stale: string[] = [];
    queues.forEach((queue, i) => {
      if (!values[i]) return;
      const [ratio, at] = values[i].split(':').map(Number);
      if (Date.now() - at > QUEUE_WORK_RATIO_TTL_S * 1000) stale.push(queue);
      else if (Number.isFinite(ratio) && ratio >= 0) ratios.set(queue, ratio);
    });
    if (stale.length > 0) await getClientBase().hdel(QUEUE_WORK_RATIO_KEY, ...stale);
    return ratios;
  },
  publishWorkRatios: async (ratios: Map<string, number>) => {
    if (ratios.size === 0) return;
    const at = Date.now();
    await execStrict(getClientBase().multi()
      .hset(QUEUE_WORK_RATIO_KEY, Object.fromEntries([...ratios].map(([queue, ratio]) => [queue, `${ratio}:${at}`])))
      .expire(QUEUE_WORK_RATIO_KEY, QUEUE_WORK_RATIO_TTL_S));
  },
  // the platforms registered within CLUSTER_NODE_EXPIRE (clusterManager), read without the cleanup of getClusterInstances
  clusterSize: async () => getClientBase().zcount(CLUSTER_LIST_KEY, Date.now() - CLUSTER_NODE_EXPIRE * 1000, '+inf'),
  markOrdered: async (queues: string[]) => {
    const pipeline = getClientBase().pipeline();
    queues.forEach((queue) => pipeline.set(buildOrderedQueueKey(queue), '1', 'EX', ORDERED_QUEUE_TTL_S));
    await execStrict(pipeline);
  },
  ordered: async (queues: string[]) => {
    const values = await getClientBase().mget(queues.map(buildOrderedQueueKey));
    return new Set(queues.filter((_, i) => values[i] !== null));
  },
};

// task 0040 append buffer (sequencer/denorm-buffer.ts). Every key carries the {dn} hash tag, so the scripts stay in
// one cluster slot; they build their keys from the namespace of KEYS[1] ('{dn}:total' once prefixed by ioredis)
// rather than declaring each one (the document and flush keys are only known inside the script).
// {dn}:total counts the buffered ids, in flight included, until done or moved aside; {dn}:pending scores each
// document by its first pending append; {dn}:inflight scores each flush by the time it may be replayed (its take,
// then its next retry); {dn}:infl:<doc> holds the flushes a document is in (moved aside ones included);
// {dn}:attempts and {dn}:failedAt count the failed writes per flush; {dn}:dead keeps the flushes moved aside, with
// their keys, until requeued.
const DN_TOTAL_KEY = '{dn}:total';
const DN_PENDING_KEY = '{dn}:pending';
const DN_INFLIGHT_KEY = '{dn}:inflight';
const DN_DEAD_KEY = '{dn}:dead';
const DN_LEASE_KEY = '{dn}:lease';
const DN_PREFIX = `local P = string.sub(KEYS[1], 1, #KEYS[1] - ${DN_TOTAL_KEY.length})`;
// a document over the per-document cap is due at once (score 1, below any real time)
const DN_URGENT_SCORE = 1;
// KEYS: total, pending; ARGV: max ids, per-document max ids, now ms, JSON targets (validated by the caller).
// 0 = over the global cap, nothing added. The total follows each target, so a script error midway leaves it exact.
const DN_ADD_SCRIPT = `${DN_PREFIX}
local total = tonumber(redis.call('get', KEYS[1]) or '0')
if total >= tonumber(ARGV[1]) then return 0 end
for _, t in ipairs(cjson.decode(ARGV[4])) do
  local meta = P .. '{dn}:meta:' .. t.id
  redis.call('hset', meta, 'index', t.index, 'docId', t.docId, 'type', t.entityType)
  local current = redis.call('hget', meta, 'updatedAt')
  if (not current) or current < t.updatedAt then redis.call('hset', meta, 'updatedAt', t.updatedAt) end
  local size = 0
  for _, g in ipairs(t.groups) do
    local name = g.relation .. '|' .. g.field
    redis.call('sadd', P .. '{dn}:groups:' .. t.id, name)
    local key = P .. '{dn}:add:' .. t.id .. ':' .. name
    local added = 0
    for i = 1, #g.ids, 1000 do
      added = added + redis.call('sadd', key, unpack(g.ids, i, math.min(i + 999, #g.ids)))
    end
    redis.call('incrby', KEYS[1], added)
    size = size + redis.call('scard', key)
  end
  if size >= tonumber(ARGV[2]) then
    redis.call('zadd', KEYS[2], ${DN_URGENT_SCORE}, t.id)
  else
    redis.call('zadd', KEYS[2], 'NX', ARGV[3], t.id)
  end
end
return 1
`;
// KEYS: total, pending, inflight; ARGV: flush id, now ms, document ids. Moves their appends into the flush; a
// document whose appends were all removed meanwhile is dropped, not taken.
const DN_TAKE_SCRIPT = `${DN_PREFIX}
local f = ARGV[1]
local out = {}
for i = 3, #ARGV do
  local t = ARGV[i]
  redis.call('zrem', KEYS[2], t)
  local groupsKey = P .. '{dn}:groups:' .. t
  local metaKey = P .. '{dn}:meta:' .. t
  local groups = {}
  if redis.call('exists', metaKey) == 1 then
    for _, name in ipairs(redis.call('smembers', groupsKey)) do
      local key = P .. '{dn}:add:' .. t .. ':' .. name
      if redis.call('exists', key) == 1 then table.insert(groups, { name, key }) end
    end
  end
  if #groups == 0 then
    redis.call('del', groupsKey, metaKey)
  else
    local meta = redis.call('hgetall', metaKey)
    local taken = {}
    for _, g in ipairs(groups) do
      local ids = redis.call('smembers', g[2])
      redis.call('rename', g[2], P .. '{dn}:fladd:' .. f .. ':' .. t .. ':' .. g[1])
      redis.call('sadd', P .. '{dn}:flgroups:' .. f .. ':' .. t, g[1])
      table.insert(taken, { g[1], ids })
    end
    redis.call('del', groupsKey)
    redis.call('rename', metaKey, P .. '{dn}:flmeta:' .. f .. ':' .. t)
    redis.call('sadd', P .. '{dn}:fl:' .. f, t)
    redis.call('sadd', P .. '{dn}:infl:' .. t, f)
    table.insert(out, { t, meta, taken })
  end
end
if #out > 0 then redis.call('zadd', KEYS[3], ARGV[2], f) end
return out
`;
// Removes a flush from the buffer: its ids leave the total; keep = 0 (done) deletes its keys and the marks of its
// documents; keep = 1 (moved aside) keeps its keys and marks, so that removals still edit it until it is requeued
const DN_RELEASE_FLIGHT = `
local function releaseFlight(P, f, keep)
  local flushKey = P .. '{dn}:fl:' .. f
  local count = 0
  for _, t in ipairs(redis.call('smembers', flushKey)) do
    local groupsKey = P .. '{dn}:flgroups:' .. f .. ':' .. t
    for _, name in ipairs(redis.call('smembers', groupsKey)) do
      local key = P .. '{dn}:fladd:' .. f .. ':' .. t .. ':' .. name
      count = count + redis.call('scard', key)
      if keep == 0 then redis.call('del', key) end
    end
    if keep == 0 then
      redis.call('del', groupsKey, P .. '{dn}:flmeta:' .. f .. ':' .. t)
      redis.call('srem', P .. '{dn}:infl:' .. t, f)
    end
  end
  if keep == 0 then redis.call('del', flushKey) end
  redis.call('hdel', P .. '{dn}:attempts', f)
  redis.call('hdel', P .. '{dn}:failedAt', f)
  redis.call('zrem', P .. '{dn}:inflight', f)
  redis.call('decrby', P .. '{dn}:total', count)
end
`;
// KEYS: total, inflight; ARGV: flush id
const DN_DONE_SCRIPT = `${DN_PREFIX}
${DN_RELEASE_FLIGHT}
if redis.call('zscore', KEYS[2], ARGV[1]) then releaseFlight(P, ARGV[1], 0) end
return 1
`;
// KEYS: total, inflight; ARGV: flush id, max attempts, min age ms, now ms, retry base ms, retry max ms. 1 = moved
// aside; otherwise the flush is replayed no earlier than its next retry (exponential back-off).
const DN_FAILED_SCRIPT = `${DN_PREFIX}
${DN_RELEASE_FLIGHT}
if not redis.call('zscore', KEYS[2], ARGV[1]) then return 0 end
local attempts = redis.call('hincrby', P .. '{dn}:attempts', ARGV[1], 1)
redis.call('hsetnx', P .. '{dn}:failedAt', ARGV[1], ARGV[4])
local since = tonumber(redis.call('hget', P .. '{dn}:failedAt', ARGV[1]))
if attempts < tonumber(ARGV[2]) or tonumber(ARGV[4]) - since < tonumber(ARGV[3]) then
  local delay = math.min(tonumber(ARGV[5]) * (2 ^ math.min(attempts - 1, 20)), tonumber(ARGV[6]))
  redis.call('zadd', KEYS[2], 'XX', tonumber(ARGV[4]) + delay, ARGV[1])
  return 0
end
releaseFlight(P, ARGV[1], 1)
redis.call('zadd', P .. '{dn}:dead', ARGV[4], ARGV[1])
return 1
`;
// KEYS: total, dead; ARGV: now ms. The flushes moved aside go back in flight.
const DN_REQUEUE_SCRIPT = `${DN_PREFIX}
local requeued = 0
for _, f in ipairs(redis.call('zrange', KEYS[2], 0, -1)) do
  local count = 0
  for _, t in ipairs(redis.call('smembers', P .. '{dn}:fl:' .. f)) do
    for _, name in ipairs(redis.call('smembers', P .. '{dn}:flgroups:' .. f .. ':' .. t)) do
      count = count + redis.call('scard', P .. '{dn}:fladd:' .. f .. ':' .. t .. ':' .. name)
    end
    redis.call('sadd', P .. '{dn}:infl:' .. t, f)
  end
  redis.call('incrby', KEYS[1], count)
  redis.call('zadd', P .. '{dn}:inflight', ARGV[1], f)
  redis.call('zrem', KEYS[2], f)
  requeued = requeued + 1
end
return requeued
`;
// KEYS: total; ARGV: JSON edits. Removals (to = null) and renames of ids in the pending, in-flight and moved aside
// appends of their document (the moved aside ones are out of the total).
const DN_EDIT_SCRIPT = `${DN_PREFIX}
local function apply(key, e, counted)
  if redis.call('srem', key, e.from) == 0 then return end
  local delta = -1
  if e.to and e.to ~= cjson.null then delta = delta + redis.call('sadd', key, e.to) end
  if counted then redis.call('incrby', KEYS[1], delta) end
end
for _, e in ipairs(cjson.decode(ARGV[1])) do
  local name = e.relation .. '|' .. e.field
  apply(P .. '{dn}:add:' .. e.docId .. ':' .. name, e, true)
  for _, f in ipairs(redis.call('smembers', P .. '{dn}:infl:' .. e.docId)) do
    apply(P .. '{dn}:fladd:' .. f .. ':' .. e.docId .. ':' .. name, e, not redis.call('zscore', P .. '{dn}:dead', f))
  end
end
return 1
`;
// KEYS: total, inflight; ARGV: limit, now ms. The in-flight flushes that may be replayed now, oldest first, with
// their documents.
const DN_INFLIGHT_SCRIPT = `${DN_PREFIX}
local out = {}
for _, f in ipairs(redis.call('zrangebyscore', KEYS[2], '-inf', ARGV[2], 'LIMIT', 0, tonumber(ARGV[1]))) do
  table.insert(out, { f, redis.call('smembers', P .. '{dn}:fl:' .. f) })
end
return out
`;
// KEYS: total, inflight; ARGV: flush id. Its appends, or false once done or moved aside.
const DN_FLIGHT_SCRIPT = `${DN_PREFIX}
local f = ARGV[1]
if not redis.call('zscore', KEYS[2], f) then return false end
local targets = {}
for _, t in ipairs(redis.call('smembers', P .. '{dn}:fl:' .. f)) do
  local groups = {}
  for _, name in ipairs(redis.call('smembers', P .. '{dn}:flgroups:' .. f .. ':' .. t)) do
    table.insert(groups, { name, redis.call('smembers', P .. '{dn}:fladd:' .. f .. ':' .. t .. ':' .. name) })
  end
  table.insert(targets, { t, redis.call('hgetall', P .. '{dn}:flmeta:' .. f .. ':' .. t), groups })
end
return targets
`;
// KEYS: pending; ARGV: document ids. The ones with pending appends.
const DN_PENDING_SCRIPT = `
local out = {}
for i = 1, #ARGV do
  if redis.call('zscore', KEYS[1], ARGV[i]) then table.insert(out, ARGV[i]) end
end
return out
`;
const metaOf = (metaFlat: string[]): Record<string, string> => {
  const meta: Record<string, string> = {};
  for (let i = 0; i < metaFlat.length; i += 2) meta[metaFlat[i]] = metaFlat[i + 1];
  return meta;
};
type DnRawTarget = [string, string[], Array<[string, string[]]>];
const parseDenormTarget = ([id, metaFlat, groups]: DnRawTarget): DenormTarget => {
  const meta = metaOf(metaFlat);
  return {
    id,
    index: meta.index,
    docId: meta.docId,
    entityType: meta.type,
    updatedAt: meta.updatedAt,
    groups: groups.map(([name, ids]) => {
      const [relation, field] = name.split('|');
      return { relation, field, ids };
    }),
  };
};
const isFilled = (value: unknown) => typeof value === 'string' && value.length > 0;
// A target the scripts can store whole: a script error midway would leave part of the batch in Redis
const isValidDenormTarget = (target: DenormTarget) => [target.id, target.index, target.docId, target.entityType, target.updatedAt].every(isFilled)
  && target.groups.every((group) => isFilled(group.relation) && isFilled(group.field) && group.ids.every(isFilled));
export const redisDenormBufferStore: DenormBufferStore = {
  add: async (targets, maxIds, targetMaxIds, nowMs) => {
    const invalid = targets.filter((target) => !isValidDenormTarget(target));
    if (invalid.length > 0) throw new Error(`[SEQUENCER] denorm buffer refuses ${invalid.length} incomplete targets`);
    const added = await getClientBase().eval(DN_ADD_SCRIPT, 2, DN_TOTAL_KEY, DN_PENDING_KEY, String(maxIds), String(targetMaxIds), String(nowMs), JSON.stringify(targets));
    return added === 1;
  },
  due: async (beforeMs, limit) => {
    return getClientBase().zrangebyscore(DN_PENDING_KEY, '-inf', beforeMs, 'LIMIT', 0, limit);
  },
  pending: async (ids) => {
    if (ids.length === 0) return [];
    return await getClientBase().eval(DN_PENDING_SCRIPT, 1, DN_PENDING_KEY, ...ids) as string[];
  },
  oldestPendingMs: async () => {
    const oldest = await getClientBase().zrangebyscore(DN_PENDING_KEY, DN_URGENT_SCORE + 1, '+inf', 'WITHSCORES', 'LIMIT', 0, 1);
    return oldest.length === 2 ? Number(oldest[1]) : null;
  },
  take: async (ids, flushId, nowMs) => {
    if (ids.length === 0) return [];
    const raw = await getClientBase().eval(DN_TAKE_SCRIPT, 3, DN_TOTAL_KEY, DN_PENDING_KEY, DN_INFLIGHT_KEY, flushId, String(nowMs), ...ids) as DnRawTarget[];
    return raw.map(parseDenormTarget);
  },
  done: async (flushId) => {
    await getClientBase().eval(DN_DONE_SCRIPT, 2, DN_TOTAL_KEY, DN_INFLIGHT_KEY, flushId);
  },
  inflight: async (limit, nowMs) => {
    const raw = await getClientBase().eval(DN_INFLIGHT_SCRIPT, 2, DN_TOTAL_KEY, DN_INFLIGHT_KEY, String(limit), String(nowMs)) as Array<[string, string[]]>;
    return raw.map(([flushId, docIds]) => ({ flushId, docIds }));
  },
  flight: async (flushId) => {
    const raw = await getClientBase().eval(DN_FLIGHT_SCRIPT, 2, DN_TOTAL_KEY, DN_INFLIGHT_KEY, flushId) as DnRawTarget[] | null;
    return raw === null ? null : raw.map(parseDenormTarget);
  },
  edit: async (edits) => {
    if (edits.length === 0) return;
    await getClientBase().eval(DN_EDIT_SCRIPT, 1, DN_TOTAL_KEY, JSON.stringify(edits));
  },
  failed: async (flushId, maxAttempts, minAgeMs, nowMs, retry) => {
    const args = [flushId, maxAttempts, minAgeMs, nowMs, retry.baseMs, retry.maxMs].map(String);
    return (await getClientBase().eval(DN_FAILED_SCRIPT, 2, DN_TOTAL_KEY, DN_INFLIGHT_KEY, ...args)) === 1;
  },
  deadCount: async () => getClientBase().zcard(DN_DEAD_KEY),
  requeueDead: async (nowMs) => {
    return Number(await getClientBase().eval(DN_REQUEUE_SCRIPT, 2, DN_TOTAL_KEY, DN_DEAD_KEY, String(nowMs)));
  },
  acquireLease: async (token, ttlMs) => {
    return (await getClientBase().eval(QUEUE_LEASE_RENEW_SCRIPT, 1, DN_LEASE_KEY, token, String(ttlMs))) === 1;
  },
  releaseLease: async (token) => {
    await getClientBase().eval(QUEUE_LEASE_RELEASE_SCRIPT, 1, DN_LEASE_KEY, token);
  },
};
export const lockResource = async (resources: Array<string>, opts: LockOptions = defaultLockOpts): Promise<LockHandle> => {
  let timeout: NodeJS.Timeout | undefined;
  let extension: undefined | Promise<void>;
  const { retryCount = defaultLockOpts.retryCount, automaticExtension = defaultLockOpts.automaticExtension, draftId = defaultLockOpts.draftId } = opts;
  const initialCallStack = getStackTrace();
  const resourcesId = R.uniq(resources).map((id) => `${id}${draftId}`);
  const locks = R.uniq(resourcesId).map((id) => buildLockKey(id, draftId));
  const automaticExtensionThreshold = conf.get('app:concurrency:extension_threshold');
  const retryDelay = opts.retryDelay ?? conf.get('app:concurrency:retry_delay');
  const retryJitter = conf.get('app:concurrency:retry_jitter');
  const maxTtl = conf.get('app:concurrency:max_ttl');
  const controller = new AbortController();
  const { signal } = controller;
  const redlock = new Redlock([getClientLock()], { retryCount, retryDelay, retryJitter });
  // Get the lock
  const acquireStart = performance.now(); // monotonic: immune to system clock adjustments
  let lock = await redlock.acquire(locks, maxTtl); // Force unlock after maxTtl
  // A contended acquisition waits in silent retry polls (retry_delay) and emits no signal until full
  // retry exhaustion throws a LOCK_ERROR. Expose the measured wait and the attempt count on the
  // returned lock: recording is done by the caller (master-lock) in the MAIN process, because with
  // app:child_locking_process this code runs in the lock child, where no metric exporter lives.
  const acquireWaitMs = Math.round(performance.now() - acquireStart);
  const acquireAttempts = lock.attempts.length;
  const queue = () => {
    timeout = setTimeout(
      () => {
        extension = extend();
      },
      lock.expiration - Date.now() - 2 * automaticExtensionThreshold,
    );
  };
  const extend = async () => {
    try {
      if (retryCount !== 0) {
        logApp.info('Extending resources for long processing task', { locks, stack: initialCallStack });
      }
      lock = await lock.extend(maxTtl);
      queue();
    } catch {
      logApp.error('Execution timeout, error extending resources', { locks });
      if (process.send) {
        // If process.send, we use a child process
        process.send({ operation: opts.child_operation, type: 'abort', success: false });
      } else {
        controller.abort({ name: TYPE_LOCK_ERROR });
      }
    }
  };
  // If lock succeed we need to be sure that delete not occurred just before the resolution/lock
  // If we do not check for that, we could update an entity even though it was just deleted, resulting in the entity being created again
  const latestDeletions = await redisFetchLatestDeletions();
  const deletedParticipantsIds = resourcesId.filter((x) => latestDeletions.includes(x));
  if (deletedParticipantsIds.length > 0) {
    // noinspection ExceptionCaughtLocallyJS
    await lock.release();
    throw LockTimeoutError({ participantIds: deletedParticipantsIds });
  }
  // If everything seems good, start auto extension if needed
  if (automaticExtension) {
    queue();
  }
  // Return the lock and capable actions
  return {
    signal,
    extend,
    acquireWaitMs,
    acquireAttempts,
    unlock: async () => {
      // First, wait for an in-flight extension to finish.
      if (extension) {
        await extension.catch(() => {
          // An error here doesn't matter at all, because the routine has
          // already completed, and a release will be attempted regardless. The
          // only reason for waiting here is to prevent possible contention
          // between the extension and release.
        });
      }
      // Second, clear the auto extends possibly starts by the first step
      clearTimeout(timeout);
      // Last, unlock in redis
      try {
        // Finally try to unlock
        await lock.release();
      } catch {
        // Nothing to do here
      }
    },
  };
};
// endregion

// region work handling
export const redisDeleteWorks = async (internalIds: Array<string>) => {
  return Promise.all(internalIds.map((id) => getClientBase().del(id)));
};
export const redisGetWork = async (internalId: string) => {
  return getClientBase().hgetall(internalId);
};
export const redisMarkWorkAsProcessed = async (workId: string) => {
  const clientBase = getClientBase();
  await redisTx(clientBase, async (tx) => {
    await updateObjectRaw(tx, workId, { is_processed: true });
  });
};
export const redisGetWorkCompletionState = async (workId: string) => {
  const {
    import_processed_number: pn,
    import_expected_number: en,
    is_processed,
    is_multipart,
  } = await redisGetWork(workId);
  const total = pn ? parseInt(pn, 10) : 0;
  const expected = en ? parseInt(en, 10) : 0;
  const isProcessed = is_processed === 'true';
  const isMultiPartWork = is_multipart === 'true';
  return { total, expected, isProcessed, isMultiPartWork };
};
// count: objects reported at once (the chunk intake reports a whole chunk in one call).
export const redisUpdateWorkFigures = async (workId: string, count = 1) => {
  const timestamp = now();
  const clientBase = getClientBase();
  if (workId.includes('_')) { // Handle a connector status.
    const [, connectorId] = workId.split('_');
    await clientBase.set(`work:${connectorId}`, workId);
  }
  await redisTx(clientBase, async (tx) => {
    await updateObjectCounterRaw(tx, workId, 'import_processed_number', count);
    await updateObjectRaw(tx, workId, { import_last_processed: timestamp });
  });
};
export const redisGetConnectorStatus = async (connectorId: string) => {
  return getClientBase().get(`work:${connectorId}`);
};
export const redisUpdateActionExpectation = async (user: AuthUser, workId: string, expectation: number) => {
  await redisTx(getClientBase(), async (tx) => {
    await updateObjectCounterRaw(tx, workId, 'import_expected_number', expectation);
  });
  return workId;
};
// A work created by a Form Intake submission is bound to its applicant, its form and its draft:
// the API only lets the import write on behalf of a form-only user for that exact work.
export interface FormSubmissionBinding {
  applicant_id: string;
  form_id: string;
  draft_id?: string | null;
}
export const redisInitializeWork = async (workId: string, isMultiPartWork: boolean, formSubmission?: FormSubmissionBinding) => {
  await redisTx(getClientBase(), async (tx) => {
    await updateObjectRaw(tx, workId, {
      is_initialized: true,
      is_multipart: isMultiPartWork,
      ...(formSubmission ? {
        form_applicant_id: formSubmission.applicant_id,
        form_id: formSubmission.form_id,
        form_draft_id: formSubmission.draft_id ?? '',
      } : {}),
    });
  });
};
// Atomic first-completion marker for a work: SET NX guarantees that exactly
// one caller wins, whichever completion path (reportExpectation vs
// updateProcessedTime) and whichever node observes the completion first.
// A dedicated TTL-bounded key is used instead of a field on the work hash so
// the marker can never recreate or orphan a deleted work key.
const WORK_COMPLETION_FLAG_TTL = 86400; // 1 day, works complete well within it
export const redisAcquireWorkCompletionFlag = async (workId: string): Promise<boolean> => {
  const result = await getClientBase().set(`work_completion_counted:${workId}`, '1', 'EX', WORK_COMPLETION_FLAG_TTL, 'NX');
  return result === 'OK';
};
// endregion
// region async calls tracking
const ASYNC_CALL_TTL = 300;
const asyncCallKey = (id: string) => `async_status:${id}`;
export const redisInitializeAsyncCall = async (asyncCallId: string) => {
  await getClientBase().set(
    asyncCallKey(asyncCallId),
    '0',
    'EX',
    ASYNC_CALL_TTL,
  );
};
export const redisGetAsyncCall = async (asyncCallId: string) => {
  return getClientBase().get(asyncCallKey(asyncCallId));
};
export const redisFinishAsyncCall = async (asyncCallId: string) => {
  await getClientBase().set(
    asyncCallKey(asyncCallId),
    '1',
    'EX',
    ASYNC_CALL_TTL,
  );
};
// endregion
// region cluster handling
export const registerClusterInstance = async (instanceId: string, instanceConfig: ClusterConfig) => {
  return setKeyWithList(instanceId, [CLUSTER_LIST_KEY], instanceConfig, CLUSTER_NODE_EXPIRE);
};
export const getClusterInstances = async () => {
  return keysFromList(CLUSTER_LIST_KEY, CLUSTER_NODE_EXPIRE);
};
// endregion

// playbook handling
const PLAYBOOK_EXECUTION_TTL = 90 * 24 * 60 * 60; // 90 days
export const PLAYBOOK_EXECUTIONS_MAX_LENGTH = 20;
export const redisPlaybookUpdate = async (envelop: ExecutionEnvelop) => {
  const clientBase = getClientBase();
  const id = `playbook_execution_${envelop.playbook_execution_id}`;
  const follow = await clientBase.get(id);
  const objectFollow = follow ? JSON.parse(follow) : {};
  const toUpdate = mergeDeepRightAll(objectFollow, envelop);
  await setKeyWithList(id, [`playbook_executions_${envelop.playbook_id}`], toUpdate, PLAYBOOK_EXECUTION_TTL, PLAYBOOK_EXECUTIONS_MAX_LENGTH); // 5 minutes
};
export const getLastPlaybookExecutions = async (playbookId: string) => {
  const executions = await keysFromList(`playbook_executions_${playbookId}`, PLAYBOOK_EXECUTION_TTL, PLAYBOOK_EXECUTIONS_MAX_LENGTH) as ExecutionEnvelop[];
  return executions.map((e) => {
    const steps = Object.entries(e).filter(([k, _]) => k.startsWith('step_')).map(([k, v]) => {
      const fullData = v.bundle ? JSON.stringify([v.bundle], null, 2) : JSON.stringify(v.patch, null, 2);

      const bundle_or_patch = fullData.length > PLAYBOOK_LOG_MAX_SIZE
        ? `${fullData.substring(0, PLAYBOOK_LOG_MAX_SIZE)}\n\n... (displaying ${PLAYBOOK_LOG_MAX_SIZE} on ${fullData.length - PLAYBOOK_LOG_MAX_SIZE} chars)`
        : fullData;

      // beware, step key is the same for every execution, and we need to avoid id collision in Relay
      const id = `${e.playbook_execution_id}-${k.split('step_')[1]}`;
      return ({ id, bundle_or_patch, ...v });
    });
    return {
      id: e.playbook_execution_id,
      playbook_id: e.playbook_id,
      execution_start: steps[0].in_timestamp,
      steps,
    };
  });
};
export const deleteAllPlaybookExecutions = async (playbookId: string) => {
  const playbookExecutionKeys = await getClientBase().zrange(`playbook_executions_${playbookId}`, 0, -1);
  if (playbookExecutionKeys?.length > 0) {
    await getClientBase().del(playbookExecutionKeys); // delete all keys
  }
  await getClientBase().del(`playbook_executions_${playbookId}`); // delete list
};
// endregion

// region - support package handling
export const SUPPORT_NODE_STATUS_IN_PROGRESS = 0;
export const SUPPORT_NODE_STATUS_READY = 10;
export const SUPPORT_NODE_STATUS_IN_ERROR = 100;

/**
 * Add or update for a given support package, one node status.
 * @param supportPackageId
 * @param nodeId
 * @param nodeStatus one of SUPPORT_NODE_STATUS_IN_PROGRESS, SUPPORT_NODE_STATUS_READY, SUPPORT_NODE_STATUS_IN_ERROR
 */
export const redisStoreSupportPackageNodeStatus = (supportPackageId: string, nodeId: string, nodeStatus: number) => {
  const setKeyId = `support:${supportPackageId}`;
  // redis score =  nodeStatus
  // redis member = nodeId
  return getClientBase().zadd(setKeyId, nodeStatus, nodeId);
};

/**
 * Count for a support package the number of node with a status.
 * @param supportPackageId
 * @param nodeStatus
 */
export const redisCountSupportPackageNodeWithStatus = (supportPackageId: string, nodeStatus: number) => {
  const setKeyId = `support:${supportPackageId}`;
  return getClientBase().zcount(setKeyId, nodeStatus, nodeStatus);
};

export const redisDeleteSupportPackageNodeStatus = (supportPackageId: string) => {
  const setKeyId = `support:${supportPackageId}`;
  return getClientBase().del(setKeyId);
};
// endregion - support package handling

// region - exclusion list cache handling
const EXCLUSION_LIST_STATUS_KEY = 'exclusion_list_status';
const EXCLUSION_LIST_CACHE_KEY = 'exclusion_list_cache';
export const redisUpdateExclusionListStatus = async (exclusionListStatus: object) => {
  const clientBase = getClientBase();
  await redisTx(clientBase, async (tx) => {
    tx.hset(EXCLUSION_LIST_STATUS_KEY, exclusionListStatus);
  });
};
export const redisGetExclusionListStatus = async () => {
  return getClientBase().hgetall(EXCLUSION_LIST_STATUS_KEY);
};

export const redisGetExclusionListCache = async () => {
  const rawCache = await getClientBase().get(EXCLUSION_LIST_CACHE_KEY);
  try {
    return rawCache ? JSON.parse(rawCache) : [];
  } catch {
    logApp.error('Exclusion cache could not be parsed properly. Asking for a cache refresh.', { rawCache });
    await redisUpdateExclusionListStatus({ last_refresh_ask_date: (new Date()).toString() });
    return [];
  }
};
export const redisSetExclusionListCache = async (cache: ExclusionListCacheItem[]) => {
  const stringifiedCache = JSON.stringify(cache);
  await getClientBase().set(EXCLUSION_LIST_CACHE_KEY, stringifiedCache);
};
// endregion - exclusion list cache handling

// region - forgot password handling

export const OTP_TTL = conf.get('app:forgot_password:otp_ttl_second') || 600;

export const redisSetForgotPasswordOtp = async (
  transactionId: string,
  data: { email: string; hashedOtp: string; mfa_activated: boolean; mfa_validated: boolean; userId: string },
  ttl: number = OTP_TTL,
) => {
  const forgotPasswordOtpKeyName = `forgot_password_otp_${transactionId}`;
  const pointerKey = `forgot_password_transactionId_${data.email}`;
  await getClientBase().setex(forgotPasswordOtpKeyName, ttl, JSON.stringify(data));
  await getClientBase().setex(pointerKey, ttl, transactionId);
};
export const redisGetForgotPasswordOtp = async (id: string) => {
  const keyName = `forgot_password_otp_${id}`;
  const str = await getClientBase().get(keyName);
  if (!str) {
    return null;
  }
  const values: { hashedOtp: string; email: string; mfa_activated: boolean; mfa_validated: boolean; userId: string } = JSON.parse(str);
  const ttl = await getClientBase().ttl(keyName);
  return { ...values, ttl };
};
export const redisGetForgotPasswordOtpPointer = async (email: string) => {
  const pointerKey = `forgot_password_transactionId_${email}`;
  const id = await getClientBase().get(pointerKey);
  const ttl = await getClientBase().ttl(pointerKey);
  return { id, ttl };
};
export const redisDelForgotPassword = async (id: string, email: string) => {
  const otpKeyName = `forgot_password_otp_${id}`;
  const pointerKeyName = `forgot_password_transactionId_${email}`;
  await getClientBase().del(otpKeyName);
  await getClientBase().del(pointerKeyName);
};

// endregion - forgot password handling

// region - telemetry gauges
const TELEMETRY_EVENT_KEY = 'telemetry_events';
/**
 * Increment a gauge by its name.
 * HINCRBY is atomic: concurrent increments (multiple API instances, or
 * fire-and-forget calls racing on the same node) can never lose updates,
 * unlike the previous hget + hset read-modify-write.
 * @param gaugeName
 * @param countToAdd 1 or more to be added in count
 */
export const redisSetTelemetryAdd = async (gaugeName: string, countToAdd: number) => {
  await getClientBase().hincrby(TELEMETRY_EVENT_KEY, gaugeName, countToAdd);
};

/**
 * Get gauge value by name or 0 if not present in redis.
 * @param gaugeName
 */
export const redisGetTelemetry = async (gaugeName: string) => {
  const gaugeAsStr = await getClientBase().hget(TELEMETRY_EVENT_KEY, gaugeName);
  const gaugeCount: number = gaugeAsStr ? +gaugeAsStr : 0;
  return Number.isNaN(gaugeCount) ? 0 : gaugeCount;
};

/**
 * delete the telemetry hset totally
 */
export const redisClearTelemetry = async () => {
  return getClientBase().del(TELEMETRY_EVENT_KEY);
};

/**
 * Delete specific gauge entry
 */
export const redisClearTelemetryGauge = async (gaugeName: string) => {
  return getClientBase().hdel(TELEMETRY_EVENT_KEY, gaugeName);
};
// endregion - telemetry gauges

// region - platform usage metrics cluster cache
// Usage metrics are expensive to compute (full bucket scan, engine stats), so the
// value is shared cluster wide instead of being recomputed on every node.
const PLATFORM_USAGE_METRICS_KEY = 'platform_usage_metrics';

export const redisGetPlatformUsageMetrics = async (): Promise<object | null> => {
  const raw = await getClientBase().get(PLATFORM_USAGE_METRICS_KEY);
  if (!raw) {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    logApp.error('[HEALTH] Platform usage metrics in Redis could not be parsed', { raw });
    return null;
  }
};

export const redisSetPlatformUsageMetrics = async (metrics: object, ttlSeconds: number) => {
  await getClientBase().set(PLATFORM_USAGE_METRICS_KEY, JSON.stringify(metrics), 'EX', ttlSeconds);
};
// endregion - platform usage metrics cluster cache

// region - manager stream state
const MANAGER_EVENT_STATE_KEY = 'manager_stream_state_';
export const redisSetManagerEventState = async (managerName: string, event_state_id: string) => {
  const managerEventStateKey = MANAGER_EVENT_STATE_KEY + managerName;
  await getClientBase().set(managerEventStateKey, event_state_id);
};
export const redisGetManagerEventState = async (managerName: string) => {
  const managerEventStateKey = MANAGER_EVENT_STATE_KEY + managerName;
  return getClientBase().get(managerEventStateKey);
};
// endregion

// region connector logs
export interface FeedLog {
  timestamp: string;
  status: 'success' | 'error';
  messages: string[];
  count?: number;
}

const getIngestionLogKey = (feedId: string) => `ingestion-${feedId}-history`;

const INGESTION_DEDUP_MAX_COUNT = 100;
const INGESTION_HISTORY_MAX_LENGTH = 20;
const INGESTION_HISTORY_UPDATE_RETRIES = 5;

export const redisAddIngestionHistory = async (feedId: string, log: FeedLog) => {
  const clientBase = getClientBase();
  const key = getIngestionLogKey(feedId);
  const incomingMessages = JSON.stringify(log.messages);

  for (let attempt = 0; attempt < INGESTION_HISTORY_UPDATE_RETRIES; attempt += 1) {
    await clientBase.watch(key);
    try {
      const latestLogData = await clientBase.lindex(key, 0);
      const tx = clientBase.multi();

      if (latestLogData) {
        const latestLog: FeedLog = JSON.parse(latestLogData);
        const isSameStatus = latestLog.status === log.status;
        const isSameMessage = JSON.stringify(latestLog.messages) === incomingMessages;
        const count = latestLog.count ?? 1;

        if (isSameStatus && isSameMessage && count < INGESTION_DEDUP_MAX_COUNT) {
          const updatedLog: FeedLog = {
            ...latestLog,
            count: count + 1,
            timestamp: log.timestamp,
          };
          tx.lset(key, 0, JSON.stringify(updatedLog));
        } else {
          tx.lpush(key, JSON.stringify(log));
          tx.ltrim(key, 0, INGESTION_HISTORY_MAX_LENGTH - 1);
        }
      } else {
        tx.lpush(key, JSON.stringify(log));
        tx.ltrim(key, 0, INGESTION_HISTORY_MAX_LENGTH - 1);
      }

      const result = await tx.exec();
      if (result !== null) {
        return;
      }
    } finally {
      await clientBase.unwatch();
    }
  }

  throw DatabaseError('Redis transaction conflict while updating ingestion history', {
    feedId,
  });
};

export const redisGetIngestionHistory = async (feedId: string): Promise<FeedLog[]> => {
  const rawLogs = await getClientBase().lrange(getIngestionLogKey(feedId), 0, -1);
  return rawLogs.map((entry) => JSON.parse(entry) as FeedLog);
};
// endregion

// region auth log history (FIFO, last 50 per provider)
const AUTH_LOG_LIST_KEY_PREFIX = 'auth_logs:';
const AUTH_LOG_MAX_SIZE = 50;

export interface AuthLogEntry {
  timestamp: number;
  level: 'success' | 'info' | 'warn' | 'error';
  type: string;
  identifier: string;
  message: string;
  meta?: Record<string, unknown>;
}

const authLogListKey = (id: string) => `${AUTH_LOG_LIST_KEY_PREFIX}${id}`;

export const redisPushAuthLog = async (id: string, entry: Omit<AuthLogEntry, 'timestamp'>) => {
  try {
    const key = authLogListKey(id);
    const value = JSON.stringify({ timestamp: Date.now(), ...entry });
    await redisTx(getClientBase(), async (tx) => {
      tx.lpush(key, value);
      tx.ltrim(key, 0, AUTH_LOG_MAX_SIZE - 1);
    });
  } catch (err) {
    logApp.error('Failed to push auth log entry to Redis', { cause: err });
  }
};

export const redisGetAuthLogHistory = async (id: string): Promise<AuthLogEntry[]> => {
  const listKey = authLogListKey(id);
  const rawList = await getClientBase().lrange(listKey, 0, AUTH_LOG_MAX_SIZE - 1);
  return rawList.map((s) => {
    try {
      return JSON.parse(s) as AuthLogEntry;
    } catch {
      return null;
    }
  }).filter((e): e is AuthLogEntry => e !== null);
};

export const redisDeleteAuthLogHistory = async (id: string): Promise<void> => {
  try {
    await getClientBase().del(authLogListKey(id));
  } catch (err) {
    logApp.error('Failed to delete auth log history from Redis', { cause: err });
  }
};

// region ingestion log history (FIFO, last 20 per feed)
const INGESTION_LOG_KEY_PREFIX = 'ingestion-log-';
const INGESTION_LOG_MAX_SIZE = 20;

export interface IngestionLogEntry {
  timestamp: number;
  level: 'success' | 'info' | 'warn' | 'error';
  type: string;
  identifier: string;
  message: string;
  meta?: Record<string, unknown>;
}

const ingestionLogListKey = (feedId: string) => `${INGESTION_LOG_KEY_PREFIX}${feedId}-history`;

export const redisPushIngestionLog = async (feedId: string, entry: Omit<IngestionLogEntry, 'timestamp'>) => {
  try {
    const key = ingestionLogListKey(feedId);
    const value = JSON.stringify({ timestamp: Date.now(), ...entry });
    await redisTx(getClientBase(), async (tx) => {
      tx.lpush(key, value);
      tx.ltrim(key, 0, INGESTION_LOG_MAX_SIZE - 1);
    });
  } catch (err) {
    logApp.error('Failed to push ingestion log entry to Redis', { cause: err });
  }
};

export const redisGetIngestionLogHistory = async (feedId: string): Promise<IngestionLogEntry[]> => {
  const listKey = ingestionLogListKey(feedId);
  const rawList = await getClientBase().lrange(listKey, 0, INGESTION_LOG_MAX_SIZE - 1);
  return rawList.map((s) => {
    try {
      return JSON.parse(s) as IngestionLogEntry;
    } catch {
      return null;
    }
  }).filter((e): e is IngestionLogEntry => e !== null);
};

export const redisDeleteIngestionLogHistory = async (feedId: string): Promise<void> => {
  try {
    await getClientBase().del(ingestionLogListKey(feedId));
  } catch (err) {
    logApp.error('Failed to delete ingestion log history from Redis', { cause: err });
  }
};
// endregion

// region - XTM One registration result
const XTM_REGISTRATION_RESULT_KEY = 'xtm_registration_result';

export const redisSetXtmRegistrationResult = async (result: object, ttlSeconds: number) => {
  await getClientBase().set(XTM_REGISTRATION_RESULT_KEY, JSON.stringify(result), 'EX', ttlSeconds);
};

export const redisGetXtmRegistrationResult = async (): Promise<object | null> => {
  const raw = await getClientBase().get(XTM_REGISTRATION_RESULT_KEY);
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    logApp.error('[XTM One] Registration result in Redis could not be parsed', { raw });
    return null;
  }
};
// endregion - XTM One registration result

// region - XTM agent response cache
// Caches the full content returned by an XTM One agent stream call so that
// reopening AI Insights for the same entity within the TTL window returns
// instantly instead of re-running an expensive agent execution.
const XTM_AGENT_CACHE_KEY_PREFIX = 'xtm_agent_cache:';

export interface XtmAgentCachedResponse {
  content: string;
  cached_at: string;
}

const isXtmAgentCachedResponse = (value: unknown): value is XtmAgentCachedResponse => {
  return !!value
    && typeof value === 'object'
    && !Array.isArray(value)
    && typeof (value as XtmAgentCachedResponse).content === 'string'
    && typeof (value as XtmAgentCachedResponse).cached_at === 'string';
};

export const redisGetXtmAgentResponse = async (cacheKey: string): Promise<XtmAgentCachedResponse | null> => {
  try {
    const raw = await getClientBase().get(`${XTM_AGENT_CACHE_KEY_PREFIX}${cacheKey}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    // Defensive shape check — Redis can hold any JSON the writer puts in
    // (legacy entries, manual edits, attacker-set keys), so refuse to
    // replay anything that isn't a `{ content: string, cached_at: string }`
    // object instead of letting the consumer emit a `done` SSE event with
    // `content: undefined`.
    if (!isXtmAgentCachedResponse(parsed)) {
      logApp.warn('[XTM One] Agent response cache payload has unexpected shape, ignoring', { cacheKey });
      return null;
    }
    return parsed;
  } catch (err) {
    logApp.warn('[XTM One] Agent response cache read failed', { cause: err });
    return null;
  }
};

export const redisSetXtmAgentResponse = async (cacheKey: string, content: string, ttlSeconds: number): Promise<void> => {
  if (ttlSeconds <= 0) return;
  try {
    const value: XtmAgentCachedResponse = { content, cached_at: new Date().toISOString() };
    await getClientBase().set(
      `${XTM_AGENT_CACHE_KEY_PREFIX}${cacheKey}`,
      JSON.stringify(value),
      'EX',
      ttlSeconds,
    );
  } catch (err) {
    logApp.warn('[XTM One] Agent response cache write failed', { cause: err });
  }
};

export const redisDeleteXtmAgentResponse = async (cacheKey: string): Promise<void> => {
  try {
    await getClientBase().del(`${XTM_AGENT_CACHE_KEY_PREFIX}${cacheKey}`);
  } catch (err) {
    logApp.warn('[XTM One] Agent response cache eviction failed', { cause: err });
  }
};
// endregion - XTM agent response cache

// region user merge journal
/**
 * The merge journal is diagnostic, not evidential: what authorizes deleting the source
 * account is the coverage manifest, derived from the register and the registered handlers.
 * So it does not need to be an indexed entity — and it should not be one, because every new
 * entity type spends from a mapping budget shared by all indices and already largely
 * consumed, permanently, for a feature meant to run once.
 *
 * Keeping it out of the indices also removes a self-reference: the journal would otherwise
 * live in a live index and carry a creator_id, the very field a merge rewrites.
 */
const USER_MERGE_JOURNAL_TTL = 30 * 24 * 60 * 60; // 30 days
const USER_MERGE_JOURNAL_LIST = 'user_merge_journal_entries';
const userMergeEntryKey = (entryId: string) => `user_merge_journal_entry_${entryId}`;
const userMergeJournalList = (mergeId: string) => `${USER_MERGE_JOURNAL_LIST}_${mergeId}`;

export const redisUserMergeJournalUpsert = async (entryId: string, mergeId: string, patch: object) => {
  const key = userMergeEntryKey(entryId);
  const existing = await getClientBase().get(key);
  const entry = { ...(existing ? JSON.parse(existing) : {}), ...patch };
  // Indexed both globally and per merge: an operator who lost the id returned by the
  // mutation also lost the only way to name the run they need to follow.
  await setKeyWithList(key, [USER_MERGE_JOURNAL_LIST, userMergeJournalList(mergeId)], entry, USER_MERGE_JOURNAL_TTL);
  return entry;
};

export const redisUserMergeJournalRead = async (mergeId?: string) => {
  const listId = mergeId ? userMergeJournalList(mergeId) : USER_MERGE_JOURNAL_LIST;
  return keysFromList(listId, USER_MERGE_JOURNAL_TTL);
};
// endregion - user merge journal

// region config preset import session
// The wizard state of an administrator, one JSON document per user. Not an indexed entity, for the same reason as the user merge journal.
const CONFIG_PRESET_IMPORT_SESSION_TTL = 30 * 24 * 60 * 60; // 30 days, renewed on every write
const configPresetImportSessionKey = (userId: string) => `config_preset_import_session_${userId}`;

export const redisSetConfigPresetImportSession = async (userId: string, session: object) => {
  await getClientBase().set(configPresetImportSessionKey(userId), JSON.stringify(session), 'EX', CONFIG_PRESET_IMPORT_SESSION_TTL);
};

// The parsed document, null when absent or unreadable: the caller checks its content
export const redisGetConfigPresetImportSession = async (userId: string): Promise<unknown | null> => {
  const raw = await getClientBase().get(configPresetImportSessionKey(userId));
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    logApp.warn('[CONFIG PRESET] The import session in Redis could not be parsed', { user_id: userId });
    return null;
  }
};

export const redisDeleteConfigPresetImportSession = async (userId: string) => {
  await getClientBase().del(configPresetImportSessionKey(userId));
};

// The running record of a real import: who, since when, how far. The other administrators read their banner from it.
// The 24 h TTL is a safety net for a record left by a dead node, set in seconds on every write.
const CONFIG_PRESET_IMPORT_RUNNING_KEY = 'config_preset_import_running';
const CONFIG_PRESET_IMPORT_RUNNING_TTL = 24 * 60 * 60;
const CONFIG_PRESET_IMPORT_LAST_FINISHED_KEY = 'config_preset_import_last_finished';
const CONFIG_PRESET_IMPORT_LAST_FINISHED_TTL = 30 * 24 * 60 * 60; // 30 days

export const redisSetConfigPresetImportRunning = async (record: object) => {
  await getClientBase().set(CONFIG_PRESET_IMPORT_RUNNING_KEY, JSON.stringify(record), 'EX', CONFIG_PRESET_IMPORT_RUNNING_TTL);
};

// The parsed record, null when absent or unreadable; a Redis error is thrown: the callers handle it
export const redisGetConfigPresetImportRunning = async (): Promise<unknown | null> => {
  const raw = await getClientBase().get(CONFIG_PRESET_IMPORT_RUNNING_KEY);
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    logApp.warn('[CONFIG PRESET] The running record of the import in Redis could not be parsed');
    return null;
  }
};

// Compare-and-update and compare-and-delete: only while the record still holds this run's user and start date, so that a
// run that lost its lock never touches the record of the import that took over. The key is KEYS[1]: ioredis prefixes the
// key arguments only, a key built in the script would miss the namespace.
const RUNNING_RECORD_UPDATE_SCRIPT = `
local raw = redis.call('get', KEYS[1])
if not raw then return 0 end
local record = cjson.decode(raw)
if record.user_id ~= ARGV[1] or record.started_at ~= ARGV[2] then return 0 end
record.processed = tonumber(ARGV[3])
redis.call('set', KEYS[1], cjson.encode(record), 'EX', ARGV[4])
return 1
`;
const RUNNING_RECORD_DELETE_SCRIPT = `
local raw = redis.call('get', KEYS[1])
if not raw then return 0 end
local record = cjson.decode(raw)
if record.user_id ~= ARGV[1] or record.started_at ~= ARGV[2] then return 0 end
redis.call('del', KEYS[1])
return 1
`;

export const redisUpdateConfigPresetImportRunning = async (userId: string, startedAt: string, processed: number): Promise<boolean> => {
  const ttl = String(CONFIG_PRESET_IMPORT_RUNNING_TTL);
  const updated = await getClientBase().eval(RUNNING_RECORD_UPDATE_SCRIPT, 1, CONFIG_PRESET_IMPORT_RUNNING_KEY, userId, startedAt, String(processed), ttl);
  return updated === 1;
};

export const redisDeleteConfigPresetImportRunning = async (userId: string, startedAt: string): Promise<boolean> => {
  const deleted = await getClientBase().eval(RUNNING_RECORD_DELETE_SCRIPT, 1, CONFIG_PRESET_IMPORT_RUNNING_KEY, userId, startedAt);
  return deleted === 1;
};

export const redisSetConfigPresetImportLastFinished = async (finishedAt: string) => {
  await getClientBase().set(CONFIG_PRESET_IMPORT_LAST_FINISHED_KEY, finishedAt, 'EX', CONFIG_PRESET_IMPORT_LAST_FINISHED_TTL);
};

export const redisGetConfigPresetImportLastFinished = async (): Promise<string | null> => {
  return getClientBase().get(CONFIG_PRESET_IMPORT_LAST_FINISHED_KEY);
};
// endregion - config preset import session
