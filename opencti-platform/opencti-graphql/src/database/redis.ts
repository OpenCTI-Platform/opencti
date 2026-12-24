import { Cluster, Redis } from 'ioredis';
import type { ChainableCommander, CommonRedisOptions, ClusterOptions, RedisOptions, SentinelAddress, SentinelConnectionOptions } from 'ioredis';
import { Redlock } from '@sesamecare-oss/redlock';
import { RedisPubSub } from 'graphql-redis-subscriptions';
import * as R from 'ramda';
import conf, { booleanConf, configureCA, DEV_MODE, getStoppingState, loadCert, logApp, REDIS_PREFIX, TOPIC_PREFIX } from '../config/conf';
import { isNotEmptyField } from './utils';
import { DatabaseError, LockTimeoutError, TYPE_LOCK_ERROR, UnsupportedError } from '../config/errors';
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
import { ENTITY_TYPE_USER } from '../modules/user/user-types';
import { withoutUserSecrets } from '../modules/user/user-secrets';

const USE_SSL = booleanConf('redis:use_ssl', false);
const REDIS_CA = conf.get('redis:ca').map((path: string) => loadCert(path));
const PLAYBOOK_LOG_MAX_SIZE = conf.get('playbook_manager:log_max_size') || 10000;

const connectionName = (provider: string) => `${REDIS_PREFIX}${provider.replaceAll(' ', '_')}`;

const redisOptions = async (provider: string, autoReconnect = false, tlsServername?: string): Promise<RedisOptions> => {
  const baseAuth = { username: conf.get('redis:username'), password: conf.get('redis:password') };
  const userPasswordAuth = await enrichWithRemoteCredentials('redis', baseAuth);
  return {
    connectionName: connectionName(provider),
    keyPrefix: REDIS_PREFIX,
    protocol: 2,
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

// After a Sentinel failover, a connection can still reach the old master for a few milliseconds after it became a replica.
// Reconnecting asks the sentinels for the new master, and returning 2 makes ioredis resend the failed command there.
export const reconnectOnReadOnly = (error: Error) => (error.message.startsWith('READONLY') ? 2 : false);

const sentinelOptions = async (provider: string, clusterNodes: Partial<SentinelAddress>[]): Promise<SentinelConnectionOptions & CommonRedisOptions> => {
  const role = conf.get('redis:sentinel_role');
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
    protocol: 2,
    name: conf.get('redis:sentinel_master_name'),
    role,
    // A replica answers READONLY to every write, so reconnecting would loop forever.
    reconnectOnError: role === 'slave' ? null : reconnectOnReadOnly,
    preferredSlaves: conf.get('redis:sentinel_preferred_slaves'),
    sentinels: clusterNodes,
    enableTLSForSentinelMode: conf.get('redis:sentinel_tls') ?? false,
    failoverDetector: conf.get('redis:sentinel_failover_detector') ?? false,
    updateSentinels: conf.get('redis:sentinel_update_sentinels') ?? true,
  };
};

export const createRedisClient = async (provider: string, autoReconnect = false): Promise<Cluster | Redis> => {
  let client: Cluster | Redis;
  const redisMode: string = conf.get('redis:mode');
  const clusterNodes = generateClusterNodes(conf.get('redis:hostnames') ?? []);
  if (redisMode === 'cluster') {
    const clusterOpts = await clusterOptions(provider);
    client = new Redis.Cluster(clusterNodes, clusterOpts);
  } else if (redisMode === 'sentinel') {
    const sentinelOpts = await sentinelOptions(provider, clusterNodes);
    client = new Redis(sentinelOpts);
  } else {
    const tlsServername = conf.get('redis:tls_servername') || conf.get('redis:hostname');
    const singleOptions = await redisOptions(provider, autoReconnect, tlsServername);
    client = new Redis({ ...singleOptions, db: conf.get('redis:database') ?? 0, port: conf.get('redis:port'), host: conf.get('redis:hostname') });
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
  const publisher = await createRedisClient('publisher', true);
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
  const subscription = await getClientPubSub().subscribe(topic, onMessage);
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
// Returns the number of deleted keys: 1 only for the call that actually deleted it, as DEL is atomic
const delKeyWithList = async (keyId: string, listIds: string[]) => {
  const keyPromise = getClientBase().del(keyId);
  const listsPromise = listIds.map((listId) => getClientBase().zrem(listId, keyId));
  const [deletedKeys] = await Promise.all([keyPromise, ...listsPromise]);
  return deletedKeys;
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
// Lock-free: only tells whether the session is still stored, without reading it.
// Sent in a transaction, as getSession: with Redis Cluster, reads may go to replicas (scaleReads, see clusterOptions),
// which may not hold a session just created yet. A transaction always goes to the primary of the key.
export const isSessionStored = async (key: string) => {
  const results = await redisTx(getClientBase(), async (tx) => {
    await tx.exists(key);
  });
  const [error, stored] = results?.at(0) ?? [DatabaseError('Redis session check returned no result'), undefined];
  if (error) {
    throw DatabaseError('Redis session check error', { cause: error });
  }
  return Number(stored) > 0;
};
export const getSessionTtl = (key: string) => {
  return getClientBase().ttl(key);
};
export const setSession = (key: string, value: any, expirationTime: number) => {
  return setKeyWithList(key, ['platform_sessions'], value, expirationTime);
};
// `deleted` is true only for the call that removed the session, even when several nodes kill it at the same time
export const killSession = async (key: string) => {
  const currentSession = await getSession(key);
  const deletedKeys = await delKeyWithList(key, ['platform_sessions']);
  return { sessionId: key, session: currentSession, deleted: deletedKeys === 1 };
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
  // Instance can be empty if user is currently looking for a deleted instance
  if (isNotEmptyField(instance)) {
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

export const removeResolvedRefs = (instance: any) => {
  const refInputNames = new Set([INPUT_OBJECTS, ...schemaRelationsRefDefinition.getAllInputNames()]);
  const data = Object.fromEntries(Object.entries(instance).filter(([k]) => !refInputNames.has(k)));
  // Password hashes never travel between nodes
  return instance.entity_type === ENTITY_TYPE_USER ? withoutUserSecrets(data) : data;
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

export const lockResource = async (resources: Array<string>, opts: LockOptions = defaultLockOpts): Promise<LockHandle> => {
  let timeout: NodeJS.Timeout | undefined;
  let extension: undefined | Promise<void>;
  const { retryCount = defaultLockOpts.retryCount, automaticExtension = defaultLockOpts.automaticExtension, draftId = defaultLockOpts.draftId } = opts;
  const initialCallStack = getStackTrace();
  const resourcesId = R.uniq(resources).map((id) => `${id}${draftId}`);
  const locks = R.uniq(resourcesId).map((id) => buildLockKey(id, draftId));
  const automaticExtensionThreshold = conf.get('app:concurrency:extension_threshold');
  const retryDelay = conf.get('app:concurrency:retry_delay');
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

const WORKS_TTL = (conf.get('connector_manager:works_day_range') || 7);
export const WORK_TOUCHED_TTL = WORKS_TTL * 24 * 60 * 60;
export const WORK_TOUCHED_CAP = 1000; // safety net, enrichments touch far fewer elements

// Touched elements of enrichment works: ids of elements created or updated while
// processing the work. A separate key (not a field of the work hash) so that writing
// it can never recreate an orphaned work hash. All operations are single-key (cluster safe).
// work_touched:${workId} => Redis key of the set holding the ids touched by a work.
const workTouchedKey = (workId: string) => `work_touched:${workId}`;

// Cap checks, adds and TTL refresh in one atomic round-trip on a single key (cluster safe).
// KEYS[1] touched set, ARGV[1] cap, ARGV[2] ttl, ARGV[3] reserved id or '', ARGV[4..] element ids.
// Returns the number of ids refused by the cap; an id already in the set is never refused.
// The last slot under the cap is left to the reserved id while it is not in the set.
const WORK_TOUCHED_ADD_SCRIPT = `
  local refused = 0
  for i = 4, #ARGV do
    local limit = tonumber(ARGV[1])
    if ARGV[3] ~= '' and ARGV[i] ~= ARGV[3] and redis.call('SISMEMBER', KEYS[1], ARGV[3]) == 0 then limit = limit - 1 end
    if redis.call('SCARD', KEYS[1]) < limit then
      redis.call('SADD', KEYS[1], ARGV[i])
    elseif redis.call('SISMEMBER', KEYS[1], ARGV[i]) == 0 then
      refused = refused + 1
    end
  end
  redis.call('EXPIRE', KEYS[1], ARGV[2])
  return refused`;

/**
 * Record element ids as touched by a work. The cap checks, the adds and the TTL refresh run
 * atomically in one Lua script, so the cap is exact even under concurrent writers.
 * @param opts.cap maximum number of ids kept per work, beyond it new ids are dropped
 * @param opts.reservedId id that the other ids can never crowd out: they stop one slot under the cap
 * @returns false when at least one id was refused by the cap
 */
export const redisAddWorkTouchedElements = async (
  workId: string,
  elementIds: string[],
  opts: { cap?: number; reservedId?: string } = {},
): Promise<boolean> => {
  if (elementIds.length === 0) {
    return true;
  }
  const { cap = WORK_TOUCHED_CAP, reservedId = '' } = opts;
  const refused = await getClientBase().eval(WORK_TOUCHED_ADD_SCRIPT, 1, workTouchedKey(workId), cap, WORK_TOUCHED_TTL, reservedId, ...elementIds);
  return refused === 0;
};

/**
 * Read the ids touched by a work.
 */
export const redisGetWorkTouchedElements = async (workId: string) => {
  const touched = await getClientBase().smembers(workTouchedKey(workId));
  return { touched_ids: touched };
};

/**
 * Delete the touched ids of the given works.
 */
export const redisDeleteWorkTouchedElements = async (workIds: Array<string>) => {
  await Promise.all(workIds.map((id) => getClientBase().del(workTouchedKey(id))));
};

/**
 * Delete the work hashes together with their touched elements sets.
 */
export const redisDeleteWorks = async (internalIds: Array<string>) => {
  await redisDeleteWorkTouchedElements(internalIds);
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
export const redisUpdateWorkFigures = async (workId: string) => {
  const timestamp = now();
  const clientBase = getClientBase();
  if (workId.includes('_')) { // Handle a connector status.
    const [, connectorId] = workId.split('_');
    await clientBase.set(`work:${connectorId}`, workId);
  }
  await redisTx(clientBase, async (tx) => {
    await updateObjectCounterRaw(tx, workId, 'import_processed_number', 1);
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

/**
 * Initialize the work hash. The event type, the investigation id and the internal id of the enriched entity
 * are only stored when given: they tell whether and how the touched elements of the work are tracked.
 */
export const redisInitializeWork = async (
  workId: string,
  isMultiPartWork: boolean,
  formSubmission?: FormSubmissionBinding,
  eventType?: string,
  investigationId?: string,
  enrichedEntityId?: string,
) => {
  await redisTx(getClientBase(), async (tx) => {
    await updateObjectRaw(tx, workId, {
      is_initialized: true,
      is_multipart: isMultiPartWork,
      ...(formSubmission ? {
        form_applicant_id: formSubmission.applicant_id,
        form_id: formSubmission.form_id,
        form_draft_id: formSubmission.draft_id ?? '',
      } : {}),
      ...(eventType ? { event_type: eventType } : {}),
      ...(investigationId ? { investigation_id: investigationId } : {}),
      ...(enrichedEntityId ? { enriched_entity_id: enrichedEntityId } : {}),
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
// One-time callback tokens (XTM One flow playbook step): SET NX lets exactly one
// call use a token; the key lives as long as the token could still be valid.
const xtmOneFlowCallbackKey = (tokenId: string) => `xtm_one_flow_callback_used:${tokenId}`;
export const redisClaimXtmOneFlowCallback = async (tokenId: string, ttlSeconds: number): Promise<boolean> => {
  const result = await getClientBase().set(xtmOneFlowCallbackKey(tokenId), '1', 'EX', Math.max(1, Math.ceil(ttlSeconds)), 'NX');
  return result === 'OK';
};
// Flow runs a playbook step waits for, by token id: what the step resumes with
// when the callback carries no bundle or never comes, and a schedule of when
// to ask XTM One about each run.
const XTM_ONE_FLOW_PENDING_SCHEDULE = 'xtm_one_flow_pending_schedule';
const xtmOneFlowPendingKey = (tokenId: string) => `xtm_one_flow_pending:${tokenId}`;
export const redisSetXtmOneFlowPending = async (tokenId: string, data: object, ttlSeconds: number, nextCheck: number) => {
  await getClientBase().set(xtmOneFlowPendingKey(tokenId), JSON.stringify(data), 'EX', Math.max(1, Math.ceil(ttlSeconds)));
  await getClientBase().zadd(XTM_ONE_FLOW_PENDING_SCHEDULE, nextCheck, tokenId);
};
export const redisGetXtmOneFlowPending = async <T>(tokenId: string): Promise<T | null> => {
  const data = await getClientBase().get(xtmOneFlowPendingKey(tokenId));
  return data ? JSON.parse(data) as T : null;
};
export const redisDueXtmOneFlowPending = async (now: number, limit: number): Promise<string[]> => {
  return getClientBase().zrangebyscore(XTM_ONE_FLOW_PENDING_SCHEDULE, '-inf', now, 'LIMIT', 0, limit);
};
export const redisRescheduleXtmOneFlowPending = async (tokenId: string, nextCheck: number) => {
  await getClientBase().zadd(XTM_ONE_FLOW_PENDING_SCHEDULE, nextCheck, tokenId);
};
export const redisDeleteXtmOneFlowPending = async (tokenId: string) => {
  await getClientBase().zrem(XTM_ONE_FLOW_PENDING_SCHEDULE, tokenId);
  await getClientBase().del(xtmOneFlowPendingKey(tokenId));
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
const CLUSTER_LIST_KEY = 'platform_cluster';
const CLUSTER_NODE_EXPIRE = 2 * 60; // 2 minutes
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
// With `unlessStep`, nothing is written once the execution has that step: a
// waiting step never overwrites the step's end recorded before it.
export const redisPlaybookUpdate = async (envelop: ExecutionEnvelop, unlessStep?: `step_${string}`) => {
  const clientBase = getClientBase();
  const id = `playbook_execution_${envelop.playbook_execution_id}`;
  const follow = await clientBase.get(id);
  const objectFollow = follow ? JSON.parse(follow) : {};
  if (unlessStep && objectFollow[unlessStep]) {
    return;
  }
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

// region - password change throttling

// Only a positive integer is usable: 0 attempts would refuse every change, and a 0 second window never throttles
export const readPasswordChangeLimit = (key: string, value: unknown, defaultValue: number): number => {
  if (value === undefined || value === null) {
    return defaultValue;
  }
  const limit = Number(value);
  if (!Number.isInteger(limit) || limit < 1) {
    logApp.warn('[PASSWORD_HISTORY] Ignoring an invalid password change limit, using the default', { key, value, default: defaultValue });
    return defaultValue;
  }
  return limit;
};

const PASSWORD_CHANGE_MAX_ATTEMPTS = readPasswordChangeLimit('app:password_change:max_attempts', conf.get('app:password_change:max_attempts'), 5);
const PASSWORD_CHANGE_WINDOW_SECONDS = readPasswordChangeLimit('app:password_change:window_seconds', conf.get('app:password_change:window_seconds'), 900);

// Counts one password change attempt on this account by this submitter and tells whether it is still within
// the limit. One counter per submitter: whoever uses up their attempts on an account never blocks the others,
// such as an administrator resetting the password of a compromised account.
// The window starts with the first attempt and a success never resets it.
export const redisConsumePasswordChangeAttempt = async (targetUserId: string, submitterId: string): Promise<boolean> => {
  const keyName = `password_change_attempts_${targetUserId}_${submitterId}`;
  const attempts = await getClientBase().incr(keyName);
  // Also set when a previous expire was lost, so the counter can never stay forever
  if (attempts === 1 || await getClientBase().ttl(keyName) < 0) {
    await getClientBase().expire(keyName, PASSWORD_CHANGE_WINDOW_SECONDS);
  }
  return attempts <= PASSWORD_CHANGE_MAX_ATTEMPTS;
};

// endregion - password change throttling

// region - local authentication lockout
// The keys of an email share a hash tag, so that the lockout scripts can run on a Redis cluster.
// The failures are a hash: their count, and the id of their window (the token of the attempt that started it),
// so that releasing an attempt never decrements the failures of a later window
export const localAuthLockoutKeys = (emailHash: string) => ({
  failures: `local_auth_lockout:{${emailHash}}:attempts`,
  lock: `local_auth_lockout:{${emailHash}}:lock`,
  // Set when the administrators get the email of a lock: no other email for this account until it expires
  emailed: `local_auth_lockout:{${emailHash}}:emailed`,
});

export type LocalAuthLockType = 'temporary' | 'permanent';
export type LocalAuthLockoutTimings = { maxAttempts: number; windowMs: number; finalLockMs: number; finalAction: LocalAuthLockType };

// Records an attempt as a failure before its password is checked, in one atomic step with the lock check,
// so that concurrent attempts never check more passwords than the max attempts. An accepted attempt clears or releases it.
// - The failure window starts on the first failure and is never extended. A window of 0 removes its time limit:
//   the failures are kept until an accepted login, the end of a temporary lock, or an administrator resets them.
// - Below the max attempts, a failure is only counted: no lock.
// - At the max attempts, the final action locks the email for finalLockMs, or until it is cleared when finalLockMs is 0.
//   The lock holds the final action, so that a permanent lock is reported the same way for an existing account and an unknown email,
//   and the token of the attempt that set it, so that releasing another attempt never lifts it.
//   The failures expire with a temporary lock, with or without a window, so that the count starts over once the lock is lifted.
// Returns [allowed, remainingMs, lockType, isFinal, windowId]:
// - [0, remaining, type, 0, '']: the email is locked (remaining is -1 without expiry), the attempt is neither checked nor counted
// - [1, 0, type, 0, window]: the attempt is counted in this window, below the max attempts, its password can be checked
// - [1, finalLockMs, type, 1, window]: the attempt reaches the max attempts and locks the email, its password can still be checked
const LOCAL_AUTH_LOCKOUT_ATTEMPT_SCRIPT = `
local lockRemaining = redis.call('PTTL', KEYS[2])
if lockRemaining > 0 or lockRemaining == -1 then
  local lock = redis.call('GET', KEYS[2])
  return {0, lockRemaining, string.match(lock, '^[^:]+'), 0, ''}
end
redis.call('HSETNX', KEYS[1], 'window', ARGV[5])
local failures = redis.call('HINCRBY', KEYS[1], 'count', 1)
if failures == 1 and tonumber(ARGV[1]) > 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local window = redis.call('HGET', KEYS[1], 'window')
if failures >= tonumber(ARGV[2]) then
  local lock = ARGV[4] .. ':' .. ARGV[5]
  if tonumber(ARGV[3]) > 0 then
    redis.call('SET', KEYS[2], lock, 'PX', ARGV[3])
    redis.call('PEXPIRE', KEYS[1], ARGV[3])
  else
    redis.call('SET', KEYS[2], lock)
  end
  return {1, tonumber(ARGV[3]), ARGV[4], 1, window}
end
return {1, 0, ARGV[4], 0, window}
`;

export const redisRecordLocalAuthAttempt = async (emailHash: string, timings: LocalAuthLockoutTimings, attemptToken: string) => {
  const keys = localAuthLockoutKeys(emailHash);
  const [allowed, remainingMs, lockType, isFinal, windowId] = await getClientBase().eval(
    LOCAL_AUTH_LOCKOUT_ATTEMPT_SCRIPT,
    2,
    keys.failures,
    keys.lock,
    timings.windowMs,
    timings.maxAttempts,
    timings.finalLockMs,
    timings.finalAction,
    attemptToken,
  ) as [number, number, LocalAuthLockType, number, string];
  return { allowed: Number(allowed) === 1, remainingMs: Number(remainingMs), lockType, isFinal: Number(isFinal) === 1, windowId };
};

// Undoes an attempt whose password was right: the attempt is not a failure, but the other failures are kept,
// so that for a user with MFA only a valid MFA code resets them.
// - The count is decremented only in the window of the attempt: once it expired or was cleared,
//   the attempt is no longer counted, and the failures of the new window are kept.
// - The lock is lifted only when this attempt set it: a concurrent failure that reached the max attempts keeps its lock
const LOCAL_AUTH_LOCKOUT_RELEASE_SCRIPT = `
if redis.call('HGET', KEYS[1], 'window') == ARGV[2] and tonumber(redis.call('HGET', KEYS[1], 'count') or '0') > 0 then
  redis.call('HINCRBY', KEYS[1], 'count', -1)
end
local lock = redis.call('GET', KEYS[2])
if lock and string.match(lock, ':(.*)$') == ARGV[1] then
  redis.call('DEL', KEYS[2])
end
return 1
`;

export const redisReleaseLocalAuthAttempt = async (emailHash: string, attempt: { attemptToken: string; windowId: string }) => {
  const keys = localAuthLockoutKeys(emailHash);
  await getClientBase().eval(LOCAL_AUTH_LOCKOUT_RELEASE_SCRIPT, 2, keys.failures, keys.lock, attempt.attemptToken, attempt.windowId);
};

// Whether the lock is still the one this attempt set: an accepted login or an administrator deletes it,
// and a later attempt can set another one once it is lifted
export const redisHoldsLocalAuthLock = async (emailHash: string, attemptToken: string) => {
  const lock = await getClientBase().get(localAuthLockoutKeys(emailHash).lock);
  return !!lock && lock.endsWith(`:${attemptToken}`);
};

export const redisClearLocalAuthLockout = async (emailHash: string) => {
  const keys = localAuthLockoutKeys(emailHash);
  await getClientBase().del(keys.failures, keys.lock, keys.emailed);
};

// Claims the email of a lock for this account, once for all the nodes: false while an email of a previous lock
// is more recent than the cooldown. A login accepted or an account set back to Active ends the cooldown (redisClearLocalAuthLockout)
export const redisClaimLocalAuthLockEmail = async (emailHash: string, cooldownMs: number) => {
  const result = await getClientBase().set(localAuthLockoutKeys(emailHash).emailed, '1', 'PX', cooldownMs, 'NX');
  return result === 'OK';
};
// endregion - local authentication lockout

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
 * Get all gauges whose name starts with the given prefix, as a map suffix -> count.
 * Used by per-dimension counters stored as `<prefix><dimension>` fields of the telemetry hash.
 * @param prefix
 */
export const redisGetTelemetryByPrefix = async (prefix: string): Promise<Record<string, number>> => {
  const all = await getClientBase().hgetall(TELEMETRY_EVENT_KEY);
  const result: Record<string, number> = {};
  Object.entries(all ?? {}).forEach(([field, value]) => {
    const count = +value;
    if (field.startsWith(prefix) && !Number.isNaN(count)) {
      result[field.slice(prefix.length)] = count;
    }
  });
  return result;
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
// Refreshed on every push: an execution still in flight when its feed is deleted can log after the
// cleanup and recreate the list, so the key must never live forever.
export const INGESTION_LOG_TTL = 30 * 24 * 60 * 60; // 30 days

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
      tx.expire(key, INGESTION_LOG_TTL);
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

// region change of type pending event
// The stream event of a change of type (opencti#3571), kept from the write of the entity until the event is published: a
// run that stops in between publishes it when resumed. The TTL is a safety net for an entity deleted before any resume.
const CHANGE_TYPE_PENDING_EVENT_TTL = 7 * 24 * 60 * 60; // 7 days
const changeTypePendingEventKey = (entityId: string) => `change_type_pending_event_${entityId}`;

export const redisSetChangeTypePendingEvent = async (entityId: string, event: object) => {
  await getClientBase().set(changeTypePendingEventKey(entityId), JSON.stringify(event), 'EX', CHANGE_TYPE_PENDING_EVENT_TTL);
};

export const redisGetChangeTypePendingEvent = async (entityId: string): Promise<unknown | null> => {
  const raw = await getClientBase().get(changeTypePendingEventKey(entityId));
  return raw ? JSON.parse(raw) : null;
};

export const redisDeleteChangeTypePendingEvent = async (entityId: string) => {
  await getClientBase().del(changeTypePendingEventKey(entityId));
};

// The rules a change of type applies once the entity is unlocked, queued while the relations are converted: a run that
// stops before they are all applied applies the rest when resumed. Same TTL as the pending event.
const changeTypePendingRulesKey = (entityId: string) => `change_type_pending_rules_${entityId}`;

export const redisPushChangeTypePendingRules = async (entityId: string, application: { ids: string[]; ruleIds: string[] }) => {
  const key = changeTypePendingRulesKey(entityId);
  await getClientBase().rpush(key, JSON.stringify(application));
  await getClientBase().expire(key, CHANGE_TYPE_PENDING_EVENT_TTL);
};

// The oldest application still to run, left in the queue until it has run
export const redisPeekChangeTypePendingRules = async (entityId: string): Promise<{ ids: string[]; ruleIds: string[] } | null> => {
  const raw = await getClientBase().lindex(changeTypePendingRulesKey(entityId), 0);
  return raw ? JSON.parse(raw) : null;
};

export const redisShiftChangeTypePendingRules = async (entityId: string) => {
  await getClientBase().lpop(changeTypePendingRulesKey(entityId));
};
// endregion - change of type pending event

// region label merge pending event
// The stream event of a label merge, kept from the write of the kept label until the event is published, for the same
// reason as a change of type: the merged labels are deleted in between, a resumed run can't build the event again.
const LABEL_MERGE_PENDING_EVENT_TTL = 7 * 24 * 60 * 60; // 7 days
const labelMergePendingEventKey = (targetId: string) => `label_merge_pending_event_${targetId}`;

export const redisSetLabelMergePendingEvent = async (targetId: string, event: object) => {
  await getClientBase().set(labelMergePendingEventKey(targetId), JSON.stringify(event), 'EX', LABEL_MERGE_PENDING_EVENT_TTL);
};

export const redisGetLabelMergePendingEvent = async (targetId: string): Promise<unknown | null> => {
  const raw = await getClientBase().get(labelMergePendingEventKey(targetId));
  return raw ? JSON.parse(raw) : null;
};

export const redisDeleteLabelMergePendingEvent = async (targetId: string) => {
  await getClientBase().del(labelMergePendingEventKey(targetId));
};
// endregion - label merge pending event

// region config preset import session
// The wizard state of an administrator, one JSON document per user. Not an indexed entity, for the same reason as the user merge journal.
export const CONFIG_PRESET_IMPORT_SESSION_TTL = 30 * 24 * 60 * 60; // 30 days, renewed on every write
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

// region - ingestion deduplication
// dedup:${standardId}:${userId} => hash of the last content this user imported for the entity, and the entity's updated_at right after, each key with its own TTL
const ingestionDeduplicationKey = (standardId: string, userId: string) => `dedup:${standardId}:${userId}`;

export interface IngestionRecord {
  hash: string;
  updatedAt: number;
}

export const redisGetIngestionRecord = async (standardId: string, userId: string): Promise<IngestionRecord | null> => {
  const record = await getClientBase().get(ingestionDeduplicationKey(standardId, userId));
  return record ? JSON.parse(record) : null;
};

export const redisSetIngestionRecord = async (standardId: string, userId: string, record: IngestionRecord, ttl: number) => {
  await getClientBase().set(ingestionDeduplicationKey(standardId, userId), JSON.stringify(record), 'EX', ttl);
};

export const redisDeleteIngestionRecord = async (standardId: string, userId: string) => {
  await getClientBase().del(ingestionDeduplicationKey(standardId, userId));
};
// endregion - ingestion deduplication

// region - sequence
// sequence:${name} => integer counter that only goes up, one per name.
// Each function runs one Lua script on this single key: atomic and cluster safe. A script checks
// before writing, as Redis does not roll back a failed script.
// Values are unique but may have gaps: ioredis can send a script again after a reconnection.
// Uniqueness only holds while Redis keeps its writes: an older snapshot or a lagging replica can give
// values again. Callers must raise the counter to their highest stored value at startup and deal with
// duplicates. Redis must not evict these keys (noeviction).
// Arguments are validated in TypeScript: the scripts only check the stored value and the limit.
export const SEQUENCE_RESERVE_MAX = 100000;
// Highest value given: the limit of the Elasticsearch integer type, where callers store the values.
export const SEQUENCE_MAX = 2147483647;
const sequenceKey = (name: string) => `sequence:${name}`;

// safe(v): v is a non negative safe integer. current(): the counter, nil when the key is missing,
// WRONGTYPE when the key is not a string. room(value, n): refuses to go past SEQUENCE_MAX.
const SEQUENCE_LUA_HELPERS = `
  local MAX_SAFE = 9007199254740991
  local function safe(v)
    return v and string.match(v, '^%d+$') and (v == '0' or string.sub(v, 1, 1) ~= '0') and tonumber(v) <= MAX_SAFE
  end
  local function current()
    local v = redis.call('GET', KEYS[1])
    if not v then return nil end
    if not safe(v) then error({ err = 'ERR sequence value is not a non negative safe integer' }) end
    return tonumber(v)
  end
  local function room(value, n)
    if value + n > ${SEQUENCE_MAX} then error({ err = 'ERR sequence overflow' }) end
  end`;

// KEYS[1] counter. Returns the incremented value, false when the key is missing.
const SEQUENCE_NEXT_SCRIPT = `${SEQUENCE_LUA_HELPERS}
  local value = current()
  if value == nil then return false end
  room(value, 1)
  return redis.call('INCR', KEYS[1])`;

// KEYS[1] counter, ARGV[1] floor. Seeds a missing key at the floor, then returns the incremented value.
const SEQUENCE_NEXT_OR_SEED_SCRIPT = `${SEQUENCE_LUA_HELPERS}
  local floor = tonumber(ARGV[1])
  local value = current()
  room(value or floor, 1)
  if value == nil then redis.call('SET', KEYS[1], floor) end
  return redis.call('INCR', KEYS[1])`;

// KEYS[1] counter, ARGV[1] count. Returns the last value of the block, false when the key is missing.
const SEQUENCE_RESERVE_SCRIPT = `${SEQUENCE_LUA_HELPERS}
  local count = tonumber(ARGV[1])
  local value = current()
  if value == nil then return false end
  room(value, count)
  return redis.call('INCRBY', KEYS[1], count)`;

// KEYS[1] counter, ARGV[1] floor. Sets the counter to max(counter, floor), creating it when missing.
const SEQUENCE_RAISE_TO_SCRIPT = `${SEQUENCE_LUA_HELPERS}
  local floor = tonumber(ARGV[1])
  local value = current()
  if value ~= nil and value >= floor then return value end
  redis.call('SET', KEYS[1], floor)
  return floor`;

// No spaces, ':', '{', '}' or '*': one name gives one key, and a name never chooses the cluster slot.
const SEQUENCE_NAME_REGEX = /^[A-Za-z0-9_.-]{1,64}$/;
const assertSequenceName = (name: string) => {
  if (typeof name !== 'string' || !SEQUENCE_NAME_REGEX.test(name)) {
    throw UnsupportedError('Sequence name must be 1 to 64 letters, digits, "_", "." or "-"');
  }
};

const assertSequenceInteger = (value: number, field: string) => {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw UnsupportedError('Sequence value must be a non negative safe integer', { field, value });
  }
};

// Lua false and nil both come back as null: null only means the key is missing.
const evalSequenceScript = async (client: RedisConnection, script: string, name: string, arg?: number): Promise<number | null> => {
  const args = arg === undefined ? [] : [arg];
  const result = await client.eval(script, 1, sequenceKey(name), ...args);
  return result === null || result === undefined ? null : Number(result);
};

// A script that must return a value (nextOrSeed, raiseTo) and returns null breaks the contract above.
const requireSequenceValue = (value: number | null, name: string): number => {
  if (value === null) {
    throw DatabaseError('Redis sequence script returned no value', { name });
  }
  return value;
};

// Every sequence function takes an optional client, the base client by default (tests use several connections).
// Redis and ioredis errors (connection, WRONGTYPE, script errors) are propagated as-is, without wrapping,
// like the other helpers of this file.

/**
 * Increment the counter, only if it exists. Values are unique, gaps are possible (see above).
 * Call it first: compute the floor for redisSequenceNextOrSeed (an aggregation on the stored data) only when it returns null.
 * @returns the new value, or null when the counter does not exist (never created, or evicted or flushed by Redis):
 * the caller must then seed it (redisSequenceNextOrSeed, or redisSequenceRaiseTo and retry)
 */
export const redisSequenceNext = async (name: string, client = getClientBase()): Promise<number | null> => {
  assertSequenceName(name);
  return evalSequenceScript(client, SEQUENCE_NEXT_SCRIPT, name);
};

/**
 * Increment the counter, first seeding it at floor when it does not exist (no margin). Values are unique, gaps are possible.
 * Call redisSequenceNext first and compute the floor only when it returns null, to avoid an aggregation on every call.
 * @param floor the highest value already used, so a new counter returns floor + 1. It must come from trusted server
 * data (the highest stored value, read from Elasticsearch), never from user input: a floor at or above SEQUENCE_MAX is
 * refused when the counter does not exist, and the counter is not created.
 * @returns the new value, at most SEQUENCE_MAX
 */
export const redisSequenceNextOrSeed = async (name: string, floor: number, client = getClientBase()): Promise<number> => {
  assertSequenceName(name);
  assertSequenceInteger(floor, 'floor');
  return requireSequenceValue(await evalSequenceScript(client, SEQUENCE_NEXT_OR_SEED_SCRIPT, name, floor), name);
};

/**
 * Reserve a block of count consecutive values in one increment, only if the counter exists. Blocks never overlap, gaps are possible.
 * @param count an integer between 1 and SEQUENCE_RESERVE_MAX
 * @returns the first and last values of the block (both included), or null when the counter does not exist (never created,
 * or evicted or flushed by Redis): the caller must then raise it with redisSequenceRaiseTo and retry
 */
export const redisSequenceReserve = async (name: string, count: number, client = getClientBase()): Promise<{ first: number; last: number } | null> => {
  assertSequenceName(name);
  if (!Number.isSafeInteger(count) || count < 1 || count > SEQUENCE_RESERVE_MAX) {
    throw UnsupportedError('Sequence reserve count must be an integer between 1 and the maximum', { count, max: SEQUENCE_RESERVE_MAX });
  }
  const last = await evalSequenceScript(client, SEQUENCE_RESERVE_SCRIPT, name, count);
  return last === null ? null : { first: last - count + 1, last };
};

/**
 * Raise the counter to floor, creating it when it does not exist. Never lowers it.
 * @param floor must come from trusted server data (the highest stored value, read from Elasticsearch), never from
 * user input: a huge floor would block the counter near the top of the safe integer range. There is no upper bound in code.
 * @returns the resulting value, max(counter, floor)
 */
export const redisSequenceRaiseTo = async (name: string, floor: number, client = getClientBase()): Promise<number> => {
  assertSequenceName(name);
  assertSequenceInteger(floor, 'floor');
  return requireSequenceValue(await evalSequenceScript(client, SEQUENCE_RAISE_TO_SCRIPT, name, floor), name);
};
// endregion - sequence
