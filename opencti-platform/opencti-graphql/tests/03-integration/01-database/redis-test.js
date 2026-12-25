import { describe, expect, it } from 'vitest';
import { v4 as uuid } from 'uuid';
import { head } from 'ramda';
import {
  delEditContext,
  deleteAllPlaybookExecutions,
  deletePlaybookSkippedEvents,
  delUserContext,
  fetchEditContext,
  getClientBase,
  getLastPlaybookExecutions,
  getPlaybookSkippedEvents,
  getRedisVersion,
  INGESTION_LOG_TTL,
  isSessionStored,
  killSession,
  lockResource,
  PLAYBOOK_EXECUTIONS_MAX_LENGTH,
  PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH,
  PLAYBOOK_SKIPPED_EVENTS_TTL,
  CACHE_RESET_TOPIC,
  createRedisClient,
  initializeRedisClients,
  publishCacheResetEvent,
  pubSubSubscription,
  redisAddIngestionHistory,
  redisClearTelemetry,
  redisDeleteIngestionLogHistory,
  redisGetForgotPasswordOtp,
  redisGetIngestionHistory,
  redisGetIngestionLogHistory,
  redisGetTelemetry,
  redisDeleteXtmAgentResponse,
  redisGetXtmAgentResponse,
  redisInit,
  redisPushIngestionLog,
  redisPlaybookUpdate,
  redisPushPlaybookSkippedEvents,
  redisSetForgotPasswordOtp,
  setSession,
  redisSetTelemetryAdd,
  redisSetXtmAgentResponse,
  setEditContext,
  shutdownRedisClients,
} from '../../../src/database/redis';
import conf, { REDIS_PREFIX } from '../../../src/config/conf';
import { OPENCTI_ADMIN_UUID } from '../../../src/schema/general';
import { awaitUntilCondition } from '../../utils/testQueryHelper';

const ingestionHistoryKey = (feedId) => `ingestion-${feedId}-history`;
const ingestionLogKey = (feedId) => `ingestion-log-${feedId}-history`;

describe('Redis basic and utils', () => {
  it('should redis in correct version', async () => {
    // Just wait one second to let redis client initialize
    const redisVersion = await getRedisVersion();
    expect(redisVersion).toMatch(/^7|8\./g);
  });

  it('should initializeRedisClients initializes without error', async () => {
    await expect(redisInit()).resolves.not.toThrow();
  });

  it('should redis telemetry add, get and clean work', async () => {
    await redisClearTelemetry();
    expect(await redisGetTelemetry('notExistingGaugeInRedis'), 'Calling telemetry data before redis has numbers should not crash').toBe(0);

    await redisSetTelemetryAdd('fakeGaugeforUnitTest', 3);
    expect(await redisGetTelemetry('fakeGaugeforUnitTest')).toBe(3);

    await redisSetTelemetryAdd('fakeGaugeforUnitTest', 2);
    expect(await redisGetTelemetry('fakeGaugeforUnitTest')).toBe(5);

    await redisClearTelemetry();
    expect(await redisGetTelemetry('fakeGaugeforUnitTest')).toBe(0);
  });

  it('should store and overwrite forgot_password_otp)', async () => {
    const id = uuid();
    const email = 'user@test.com';
    const firstOtp = 'first-otp';
    const secondOtp = 'second-otp';

    await redisSetForgotPasswordOtp(id, { hashedOtp: firstOtp, email });
    const storedFirst = await redisGetForgotPasswordOtp(id);
    expect(storedFirst.hashedOtp).toBe(firstOtp);

    await redisSetForgotPasswordOtp(id, { hashedOtp: secondOtp, email });
    const storedSecond = await redisGetForgotPasswordOtp(id);
    expect(storedSecond.hashedOtp).toBe(secondOtp);
  });

  it('should expire forgot_password_otp after TTL', async () => {
    const id = uuid();
    const email = 'user@test.com';
    const otp = 'otp-with-ttl';
    const testTTL = 2;

    await redisSetForgotPasswordOtp(id, { hashedOtp: otp, email }, testTTL);
    const stored = await redisGetForgotPasswordOtp(id);
    expect(stored.hashedOtp).toBe(otp);

    await new Promise((resolve) => {
      setTimeout(() => resolve(), (testTTL + 1) * 1000);
    });
    const expired = await redisGetForgotPasswordOtp(id);
    expect(expired).toBeNull();
  });
});

describe('Redis sessions', () => {
  it('should tell only one of concurrent kills that it deleted the session', async () => {
    const sessionKey = `sess:${uuid()}`;
    await setSession(sessionKey, { user: { id: 'user-id' } }, 60);

    const kills = await Promise.all([killSession(sessionKey), killSession(sessionKey), killSession(sessionKey)]);

    expect(kills.filter((kill) => kill.deleted)).toHaveLength(1);
    expect(await killSession(sessionKey)).toMatchObject({ sessionId: sessionKey, deleted: false });
  });

  it('should tell whether a session is still stored', async () => {
    const sessionKey = `sess:${uuid()}`;
    await setSession(sessionKey, { user: { id: 'user-id' } }, 60);
    expect(await isSessionStored(sessionKey)).toBe(true);

    await killSession(sessionKey);
    expect(await isSessionStored(sessionKey)).toBe(false);
  });
});

describe('Redis should lock', () => {
  it('should redis lock mono', async () => {
    const lock = await lockResource(['id1', 'id2']);
    const lock2Promise = lockResource(['id3', 'id2']);
    setTimeout(() => lock.unlock(), 3000);
    const lock2 = await lock2Promise;
    await lock2.unlock();
  });
});

describe('Redis context management', () => {
  const contextInstanceId = uuid();
  const user = { id: OPENCTI_ADMIN_UUID, email: 'test@opencti.io' };
  const input = { field: 'test', data: 'random' };

  it('should set context for a user', async () => {
    await setEditContext(user, contextInstanceId, input);
    const initialContext = await fetchEditContext(contextInstanceId);
    expect(input.data).toEqual(head(initialContext).data);
    await delEditContext(user, contextInstanceId);
    const getContext = await fetchEditContext(contextInstanceId);
    expect(getContext).toEqual([]);
  });

  it('should clear context user', async () => {
    const secondContextId = uuid();
    await setEditContext(user, contextInstanceId, input);
    await setEditContext(user, secondContextId, input);
    let getContext = await fetchEditContext(contextInstanceId);
    expect(input.data).toEqual(head(getContext).data);
    getContext = await fetchEditContext(secondContextId);
    expect(input.data).toEqual(head(getContext).data);
    await delUserContext(user);
    getContext = await fetchEditContext(contextInstanceId);
    expect(getContext).toEqual([]);
    getContext = await fetchEditContext(secondContextId);
    expect(getContext).toEqual([]);
  });
});

describe('Redis playbook executions tests', () => {
  const PLAYBOOK_ID = 'c8fbdb3a-ec02-404d-8517-af553323ec4e';
  const dummyBundle = { id: 'd61892ff-4d78-4e60-ab7d-4238def85767', spec_version: '2.1', type: 'bundle', objects: [] };
  it('should save playbook executions and get saved keys', async () => {
    const PLAYBOOK_EXECUTION_ID = '5b977923-9005-49f7-8765-6bfed282dd1d';
    const envelop = {
      playbook_execution_id: PLAYBOOK_EXECUTION_ID,
      playbook_id: PLAYBOOK_ID,
      last_execution_step: 'a12f34fa-fc80-4c09-be47-3502bdd071d3',
      ['step_59df0ada-9339-4875-98a1-34a8c090f2ff']: { message: 'Create observables successfully executed in a few seconds',
        status: 'success', in_timestamp: '2026-03-04T17:10:39.099Z', out_timestamp: '2026-03-04T17:10:39.099Z', duration: 0,
        bundle: dummyBundle },
    };
    await redisPlaybookUpdate(envelop);
    const executions = await getLastPlaybookExecutions(PLAYBOOK_ID);
    expect(executions.length).toEqual(1);
    expect(executions[0].id).toEqual(PLAYBOOK_EXECUTION_ID);
    expect(executions[0].playbook_id).toEqual(PLAYBOOK_ID);
  });
  it('should save no more than PLAYBOOK_EXECUTIONS_MAX_LENGTH playbook executions and get saved keys', async () => {
    // try to save more than PLAYBOOK_EXECUTIONS_MAX_LENGTH
    for (let i = 0; i < (PLAYBOOK_EXECUTIONS_MAX_LENGTH + 1); i++) {
      const last_execution_step = uuid();
      const PLAYBOOK_EXECUTION_ID = uuid();
      const envelop = {
        playbook_execution_id: PLAYBOOK_EXECUTION_ID,
        playbook_id: PLAYBOOK_ID,
        last_execution_step: last_execution_step,
        [`step_${last_execution_step}`]: { message: 'dummy step', status: 'success', bundle: dummyBundle,
          in_timestamp: '2026-03-04T17:10:39.099Z', out_timestamp: '2026-03-04T17:10:39.099Z', duration: 0 },
      };
      await redisPlaybookUpdate(envelop);
    }
    const executions = await getLastPlaybookExecutions(PLAYBOOK_ID);
    expect(executions.length).toEqual(PLAYBOOK_EXECUTIONS_MAX_LENGTH);
  });
  it('should delete playbook executions', async () => {
    await deleteAllPlaybookExecutions(PLAYBOOK_ID);
    const executions = await getLastPlaybookExecutions(PLAYBOOK_ID);
    expect(executions.length).toEqual(0);
  });
});

describe('Redis playbook skipped events tests (opencti #21045)', () => {
  const PLAYBOOK_ID = '0b6f3b1e-5d0a-4c55-9a83-6a0d1c7e2f41';
  // Recent dates: rows older than PLAYBOOK_SKIPPED_EVENTS_TTL are dropped at read
  const BASE_TIME = Date.now() - 60 * 1000;
  const skippedEvent = (index) => ({
    event_id: `${BASE_TIME + index}-0`,
    event_date: new Date(BASE_TIME + index).toISOString(),
    event_type: 'update',
    entity_id: `report--${uuid()}`,
    entity_type: 'Report',
    entity_name: `report ${index}`,
    reason: 'filter_mismatch',
    filter_key: 'objectMarking',
    filter_operator: 'not_has_changed',
  });
  it('should do nothing on an empty batch', async () => {
    await redisPushPlaybookSkippedEvents(PLAYBOOK_ID, []);
    const events = await getPlaybookSkippedEvents(PLAYBOOK_ID);
    expect(events.length).toEqual(0);
  });
  it('should save skipped events newest first, with a ttl', async () => {
    await redisPushPlaybookSkippedEvents(PLAYBOOK_ID, [skippedEvent(1), skippedEvent(2)]);
    const events = await getPlaybookSkippedEvents(PLAYBOOK_ID);
    expect(events.length).toEqual(2);
    expect(events[0].entity_name).toEqual('report 2');
    expect(events[1].entity_name).toEqual('report 1');
    expect(events[0].reason).toEqual('filter_mismatch');
    expect(events[0].filter_key).toEqual('objectMarking');
    const ttl = await getClientBase().ttl(`playbook_skipped_events_${PLAYBOOK_ID}`);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(PLAYBOOK_SKIPPED_EVENTS_TTL);
  });
  it('should keep no more than PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH skipped events', async () => {
    const batch = Array.from({ length: PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH + 5 }, (_, i) => skippedEvent(10 + i));
    await redisPushPlaybookSkippedEvents(PLAYBOOK_ID, batch);
    const events = await getPlaybookSkippedEvents(PLAYBOOK_ID);
    expect(events.length).toEqual(PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH);
    expect(events[0].entity_name).toEqual(`report ${10 + PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH + 4}`);
  });
  it('should ignore an unreadable entry', async () => {
    await getClientBase().lpush(`playbook_skipped_events_${PLAYBOOK_ID}`, '{not json');
    const events = await getPlaybookSkippedEvents(PLAYBOOK_ID);
    expect(events.length).toEqual(PLAYBOOK_SKIPPED_EVENTS_MAX_LENGTH - 1);
    expect(events.every((e) => e.event_type === 'update')).toBe(true);
  });
  it('should drop skipped events older than the ttl at read', async () => {
    const later = Date.now() + (PLAYBOOK_SKIPPED_EVENTS_TTL + 60) * 1000;
    const events = await getPlaybookSkippedEvents(PLAYBOOK_ID, later);
    expect(events.length).toEqual(0);
  });
  it('should delete skipped events', async () => {
    await deletePlaybookSkippedEvents(PLAYBOOK_ID);
    const events = await getPlaybookSkippedEvents(PLAYBOOK_ID);
    expect(events.length).toEqual(0);
  });
});

describe('Redis XTM agent response cache', () => {
  it('should return null when no cached response exists', async () => {
    const cached = await redisGetXtmAgentResponse(`missing-key-${uuid()}`);
    expect(cached).toBeNull();
  });

  it('should store and read back a cached agent response with timestamp', async () => {
    const cacheKey = `agent-cache-${uuid()}`;
    await redisSetXtmAgentResponse(cacheKey, '<p>Agent summary</p>', 60);
    const cached = await redisGetXtmAgentResponse(cacheKey);
    expect(cached).not.toBeNull();
    expect(cached.content).toEqual('<p>Agent summary</p>');
    expect(cached.cached_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it('should evict a cached agent response on demand', async () => {
    // Used to drop an approval notice cached by an earlier build: the write guard
    // in the proxy cannot reach an entry Redis already holds.
    const cacheKey = `agent-cache-evict-${uuid()}`;
    await redisSetXtmAgentResponse(cacheKey, 'I need approval before running: opencti_delete_entity.', 60);
    expect(await redisGetXtmAgentResponse(cacheKey)).not.toBeNull();

    await redisDeleteXtmAgentResponse(cacheKey);

    expect(await redisGetXtmAgentResponse(cacheKey)).toBeNull();
  });

  it('should be a no-op when evicting a key that does not exist', async () => {
    await expect(redisDeleteXtmAgentResponse(`agent-cache-absent-${uuid()}`)).resolves.toBeUndefined();
  });

  it('should expire a cached agent response after the TTL elapses', async () => {
    const cacheKey = `agent-cache-ttl-${uuid()}`;
    const ttlSeconds = 1;
    await redisSetXtmAgentResponse(cacheKey, 'short-lived', ttlSeconds);
    const initial = await redisGetXtmAgentResponse(cacheKey);
    expect(initial?.content).toEqual('short-lived');

    // Wait ttl + 1s to absorb Redis scheduling jitter under CI load.
    await new Promise((resolve) => {
      setTimeout(() => resolve(), (ttlSeconds + 1) * 1000);
    });

    const expired = await redisGetXtmAgentResponse(cacheKey);
    expect(expired).toBeNull();
  });

  it('should be a no-op when ttl is zero or negative', async () => {
    const cacheKey = `agent-cache-disabled-${uuid()}`;
    await redisSetXtmAgentResponse(cacheKey, 'should-not-be-stored', 0);
    expect(await redisGetXtmAgentResponse(cacheKey)).toBeNull();

    await redisSetXtmAgentResponse(cacheKey, 'should-not-be-stored', -10);
    expect(await redisGetXtmAgentResponse(cacheKey)).toBeNull();
  });

  it('should return null and not throw when the cached payload is not valid JSON', async () => {
    const cacheKey = `agent-cache-corrupt-${uuid()}`;
    await getClientBase().set(`xtm_agent_cache:${cacheKey}`, 'this is not json', 'EX', 60);
    const cached = await redisGetXtmAgentResponse(cacheKey);
    expect(cached).toBeNull();
  });

  it('should return null when the cached payload is valid JSON but the wrong shape', async () => {
    // Cover the cases a defensive shape check should reject: bare scalars,
    // arrays, objects missing `content`, and objects whose `content` /
    // `cached_at` are not strings. Any of these slipping through would
    // make the consumer emit an SSE `done` event with `content:
    // undefined`, which is exactly what the validation prevents.
    const corruptPayloads = [
      JSON.stringify('a bare string'),
      JSON.stringify(42),
      JSON.stringify(null),
      JSON.stringify(['arr']),
      JSON.stringify({ cached_at: '2026-05-28T00:00:00.000Z' }), // missing content
      JSON.stringify({ content: 'x' }), // missing cached_at
      JSON.stringify({ content: 123, cached_at: '2026-05-28T00:00:00.000Z' }), // non-string content
      JSON.stringify({ content: 'x', cached_at: 123 }), // non-string cached_at
    ];
    for (const payload of corruptPayloads) {
      const cacheKey = `agent-cache-shape-${uuid()}`;
      await getClientBase().set(`xtm_agent_cache:${cacheKey}`, payload, 'EX', 60);
      const cached = await redisGetXtmAgentResponse(cacheKey);
      expect(cached, `payload ${payload} should be rejected`).toBeNull();
    }
  });
});

describe('Redis ingestion history', () => {
  it('should add and read ingestion history', async () => {
    const feedId = `feed-${uuid()}`;
    const log = { timestamp: new Date().toISOString(), status: 'success', messages: ['first-log'] };

    await getClientBase().del(ingestionHistoryKey(feedId));
    await redisAddIngestionHistory(feedId, log);
    const history = await redisGetIngestionHistory(feedId);

    expect(history).toHaveLength(1);
    expect(history[0].status).toBe('success');
    expect(history[0].messages).toEqual(['first-log']);
  });

  it('should deduplicate consecutive identical logs and increment count', async () => {
    const feedId = `feed-${uuid()}`;
    const firstTimestamp = '2026-07-06T10:00:00.000Z';
    const secondTimestamp = '2026-07-06T10:01:00.000Z';

    await getClientBase().del(ingestionHistoryKey(feedId));
    await redisAddIngestionHistory(feedId, {
      timestamp: firstTimestamp,
      status: 'error',
      messages: ['same-error'],
    });
    await redisAddIngestionHistory(feedId, {
      timestamp: secondTimestamp,
      status: 'error',
      messages: ['same-error'],
    });

    const history = await redisGetIngestionHistory(feedId);
    expect(history).toHaveLength(1);
    expect(history[0].count).toBe(2);
    expect(history[0].timestamp).toBe(secondTimestamp);
  });

  it('should push a new entry when status or message changes', async () => {
    const feedId = `feed-${uuid()}`;

    await getClientBase().del(ingestionHistoryKey(feedId));
    await redisAddIngestionHistory(feedId, {
      timestamp: '2026-07-06T10:00:00.000Z',
      status: 'success',
      messages: ['ok'],
    });
    await redisAddIngestionHistory(feedId, {
      timestamp: '2026-07-06T10:01:00.000Z',
      status: 'error',
      messages: ['ko'],
    });

    const history = await redisGetIngestionHistory(feedId);
    expect(history).toHaveLength(2);
    expect(history[0].status).toBe('error');
    expect(history[1].status).toBe('success');
  });

  it('should keep only the latest 20 ingestion history entries', async () => {
    const feedId = `feed-${uuid()}`;

    await getClientBase().del(ingestionHistoryKey(feedId));
    for (let i = 0; i < 25; i += 1) {
      await redisAddIngestionHistory(feedId, {
        timestamp: `2026-07-06T10:${String(i).padStart(2, '0')}:00.000Z`,
        status: 'success',
        messages: [`msg-${i}`],
      });
    }

    const history = await redisGetIngestionHistory(feedId);
    expect(history).toHaveLength(20);
    expect(history[0].messages).toEqual(['msg-24']);
    expect(history[19].messages).toEqual(['msg-5']);
  });
});

describe('Redis ingestion logs', () => {
  it('should add and read ingestion logs', async () => {
    const feedId = `ingestion-${uuid()}`;
    await redisDeleteIngestionLogHistory(feedId);

    await redisPushIngestionLog(feedId, {
      level: 'error',
      type: 'taxii',
      identifier: feedId,
      message: 'an-error',
      meta: { source: 'test' },
    });

    const logs = await redisGetIngestionLogHistory(feedId);
    expect(logs).toHaveLength(1);
    expect(logs[0].level).toBe('error');
    expect(logs[0].message).toBe('an-error');
    expect(logs[0].meta).toEqual({ source: 'test' });
  });

  it('should keep only the latest 20 ingestion logs', async () => {
    const feedId = `ingestion-${uuid()}`;
    await redisDeleteIngestionLogHistory(feedId);

    for (let i = 0; i < 25; i += 1) {
      await redisPushIngestionLog(feedId, {
        level: i % 2 === 0 ? 'info' : 'error',
        type: 'taxii',
        identifier: feedId,
        message: `log-${i}`,
        meta: { i },
      });
    }

    const logs = await redisGetIngestionLogHistory(feedId);
    expect(logs).toHaveLength(20);
    expect(logs[0].message).toBe('log-24');
    expect(logs[19].message).toBe('log-5');
  });

  it('should delete ingestion logs history', async () => {
    const feedId = `ingestion-${uuid()}`;
    await redisDeleteIngestionLogHistory(feedId);
    await redisPushIngestionLog(feedId, {
      level: 'warn',
      type: 'taxii',
      identifier: feedId,
      message: 'to-delete',
      meta: {},
    });

    await redisDeleteIngestionLogHistory(feedId);
    const logs = await redisGetIngestionLogHistory(feedId);
    expect(logs).toHaveLength(0);
  });

  it('should expire a history recreated by a log pushed after its deletion', async () => {
    const feedId = `ingestion-${uuid()}`;
    const logEntry = { level: 'error', type: 'rss', identifier: feedId, message: 'in-flight', meta: {} };
    await redisPushIngestionLog(feedId, logEntry);
    await redisDeleteIngestionLogHistory(feedId);
    // An execution still running when the feed was deleted logs its failure afterwards
    await redisPushIngestionLog(feedId, logEntry);

    const ttl = await getClientBase().ttl(ingestionLogKey(feedId));
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(INGESTION_LOG_TTL);
    await redisDeleteIngestionLogHistory(feedId);
  });
});

describe('Redis publishCacheResetEvent', () => {
  it('should publish a cache reset event that subscribers receive', async () => {
    const receivedEvents = [];
    const subscription = await pubSubSubscription(CACHE_RESET_TOPIC, (event) => {
      receivedEvents.push(event);
    });

    try {
      await publishCacheResetEvent('User');

      await awaitUntilCondition(
        async () => receivedEvents.some((e) => e.entityType === 'User'),
        3000,
        { intervalMs: 10, message: 'No cache reset event received for User' },
      );

      expect(receivedEvents.length).toBeGreaterThanOrEqual(1);
      const userEvent = receivedEvents.find((e) => e.entityType === 'User');
      expect(userEvent).toBeDefined();
      expect(userEvent.entityType).toBe('User');
    } finally {
      subscription.unsubscribe();
    }
  });

  it('should publish distinct events for different entity types', async () => {
    const receivedEvents = [];
    const subscription = await pubSubSubscription(CACHE_RESET_TOPIC, (event) => {
      receivedEvents.push(event);
    });

    try {
      await publishCacheResetEvent('User');
      await publishCacheResetEvent('Settings');

      await awaitUntilCondition(
        async () => receivedEvents.some((e) => e.entityType === 'User') && receivedEvents.some((e) => e.entityType === 'Settings'),
        3000,
        { intervalMs: 10, message: 'Cache reset events not received for both User and Settings' },
      );

      expect(receivedEvents.length).toBeGreaterThanOrEqual(2);
      expect(receivedEvents.some((e) => e.entityType === 'User')).toBe(true);
      expect(receivedEvents.some((e) => e.entityType === 'Settings')).toBe(true);
    } finally {
      subscription.unsubscribe();
    }
  });
});

describe('Redis pub/sub with a user restricted to the namespace', () => {
  it('should subscribe and publish with access to the channels of the namespace only', async () => {
    const username = `pubsub-${uuid()}`;
    const password = uuid();
    const adminClient = await createRedisClient('acl');
    await adminClient.call('ACL', 'SETUSER', username, 'on', `>${password}`, 'resetkeys', `~${REDIS_PREFIX}*`, 'resetchannels', `&${REDIS_PREFIX}*`, '+@all');
    const previousUsername = conf.get('redis:username');
    const previousPassword = conf.get('redis:password');
    conf.set('redis:username', username);
    conf.set('redis:password', password);
    try {
      shutdownRedisClients();
      await initializeRedisClients();
      const receivedEvents = [];
      const subscription = await pubSubSubscription(CACHE_RESET_TOPIC, (event) => {
        receivedEvents.push(event);
      });
      try {
        await publishCacheResetEvent('User');
        await awaitUntilCondition(
          async () => receivedEvents.some((e) => e.entityType === 'User'),
          3000,
          { intervalMs: 10, message: 'No cache reset event received with the restricted user' },
        );
      } finally {
        subscription.unsubscribe();
      }
    } finally {
      shutdownRedisClients();
      conf.set('redis:username', previousUsername);
      conf.set('redis:password', previousPassword);
      await initializeRedisClients();
      await adminClient.call('ACL', 'DELUSER', username);
      adminClient.disconnect();
    }
  });
});
