import { describe, expect, it } from 'vitest';
import { v4 as uuid } from 'uuid';
import { head } from 'ramda';
import {
  delEditContext,
  delUserContext,
  fetchEditContext,
  getRedisVersion,
  createRedisClient,
  initializeRedisClients,
  lockResource,
  pubSubSubscription,
  redisClearTelemetry,
  redisGetForgotPasswordOtp,
  redisGetTelemetry,
  redisSetForgotPasswordOtp,
  redisSetTelemetryAdd,
  setEditContext,
  shutdownRedisClients,
} from '../../../src/database/redis';
import conf, { REDIS_PREFIX, TOPIC_PREFIX } from '../../../src/config/conf';
import { OPENCTI_ADMIN_UUID } from '../../../src/schema/general';

describe('Redis basic and utils', () => {
  it('should redis in correct version', async () => {
    // Just wait one second to let redis client initialize
    const redisVersion = await getRedisVersion();
    expect(redisVersion).toMatch(/^7|8\./g);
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

describe('Redis pub/sub with a user restricted to the namespace', () => {
  it('should subscribe with access to the channels of the namespace only', async () => {
    const username = `pubsub-${uuid()}`;
    const password = uuid();
    const topic = `${TOPIC_PREFIX}TEST_SUBSCRIBE_TOPIC_${uuid()}`;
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
      const subscription = await pubSubSubscription(topic, (event) => {
        receivedEvents.push(event);
      });
      try {
        await adminClient.publish(topic, JSON.stringify({ marker: 'restricted-user' }));
        // Wait up to 3 seconds for the event published on the topic
        for (let attempt = 0; attempt < 300 && receivedEvents.length === 0; attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 10));
        }
        expect(receivedEvents.some((e) => e.marker === 'restricted-user'), 'No event received with the restricted user').toBe(true);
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
