import { afterEach, describe, expect, it, vi } from 'vitest';
import { makeExecutableSchema } from '@graphql-tools/schema';
import type { GraphQLError, ValidationContext } from 'graphql';
import { createSubscriptionSockets } from '../../../src/graphql/subscriptionSockets';
import { TOO_MANY_SUBSCRIPTIONS, TooManySubscriptionsError } from '../../../src/config/errors';
import { toSubscriptionError } from '../../../src/graphql/subscriptionFailures';

vi.mock('../../../src/graphql/schema', () => ({
  default: vi.fn(),
}));

const MAX_SUBSCRIPTIONS_KEY = 'app:graphql:ws:max_subscriptions_per_socket';
const MAX_PENDING_SUBSCRIBE_KEY = 'app:graphql:ws:max_pending_subscribe_per_socket';

const createMetrics = () => ({
  wsSocketOpened: vi.fn(),
  wsSocketClosed: vi.fn(),
  wsSubscriptionsChanged: vi.fn(),
});

describe('Subscription socket admission', () => {
  it('should count the pending subscribes against the total ceiling', () => {
    const state = createSubscriptionSockets(createMetrics()).trackSubscriptionSocket({});
    const ceilings = { maxSubscriptions: 3, maxPendingSubscribe: 10 };
    state.activate('1');
    state.activate('2');
    expect(state.tryStartSubscribe(ceilings)).toBe(true);
    // 2 active and 1 pending: the pending one can still become active
    expect(state.tryStartSubscribe(ceilings)).toBe(false);
    state.activate('3');
    state.endSubscribe();
    expect(state.tryStartSubscribe(ceilings)).toBe(false);
    state.release('1');
    expect(state.tryStartSubscribe(ceilings)).toBe(true);
  });

  it('should refuse a subscribe past the pending ceiling without changing the counters', () => {
    const state = createSubscriptionSockets(createMetrics()).trackSubscriptionSocket({});
    const ceilings = { maxSubscriptions: 100, maxPendingSubscribe: 2 };
    expect(state.tryStartSubscribe(ceilings)).toBe(true);
    expect(state.tryStartSubscribe(ceilings)).toBe(true);
    expect(state.tryStartSubscribe(ceilings)).toBe(false);
    expect(state.pendingCount).toEqual(2);
    expect(state.maxPendingCount).toEqual(2);
    state.endSubscribe();
    expect(state.tryStartSubscribe(ceilings)).toBe(true);
  });

  it('should send the refusal to the client as it is', () => {
    const error = TooManySubscriptionsError();
    expect(toSubscriptionError(error)).toBe(error);
  });
});

describe('Subscription ceilings in the WebSocket server hooks', () => {
  const schema = makeExecutableSchema({
    typeDefs: 'type Query { name: String } type Subscription { name: String }',
  });
  const payload = { query: 'subscription Watch { name }', operationName: 'Watch' };
  const user = { id: 'user' };
  const logError = vi.fn();

  // A validation rule that throws, to fail a subscribe with an exception instead of returned errors
  const crashRule = () => ({
    OperationDefinition: (node: { name?: { value: string } }) => {
      if (node.name?.value === 'Crash') {
        throw new Error('Validation crashed');
      }
    },
  });

  const deferred = () => {
    let resolve: (value: unknown) => void = () => {};
    const promise = new Promise((res) => {
      resolve = res;
    });
    return { promise, resolve };
  };

  // The ceilings are read when the server options are created: reload the modules with the given configuration
  const loadServer = async (config: Record<string, unknown>, context: () => Promise<unknown>, hideErrorDetails = true) => {
    vi.resetModules();
    vi.doMock('../../../src/config/conf', async (importOriginal) => {
      const actual = await importOriginal<typeof import('../../../src/config/conf')>();
      const nconf = actual.default;
      const conf = Object.create(nconf);
      conf.get = (key: string) => (key in config ? config[key] : nconf.get(key));
      return { ...actual, default: conf, logApp: { ...actual.logApp, error: logError } };
    });
    const { createSubscriptionServerOptions } = await import('../../../src/graphql/graphql');
    const { trackSubscriptionSocket } = await import('../../../src/graphql/subscriptionSockets');
    const { wsFailureLog } = await import('../../../src/graphql/subscriptionFailures');
    const record = vi.spyOn(wsFailureLog, 'record').mockImplementation(() => {});
    const protection = {
      validationRules: [crashRule as unknown as (context: ValidationContext) => object],
      parseOptions: {},
      formatGraphqlErrorMessage: (message: string) => message,
      hideErrorDetails,
    };
    const options = createSubscriptionServerOptions({ schema, protection, context });
    const socket = {};
    const request = { headers: { 'user-agent': 'test-agent' } };
    const ctx = { extra: { socket, request } } as never;
    return { options, ctx, request, record, state: trackSubscriptionSocket(socket) };
  };

  const isTooManySubscriptions = (result: unknown) => Array.isArray(result)
    && result.length === 1
    && (result[0] as GraphQLError).extensions?.code === TOO_MANY_SUBSCRIPTIONS;

  const counters = (state: Awaited<ReturnType<typeof loadServer>>['state']) => ({
    active: state.activeCount,
    pending: state.pendingCount,
    maxActive: state.maxActiveCount,
    maxPending: state.maxPendingCount,
  });

  afterEach(() => {
    logError.mockReset();
    vi.doUnmock('../../../src/config/conf');
  });

  it('should never take a socket with 499 subscriptions past 500, with 100 concurrent subscribes', async () => {
    const context = vi.fn(async () => ({ user }));
    const { options, ctx, state } = await loadServer({}, context);
    // One after the other, to stay under the pending ceiling
    for (let i = 0; i < 499; i += 1) {
      const result = await options.onSubscribe(ctx, `active-${i}`, payload);
      expect(Array.isArray(result)).toBe(false);
    }
    expect(state.activeCount).toEqual(499);
    const gate = deferred();
    context.mockImplementation(() => gate.promise.then(() => ({ user })));
    const subscribes = Array.from({ length: 100 }, (_, i) => options.onSubscribe(ctx, `concurrent-${i}`, payload));
    // The check and the reservation are made before the first await: the first one takes the last slot
    expect(state.pendingCount).toEqual(1);
    gate.resolve(undefined);
    const results = await Promise.all(subscribes);
    expect(results.filter((result) => !Array.isArray(result))).toHaveLength(1);
    expect(results.filter(isTooManySubscriptions)).toHaveLength(99);
    // A refused subscribe never builds its context
    expect(context).toHaveBeenCalledTimes(500);
    expect(counters(state)).toEqual({ active: 500, pending: 0, maxActive: 500, maxPending: 1 });
    // The socket stays usable: a slot freed by a completed subscription can be taken again
    expect(isTooManySubscriptions(await options.onSubscribe(ctx, 'next', payload))).toBe(true);
    options.onComplete(ctx, 'active-0');
    expect(Array.isArray(await options.onSubscribe(ctx, 'next', payload))).toBe(false);
    expect(state.activeCount).toEqual(500);
  });

  it('should refuse a subscribe received while 100 others are still building their context', async () => {
    const contexts: ReturnType<typeof deferred>[] = [];
    const context = vi.fn(() => {
      const pendingContext = deferred();
      contexts.push(pendingContext);
      return pendingContext.promise;
    });
    const { options, ctx, state } = await loadServer({}, context);
    const subscribes = Array.from({ length: 100 }, (_, i) => options.onSubscribe(ctx, `pending-${i}`, payload));
    expect(state.pendingCount).toEqual(100);
    const before = counters(state);
    expect(isTooManySubscriptions(await options.onSubscribe(ctx, 'refused', payload))).toBe(true);
    // A refused subscribe changes no counter
    expect(counters(state)).toEqual(before);
    expect(context).toHaveBeenCalledTimes(100);
    // Once one of them is built, a new subscribe is admitted
    contexts[0].resolve({ user });
    await subscribes[0];
    expect(state.pendingCount).toEqual(99);
    const admitted = options.onSubscribe(ctx, 'admitted', payload);
    expect(state.pendingCount).toEqual(100);
    contexts.forEach((pendingContext) => pendingContext.resolve({ user }));
    await Promise.all([...subscribes, admitted]);
    expect(counters(state)).toEqual({ active: 101, pending: 0, maxActive: 101, maxPending: 100 });
  });

  it('should release the reservation of a subscribe that returns errors or throws', async () => {
    let failContext = true;
    const context = vi.fn(async () => {
      if (failContext) {
        throw new Error('Redis connection lost');
      }
      return { user };
    });
    // A single pending slot: each subscribe below is only admitted when the previous one released it
    const { options, ctx, state } = await loadServer({ [MAX_PENDING_SUBSCRIBE_KEY]: 1 }, context);
    const contextFailure = await options.onSubscribe(ctx, 'context-failure', payload);
    expect((contextFailure as GraphQLError[])[0].extensions?.code).toEqual('INTERNAL_SUBSCRIPTION_ERROR');
    failContext = false;
    const invalid = await options.onSubscribe(ctx, 'invalid', { query: 'subscription Watch { unknown }', operationName: 'Watch' });
    expect(Array.isArray(invalid)).toBe(true);
    expect(isTooManySubscriptions(invalid)).toBe(false);
    await expect(options.onSubscribe(ctx, 'crash', { query: 'subscription Crash { name }', operationName: 'Crash' })).rejects.toThrow('Validation crashed');
    expect(counters(state)).toEqual({ active: 0, pending: 0, maxActive: 0, maxPending: 1 });
    expect(Array.isArray(await options.onSubscribe(ctx, 'valid', payload))).toBe(false);
    expect(state.activeCount).toEqual(1);
  });

  it('should read the ceilings from the configuration', async () => {
    const { options, ctx, state } = await loadServer({ [MAX_SUBSCRIPTIONS_KEY]: '2' }, async () => ({ user }));
    expect(Array.isArray(await options.onSubscribe(ctx, '1', payload))).toBe(false);
    expect(Array.isArray(await options.onSubscribe(ctx, '2', payload))).toBe(false);
    expect(isTooManySubscriptions(await options.onSubscribe(ctx, '3', payload))).toBe(true);
    expect(state.activeCount).toEqual(2);
  });

  it('should keep the default ceilings when the configuration is not a positive integer', async () => {
    const config = { [MAX_SUBSCRIPTIONS_KEY]: 0, [MAX_PENDING_SUBSCRIBE_KEY]: 'many' };
    const gate = deferred();
    const { options, ctx, state } = await loadServer(config, () => gate.promise.then(() => ({ user })));
    const results = Array.from({ length: 101 }, (_, i) => options.onSubscribe(ctx, `${i}`, payload));
    expect(state.pendingCount).toEqual(100);
    gate.resolve(undefined);
    const settled = await Promise.all(results);
    expect(settled.filter(isTooManySubscriptions)).toHaveLength(1);
    expect(state.activeCount).toEqual(100);
  });

  it.each([
    [500, 500], ['500', 500], [' 2 ', 2],
    [0, 100], [-3, 100], [1.5, 100], ['many', 100], ['', 100], [undefined, 100], [null, 100],
    // Not a number nor a string: Number() would turn them into 1, 0 and 2
    [true, 100], [false, 100], [[2], 100], [{}, 100],
  ])('should read the ceiling %j as %d', async (value, expected) => {
    const { parseCeiling } = await import('../../../src/graphql/graphql');
    expect(parseCeiling(value, 100)).toEqual(expected);
  });

  it.each([true, false])('should send the refusal with its code and message, count it and not log it (hide error details: %s)', async (hideErrorDetails) => {
    const config = { [MAX_SUBSCRIPTIONS_KEY]: 1 };
    const { options, ctx, request, record } = await loadServer(config, async () => ({ user }), hideErrorDetails);
    await options.onSubscribe(ctx, '1', payload);
    const result = await options.onSubscribe(ctx, '2', payload);
    // graphql-ws sends the returned errors through onError
    const errors = options.onError(ctx, '2', payload, result as GraphQLError[]);
    expect(errors).toHaveLength(1);
    expect(errors?.[0].message).toEqual('Too many subscriptions on this connection');
    expect(errors?.[0].extensions?.code).toEqual(TOO_MANY_SUBSCRIPTIONS);
    expect(errors?.[0].extensions?.request_id).toEqual(expect.any(String));
    expect(record).toHaveBeenCalledExactlyOnceWith('Watch', TOO_MANY_SUBSCRIPTIONS, request);
    expect(logError).not.toHaveBeenCalled();
  });
});
