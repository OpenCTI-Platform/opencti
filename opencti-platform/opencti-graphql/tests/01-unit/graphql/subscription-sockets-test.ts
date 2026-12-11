import { beforeEach, describe, expect, it, vi } from 'vitest';
import { makeExecutableSchema } from '@graphql-tools/schema';
import { GraphQLError } from 'graphql';
import { GRAPHQL_TRANSPORT_WS_PROTOCOL, makeServer, MessageType, type ServerOptions } from 'graphql-ws';
import { createSubscriptionSockets, type SubscriptionSocketMetrics } from '../../../src/graphql/subscriptionSockets';

vi.mock('../../../src/graphql/schema', () => ({
  default: vi.fn(),
}));

const createMetrics = () => ({
  wsSocketOpened: vi.fn(),
  wsSocketClosed: vi.fn(),
  wsSubscriptionsChanged: vi.fn(),
}) satisfies SubscriptionSocketMetrics;

// Sum of the deltas given to the up-down counter of the active subscriptions
const liveSubscriptions = (metrics: ReturnType<typeof createMetrics>) => metrics.wsSubscriptionsChanged.mock.calls.reduce((total, [delta]) => total + delta, 0);

describe('Subscription sockets', () => {
  let metrics: ReturnType<typeof createMetrics>;
  let sockets: ReturnType<typeof createSubscriptionSockets>;

  beforeEach(() => {
    metrics = createMetrics();
    sockets = createSubscriptionSockets(metrics);
  });

  it('should count a socket once, however often it is tracked', () => {
    const socket = {};
    const state = sockets.trackSubscriptionSocket(socket);
    expect(sockets.trackSubscriptionSocket(socket)).toBe(state);
    expect(metrics.wsSocketOpened).toHaveBeenCalledOnce();
    sockets.trackSubscriptionSocket({});
    expect(metrics.wsSocketOpened).toHaveBeenCalledTimes(2);
  });

  it('should count the active subscriptions and keep their high-water mark', () => {
    const state = sockets.trackSubscriptionSocket({});
    state.activate('1');
    state.activate('2');
    state.activate('2');
    state.activate('3');
    expect(state.activeCount).toEqual(3);
    state.release('2');
    // onComplete and onError can both run for one subscription, an unknown id is a no-op
    state.release('2');
    state.release('unknown');
    expect(state.activeCount).toEqual(2);
    expect(state.maxActiveCount).toEqual(3);
    expect(liveSubscriptions(metrics)).toEqual(2);
  });

  it('should count the pending subscribe messages and keep their high-water mark', () => {
    const state = sockets.trackSubscriptionSocket({});
    state.startSubscribe();
    state.startSubscribe();
    expect(state.pendingCount).toEqual(2);
    state.endSubscribe();
    state.startSubscribe();
    state.endSubscribe();
    state.endSubscribe();
    state.endSubscribe();
    expect(state.pendingCount).toEqual(0);
    expect(state.maxPendingCount).toEqual(2);
  });

  it('should record the high-water marks and drop the subscriptions when the socket closes', () => {
    const socket = {};
    const state = sockets.trackSubscriptionSocket(socket);
    state.startSubscribe();
    state.activate('1');
    state.activate('2');
    state.endSubscribe();
    state.release('1');
    sockets.closeSubscriptionSocket(socket);
    expect(metrics.wsSocketClosed).toHaveBeenCalledExactlyOnceWith(2, 1);
    expect(state.activeCount).toEqual(0);
    expect(liveSubscriptions(metrics)).toEqual(0);
    // Closing twice, then the end of the subscriptions of the closed socket, change nothing
    sockets.closeSubscriptionSocket(socket);
    state.release('2');
    expect(metrics.wsSocketClosed).toHaveBeenCalledOnce();
    expect(liveSubscriptions(metrics)).toEqual(0);
  });

  it('should not count a subscription that starts after its socket closed', () => {
    const socket = {};
    sockets.closeSubscriptionSocket(socket);
    const state = sockets.trackSubscriptionSocket(socket);
    expect(state.isClosed).toBe(true);
    state.activate('late');
    expect(state.activeCount).toEqual(0);
    expect(metrics.wsSocketOpened).toHaveBeenCalledOnce();
    expect(metrics.wsSubscriptionsChanged).not.toHaveBeenCalled();
  });
});

describe('Subscription sockets in the WebSocket server hooks', () => {
  const schema = makeExecutableSchema({
    typeDefs: 'type Query { name: String } type Subscription { name: String }',
  });
  const protection = { validationRules: [], parseOptions: {}, formatGraphqlErrorMessage: (message: string) => message, hideErrorDetails: true };
  const payload = { query: 'subscription Watch { name }', operationName: 'Watch' };

  const deferred = () => {
    let resolve: (value: unknown) => void = () => {};
    let reject: (reason: unknown) => void = () => {};
    const promise = new Promise((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  };

  const loadServer = async (context: () => Promise<unknown>) => {
    const { createSubscriptionServerOptions } = await import('../../../src/graphql/graphql');
    const { trackSubscriptionSocket } = await import('../../../src/graphql/subscriptionSockets');
    const options = createSubscriptionServerOptions({ schema, protection, context });
    const socket = {};
    const ctx = { extra: { socket, request: {} } } as never;
    return { options, ctx, state: trackSubscriptionSocket(socket) };
  };

  it('should count a subscribe as pending while its context is built, then as active', async () => {
    const contexts = [deferred(), deferred(), deferred()];
    let call = 0;
    const { options, ctx, state } = await loadServer(() => {
      const { promise } = contexts[call];
      call += 1;
      return promise;
    });
    const subscribes = ['1', '2', '3'].map((id) => options.onSubscribe(ctx, id, payload));
    expect(state.pendingCount).toEqual(3);
    contexts[0].resolve({ user: { id: 'user' } });
    contexts[1].resolve({ user: { id: 'user' } });
    contexts[2].reject(new Error('Too many pending tasks in queue sess:secret-session-id'));
    const results = await Promise.all(subscribes);
    expect(state.pendingCount).toEqual(0);
    expect(state.maxPendingCount).toEqual(3);
    expect(state.activeCount).toEqual(2);
    // The failed one returns its errors instead of throwing, which would close the socket
    expect(Array.isArray(results[2])).toBe(true);
    expect((results[2] as GraphQLError[])[0]).toBeInstanceOf(GraphQLError);
    // onError runs for the failed subscribe: its id is not active
    options.onError(ctx, '3', payload, results[2] as GraphQLError[]);
    expect(state.activeCount).toEqual(2);
    options.onComplete(ctx, '1');
    options.onError(ctx, '2', payload, [new GraphQLError('stream failure')]);
    options.onComplete(ctx, '2');
    expect(state.activeCount).toEqual(0);
    expect(state.maxActiveCount).toEqual(2);
  });

  // Through the graphql-ws server itself: it decides which of onComplete and onError run
  it.each(['Unknown', 'Watch'])('should release a subscription completed by the client while its context was built (operation %s)', async (operationName) => {
    const context = deferred();
    const { createSubscriptionServerOptions } = await import('../../../src/graphql/graphql');
    const { trackSubscriptionSocket } = await import('../../../src/graphql/subscriptionSockets');
    // The options are written in JavaScript, their inferred types are looser than the ones of graphql-ws
    const server = makeServer(createSubscriptionServerOptions({ schema, protection, context: () => context.promise }) as unknown as ServerOptions);
    const socket = {};
    const state = trackSubscriptionSocket(socket);
    const sent: unknown[] = [];
    let onMessage: (data: string) => Promise<void> = async () => {};
    const closeSocket = vi.fn();
    const closed = server.opened({
      protocol: GRAPHQL_TRANSPORT_WS_PROTOCOL,
      send: async (data) => {
        sent.push(JSON.parse(data));
      },
      close: closeSocket,
      onMessage: (cb) => {
        onMessage = cb;
      },
    }, { socket, request: {} });
    await onMessage(JSON.stringify({ type: MessageType.ConnectionInit }));
    const subscribe = onMessage(JSON.stringify({ id: '1', type: MessageType.Subscribe, payload: { ...payload, operationName } }));
    expect(state.pendingCount).toEqual(1);
    await onMessage(JSON.stringify({ id: '1', type: MessageType.Complete }));
    context.resolve({ user: { id: 'user' } });
    await subscribe;
    expect(closeSocket).not.toHaveBeenCalled();
    expect(state.pendingCount).toEqual(0);
    expect(state.activeCount).toEqual(0);
    await closed(1000, 'Normal Closure');
  });

  it('should send an error for an operation name matching no operation, without counting it', async () => {
    const { options, ctx, state } = await loadServer(async () => ({ user: { id: 'user' } }));
    const result = await options.onSubscribe(ctx, '1', { ...payload, operationName: 'Unknown' });
    expect(result).toEqual([expect.any(GraphQLError)]);
    expect((result as GraphQLError[])[0].message).toEqual('Unable to identify operation');
    expect(state.activeCount).toEqual(0);
    expect(state.maxActiveCount).toEqual(0);
  });

  it('should release the pending subscribe when the context throws', async () => {
    const { options, ctx, state } = await loadServer(async () => {
      throw new Error('Redis connection lost');
    });
    const result = await options.onSubscribe(ctx, '1', payload);
    expect(result).toEqual([expect.any(GraphQLError)]);
    expect(state.pendingCount).toEqual(0);
    expect(state.activeCount).toEqual(0);
  });
});
