import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GraphQLError } from 'graphql';
import { AuthRequired, ForbiddenAccess, INTERNAL_SUBSCRIPTION_ERROR, isMutedError, UnknownError } from '../../../src/config/errors';
import { ANONYMOUS_OPERATION, boundOperationName, createWsFailureLog, INVALID_OPERATION, toSubscriptionError } from '../../../src/graphql/subscriptionFailures';

const LOCK_OVERFLOW = 'Too many pending tasks in queue sess:secret-session-id';

describe('toSubscriptionError', () => {
  it('should keep an authentication error as it is', () => {
    const forbidden = ForbiddenAccess('User must be authenticated');
    expect(toSubscriptionError(forbidden)).toBe(forbidden);
    const required = AuthRequired();
    expect(toSubscriptionError(required)).toBe(required);
  });

  it('should replace any other error by a fixed internal subscription error', () => {
    for (const error of [new Error(LOCK_OVERFLOW), UnknownError(LOCK_OVERFLOW), LOCK_OVERFLOW, undefined]) {
      const subscriptionError = toSubscriptionError(error);
      // graphql-ws only treats the returned value as errors when each item is a GraphQLError
      expect(subscriptionError).toBeInstanceOf(GraphQLError);
      expect(subscriptionError.extensions.code).toEqual(INTERNAL_SUBSCRIPTION_ERROR);
      expect(subscriptionError.message).toEqual('The subscription could not be started');
      expect(JSON.stringify(subscriptionError.toJSON())).not.toContain('secret-session-id');
      expect(subscriptionError.originalError).toBeUndefined();
      expect(isMutedError(subscriptionError)).toBe(true);
    }
  });
});

describe('boundOperationName', () => {
  it('should keep a GraphQL name', () => {
    expect(boundOperationName('RootMeSubscription')).toEqual('RootMeSubscription');
  });

  it('should name a missing operation name', () => {
    expect(boundOperationName(undefined)).toEqual(ANONYMOUS_OPERATION);
    expect(boundOperationName(null)).toEqual(ANONYMOUS_OPERATION);
    expect(boundOperationName('')).toEqual(ANONYMOUS_OPERATION);
  });

  it('should not keep what is not a GraphQL name', () => {
    expect(boundOperationName('Root Me')).toEqual(INVALID_OPERATION);
    expect(boundOperationName('Root\nMe')).toEqual(INVALID_OPERATION);
    expect(boundOperationName(42)).toEqual(INVALID_OPERATION);
    expect(boundOperationName({ name: 'RootMe' })).toEqual(INVALID_OPERATION);
  });

  it('should bound the length of a name', () => {
    const name = boundOperationName(`A${'b'.repeat(100_000)}`);
    expect(name).toEqual(`A${'b'.repeat(99)}...`);
  });

  it('should return a copy of the bounded prefix, equal to it', () => {
    const operationName = `Prefix${'x'.repeat(2 * 1024 * 1024)}`;
    expect(boundOperationName(operationName)).toEqual(`${operationName.slice(0, 100)}...`);
    expect(boundOperationName('RootMe')).toEqual('RootMe');
  });
});

describe('wsFailureLog', () => {
  const warn = vi.fn();
  const request = { ip: '10.0.0.1', headers: { 'user-agent': 'Mozilla/5.0' } };

  beforeEach(() => {
    vi.useFakeTimers();
    warn.mockReset();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should log one warning per operation and code, once per period', () => {
    const failureLog = createWsFailureLog({ logger: { warn } });
    for (let i = 0; i < 1000; i += 1) {
      failureLog.record('LabelEditionSubscription', INTERNAL_SUBSCRIPTION_ERROR, request);
    }
    failureLog.record('RootMe', 'FORBIDDEN_ACCESS', { socket: { remoteAddress: '10.0.0.2' }, headers: {} });
    expect(warn).not.toHaveBeenCalled();
    vi.advanceTimersByTime(10_000);
    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn).toHaveBeenNthCalledWith(1, '[GRAPHQL] WebSocket subscribe failed', {
      operation: 'LabelEditionSubscription',
      code: INTERNAL_SUBSCRIPTION_ERROR,
      count: 1000,
      period_s: 10,
      sample_ip: '10.0.0.1',
      sample_user_agent: 'Mozilla/5.0',
    });
    expect(warn).toHaveBeenNthCalledWith(2, '[GRAPHQL] WebSocket subscribe failed', {
      operation: 'RootMe',
      code: 'FORBIDDEN_ACCESS',
      count: 1,
      period_s: 10,
      sample_ip: '10.0.0.2',
      sample_user_agent: undefined,
    });
  });

  it('should reset the counts after a flush and stay idle without failures', () => {
    const failureLog = createWsFailureLog({ logger: { warn } });
    failureLog.record('RootMe', INTERNAL_SUBSCRIPTION_ERROR, request);
    vi.advanceTimersByTime(10_000);
    expect(warn).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toEqual(0);
    vi.advanceTimersByTime(60_000);
    expect(warn).toHaveBeenCalledOnce();
    failureLog.record('RootMe', INTERNAL_SUBSCRIPTION_ERROR, request);
    vi.advanceTimersByTime(10_000);
    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn.mock.calls[1][1]).toMatchObject({ operation: 'RootMe', count: 1 });
  });

  it('should not keep the process alive while waiting for the flush', () => {
    vi.useRealTimers();
    const unref = vi.fn();
    const setTimeoutSpy = vi.spyOn(globalThis, 'setTimeout').mockReturnValue({ unref } as never);
    try {
      const failureLog = createWsFailureLog({ logger: { warn } });
      failureLog.record('RootMe', INTERNAL_SUBSCRIPTION_ERROR, request);
      failureLog.record('RootMe', INTERNAL_SUBSCRIPTION_ERROR, request);
      expect(setTimeoutSpy).toHaveBeenCalledOnce();
      expect(unref).toHaveBeenCalledOnce();
    } finally {
      setTimeoutSpy.mockRestore();
    }
  });

  it('should count the pairs past its maximum in an overflow bucket', () => {
    const failureLog = createWsFailureLog({ logger: { warn }, maxPairs: 3, maxWarnings: 10 });
    for (let i = 0; i < 50; i += 1) {
      failureLog.record(`Operation${i}`, INTERNAL_SUBSCRIPTION_ERROR, request);
    }
    // A known pair is still counted once the maximum is reached
    failureLog.record('Operation0', INTERNAL_SUBSCRIPTION_ERROR, request);
    failureLog.flush();
    expect(warn).toHaveBeenCalledTimes(4);
    expect(warn.mock.calls[0][1]).toMatchObject({ operation: 'Operation0', count: 2 });
    expect(warn).toHaveBeenLastCalledWith('[GRAPHQL] WebSocket subscribe failed, other operations', {
      count: 47,
      omitted_pairs: 0,
      overflow_count: 47,
      period_s: 10,
      sample_ip: '10.0.0.1',
      sample_user_agent: 'Mozilla/5.0',
    });
  });

  it('should write at most its warning budget per period, the summary included', () => {
    const failureLog = createWsFailureLog({ logger: { warn }, maxPairs: 100, maxWarnings: 5 });
    for (let i = 0; i < 20; i += 1) {
      for (let j = 0; j <= i; j += 1) {
        failureLog.record(`Operation${i}`, INTERNAL_SUBSCRIPTION_ERROR, request);
      }
    }
    failureLog.flush();
    expect(warn).toHaveBeenCalledTimes(5);
    // The most frequent first
    expect(warn.mock.calls.slice(0, 4).map(([, meta]) => meta.operation)).toEqual(['Operation19', 'Operation18', 'Operation17', 'Operation16']);
    // Operation0 to Operation15: 1 + 2 + ... + 16 failures
    expect(warn.mock.calls[4][1]).toMatchObject({ count: 136, omitted_pairs: 16, overflow_count: 0 });
  });

  it('should bound what the client sends', () => {
    const failureLog = createWsFailureLog({ logger: { warn } });
    failureLog.record(`Name${'x'.repeat(10_000)}`, INTERNAL_SUBSCRIPTION_ERROR, { ip: '10.0.0.1', headers: { 'user-agent': 'u'.repeat(10_000) } });
    failureLog.record('not a name', INTERNAL_SUBSCRIPTION_ERROR, request);
    failureLog.flush();
    const [first, second] = warn.mock.calls.map(([, meta]) => meta);
    expect(first.operation).toHaveLength(103);
    expect(first.sample_user_agent).toHaveLength(256);
    expect(second.operation).toEqual(INVALID_OPERATION);
  });

  it('should write nothing when no failure is pending', () => {
    const failureLog = createWsFailureLog({ logger: { warn } });
    failureLog.flush();
    expect(warn).not.toHaveBeenCalled();
  });

  it('should log a failure without request, or whose address cannot be resolved', () => {
    const failureLog = createWsFailureLog({ logger: { warn } });
    failureLog.record('RootMe', INTERNAL_SUBSCRIPTION_ERROR);
    const unresolved = {
      get ip(): string {
        throw new Error('trust proxy function not available');
      },
      socket: { remoteAddress: '10.0.0.3' },
    };
    failureLog.record('Watch', undefined, unresolved);
    failureLog.flush();
    expect(warn.mock.calls.map(([, meta]) => meta)).toEqual([
      { operation: 'RootMe', code: INTERNAL_SUBSCRIPTION_ERROR, count: 1, period_s: 10 },
      { operation: 'Watch', code: 'UNKNOWN', count: 1, period_s: 10, sample_ip: '10.0.0.3', sample_user_agent: undefined },
    ]);
  });

  it('should never log a stack or a session id', () => {
    const failureLog = createWsFailureLog({ logger: { warn } });
    const error = toSubscriptionError(new Error(LOCK_OVERFLOW));
    failureLog.record('RootMe', error.extensions.code, { ...request, sessionID: 'secret-session-id' } as never);
    failureLog.flush();
    const logged = JSON.stringify(warn.mock.calls);
    expect(logged).not.toContain('secret-session-id');
    expect(logged).not.toContain('stack');
  });
});
