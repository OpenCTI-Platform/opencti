import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getSessionMiddleware, isSessionStoredByRawId } from '../../../src/database/session';
import { assertWsSessionStored, onWsSessionConnect } from '../../../src/http/httpWsSession';

vi.mock('../../../src/database/session', () => ({
  getSessionMiddleware: vi.fn(),
  isSessionStoredByRawId: vi.fn(),
}));

// Default of app:graphql:ws:session_check_ttl
const SESSION_CHECK_TTL = 5000;

const buildSocket = () => ({ close: vi.fn() });

// The session middleware sets the session on the request, or fails when the store is unavailable
const mockSessionMiddleware = (session: unknown, error?: Error) => {
  const middleware = (req: any, _res: unknown, next: (err?: unknown) => void) => {
    if (error) {
      next(error);
      return;
    }
    req.sessionID = 'session-id';
    req.session = session;
    next();
  };
  vi.mocked(getSessionMiddleware).mockResolvedValue(middleware as any);
};

const buildConnectContext = (socket = buildSocket()) => ({ extra: { socket, request: {} } }) as any;

const deferred = <T>() => {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
};

describe('onWsSessionConnect', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should accept a socket of an authenticated session, read once', async () => {
    mockSessionMiddleware({ user: { id: 'user-id' } });
    const ctx = buildConnectContext();

    await expect(onWsSessionConnect(ctx)).resolves.toBe(true);
    expect(ctx.extra.request.session.user.id).toEqual('user-id');
    expect(ctx.extra.socket.close).not.toHaveBeenCalled();
  });

  it('should close a socket without user with 4401, fatal for the client', async () => {
    mockSessionMiddleware({ cookie: {} });
    const ctx = buildConnectContext();

    await expect(onWsSessionConnect(ctx)).resolves.toBe(false);
    expect(ctx.extra.socket.close).toHaveBeenCalledExactlyOnceWith(4401, 'Unauthorized');
  });

  it('should close the socket with 1013 when the session cannot be read, for the client to retry', async () => {
    mockSessionMiddleware(undefined, new Error('Redis unavailable'));
    const ctx = buildConnectContext();

    await expect(onWsSessionConnect(ctx)).resolves.toBe(false);
    expect(ctx.extra.socket.close).toHaveBeenCalledExactlyOnceWith(1013, 'Try Again Later');
  });

  it('should close the socket with 1013 when the session middleware is not available', async () => {
    vi.mocked(getSessionMiddleware).mockRejectedValue(new Error('Platform key unavailable'));
    const ctx = buildConnectContext();

    await expect(onWsSessionConnect(ctx)).resolves.toBe(false);
    expect(ctx.extra.socket.close).toHaveBeenCalledExactlyOnceWith(1013, 'Try Again Later');
  });
});

describe('assertWsSessionStored', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should share a single check between the subscriptions arriving while it is in flight', async () => {
    const socket = buildSocket() as any;
    const check = deferred<boolean>();
    vi.mocked(isSessionStoredByRawId).mockReturnValueOnce(check.promise);

    const subscriptions = [1, 2, 3].map(() => assertWsSessionStored(socket, 'session-id'));
    check.resolve(true);

    await expect(Promise.all(subscriptions)).resolves.toEqual([undefined, undefined, undefined]);
    expect(isSessionStoredByRawId).toHaveBeenCalledExactlyOnceWith('session-id');
    expect(socket.close).not.toHaveBeenCalled();
  });

  it('should trust a stored session for the check ttl, then check again', async () => {
    const socket = buildSocket() as any;
    vi.mocked(isSessionStoredByRawId).mockResolvedValue(true);

    await assertWsSessionStored(socket, 'session-id');
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_TTL - 1);
    await assertWsSessionStored(socket, 'session-id');
    expect(isSessionStoredByRawId).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(1);
    await assertWsSessionStored(socket, 'session-id');
    expect(isSessionStoredByRawId).toHaveBeenCalledTimes(2);
  });

  it('should check each socket on its own', async () => {
    vi.mocked(isSessionStoredByRawId).mockResolvedValue(true);

    await assertWsSessionStored(buildSocket() as any, 'session-id');
    await assertWsSessionStored(buildSocket() as any, 'session-id');
    expect(isSessionStoredByRawId).toHaveBeenCalledTimes(2);
  });

  it('should refuse the subscriptions and close the socket with 4401 when the session has ended', async () => {
    const socket = buildSocket() as any;
    const check = deferred<boolean>();
    vi.mocked(isSessionStoredByRawId).mockReturnValueOnce(check.promise);

    const subscriptions = [1, 2].map(() => assertWsSessionStored(socket, 'session-id'));
    check.resolve(false);

    const results = await Promise.allSettled(subscriptions);
    expect(results.map((r) => r.status)).toEqual(['rejected', 'rejected']);
    results.forEach((r) => expect((r as PromiseRejectedResult).reason.message).toEqual('User must be authenticated'));
    expect(isSessionStoredByRawId).toHaveBeenCalledTimes(1);
    expect(socket.close).toHaveBeenCalledWith(4401, 'Unauthorized');
  });

  it('should fail the waiting subscriptions without caching the error nor closing the socket when the store fails', async () => {
    const socket = buildSocket() as any;
    const check = deferred<boolean>();
    vi.mocked(isSessionStoredByRawId).mockReturnValueOnce(check.promise);

    const subscriptions = [1, 2].map(() => assertWsSessionStored(socket, 'session-id'));
    const redisError = new Error('Redis unavailable');
    check.reject(redisError);

    const results = await Promise.allSettled(subscriptions);
    expect(results).toEqual([{ status: 'rejected', reason: redisError }, { status: 'rejected', reason: redisError }]);
    expect(socket.close).not.toHaveBeenCalled();

    // The next subscription starts a new check
    vi.mocked(isSessionStoredByRawId).mockResolvedValueOnce(true);
    await expect(assertWsSessionStored(socket, 'session-id')).resolves.toBeUndefined();
    expect(isSessionStoredByRawId).toHaveBeenCalledTimes(2);
  });

  it('should refuse a subscription without session id, without checking the store', async () => {
    const socket = buildSocket() as any;

    await expect(assertWsSessionStored(socket, undefined)).rejects.toThrow('User must be authenticated');
    expect(isSessionStoredByRawId).not.toHaveBeenCalled();
    expect(socket.close).toHaveBeenCalledWith(4401, 'Unauthorized');
  });
});
