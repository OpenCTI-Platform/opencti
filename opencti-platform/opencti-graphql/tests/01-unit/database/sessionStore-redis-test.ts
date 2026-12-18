import { describe, expect, it, vi } from 'vitest';
import { getSession, isSessionStored, killSession, setSession } from '../../../src/database/redis';
import RedisStore from '../../../src/database/sessionStore-redis';

vi.mock('../../../src/database/redis', () => ({
  clearSessions: vi.fn(),
  extendSession: vi.fn(),
  getSession: vi.fn(),
  getSessionKeys: vi.fn(),
  getSessions: vi.fn(),
  getSessionTtl: vi.fn(),
  isSessionStored: vi.fn(),
  killSession: vi.fn(),
  setSession: vi.fn(),
}));

// A Redis call that stays pending until the test releases it
const deferred = <T>() => {
  let resolve: (value: T) => void = () => {};
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
};

describe('RedisStore get', () => {
  const store = new RedisStore({ ttl: 60000, prefix: 'sess:' });

  it('should call back with the session', async () => {
    vi.mocked(getSession).mockResolvedValueOnce({ user: { id: 'user' }, expiration: 60 });
    const callback = vi.fn();
    await store.get('sid', callback);
    expect(getSession).toHaveBeenCalledWith('sess:sid');
    expect(callback).toHaveBeenCalledWith(null, { user: { id: 'user' }, expiration: 60 });
  });

  it('should call back without a session when it does not exist', async () => {
    vi.mocked(getSession).mockResolvedValueOnce(undefined);
    const callback = vi.fn();
    await store.get('sid', callback);
    expect(callback).toHaveBeenCalledWith(null, undefined);
  });

  it('should call back with the error when redis fails', async () => {
    const redisError = new Error('Redis unavailable');
    vi.mocked(getSession).mockRejectedValueOnce(redisError);
    const callback = vi.fn();
    await store.get('sid', callback);
    expect(callback).toHaveBeenCalledWith(redisError, null);
  });

  it('should read the same session concurrently, past the lock queue limit', async () => {
    // async-lock refuses more than 1,000 pending tasks on a key: reads must not queue on it
    const concurrentReads = 1500;
    const redisRead = deferred<{ user: { id: string }; expiration: number }>();
    vi.mocked(getSession).mockReset();
    vi.mocked(getSession).mockReturnValue(redisRead.promise);
    const callbacks = Array.from({ length: concurrentReads }, () => vi.fn());
    const reads = callbacks.map((callback) => store.get('sid', callback));
    // Every read reached Redis while the first one is still pending: none of them waits for another
    expect(getSession).toHaveBeenCalledTimes(concurrentReads);
    redisRead.resolve({ user: { id: 'user' }, expiration: 60 });
    await Promise.all(reads);
    callbacks.forEach((callback) => {
      expect(callback).toHaveBeenCalledExactlyOnceWith(null, { user: { id: 'user' }, expiration: 60 });
    });
    vi.mocked(getSession).mockReset();
  });
});

describe('RedisStore set', () => {
  const store = new RedisStore({ ttl: 60000, prefix: 'sess:' });

  it('should still order the writes of the same session', async () => {
    const firstWrite = deferred<string>();
    vi.mocked(setSession).mockReturnValueOnce(firstWrite.promise).mockResolvedValueOnce('OK');
    const firstCallback = vi.fn();
    const secondCallback = vi.fn();
    store.set('sid', { version: 1 }, firstCallback);
    store.set('sid', { version: 2 }, secondCallback);
    await vi.waitFor(() => expect(setSession).toHaveBeenCalledTimes(1));
    // The second write waits for the first one
    await new Promise((resolve) => {
      setTimeout(resolve, 10);
    });
    expect(setSession).toHaveBeenCalledTimes(1);
    firstWrite.resolve('OK');
    await vi.waitFor(() => expect(secondCallback).toHaveBeenCalledWith(null, 'OK'));
    expect(firstCallback).toHaveBeenCalledWith(null, 'OK');
    expect(setSession).toHaveBeenNthCalledWith(1, 'sess:sid', { version: 1 }, 60);
    expect(setSession).toHaveBeenNthCalledWith(2, 'sess:sid', { version: 2 }, 60);
  });
});

describe('RedisStore destroy', () => {
  const store = new RedisStore({ ttl: 60000, prefix: 'sess:' });

  it('should call back with the killed session', async () => {
    vi.mocked(killSession).mockResolvedValueOnce({ sessionId: 'sess:sid', session: {}, deleted: true });
    const callback = vi.fn();
    await store.destroy('sid', callback);
    expect(killSession).toHaveBeenCalledWith('sess:sid');
    expect(callback).toHaveBeenCalledWith(null, { sessionId: 'sess:sid', session: {}, deleted: true });
  });

  it('should call back with the error when redis fails', async () => {
    const redisError = new Error('Redis unavailable');
    vi.mocked(killSession).mockRejectedValueOnce(redisError);
    const callback = vi.fn();
    await store.destroy('sid', callback);
    expect(callback).toHaveBeenCalledWith(redisError);
  });
});

describe('RedisStore exists', () => {
  const store = new RedisStore({ ttl: 60000, prefix: 'sess:' });

  it('should call back whether the session is stored', async () => {
    vi.mocked(isSessionStored).mockResolvedValueOnce(true);
    const callback = vi.fn();
    await store.exists('sid', callback);
    expect(isSessionStored).toHaveBeenCalledWith('sess:sid');
    expect(callback).toHaveBeenCalledWith(null, true);
  });

  it('should not wait for the lock of the session', async () => {
    // A write of the session holds its lock until it completes (a read no longer takes it)
    vi.mocked(setSession).mockReturnValueOnce(new Promise(() => {}));
    store.set('locked-sid', { cookie: {} });
    vi.mocked(isSessionStored).mockResolvedValueOnce(false);
    const callback = vi.fn();
    await store.exists('locked-sid', callback);
    expect(callback).toHaveBeenCalledWith(null, false);
  });

  it('should call back with the error when redis fails', async () => {
    const redisError = new Error('Redis unavailable');
    vi.mocked(isSessionStored).mockRejectedValueOnce(redisError);
    const callback = vi.fn();
    await store.exists('sid', callback);
    expect(callback).toHaveBeenCalledWith(redisError);
  });
});
