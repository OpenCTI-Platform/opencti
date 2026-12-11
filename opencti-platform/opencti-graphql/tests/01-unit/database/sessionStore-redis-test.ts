import { describe, expect, it, vi } from 'vitest';
import { getSession, isSessionStored, killSession } from '../../../src/database/redis';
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
    // A read of the session holds its lock until it completes
    vi.mocked(getSession).mockReturnValueOnce(new Promise(() => {}));
    store.get('locked-sid');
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
