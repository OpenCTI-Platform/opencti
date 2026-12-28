import session from 'express-session';
import { LRUCache } from 'lru-cache';
import AsyncLock from 'async-lock';
import { clearSessions, extendSession, getSession, getSessionKeys, getSessions, getSessionTtl, isSessionStored, killSession, setSession } from './redis';
import { logApp } from '../config/conf';

const { Store } = session;

const noop = () => {};

class RedisStore extends Store {
  constructor(options = {}) {
    super(options);
    this.ttl = options.ttl / 1000;
    this.prefix = options.prefix == null ? 'sess:' : options.prefix;
    this.scanCount = Number(options.scanCount) || 100;
    this.serializer = options.serializer || JSON;
    // ttl < 2mins, divide by 10 to have a more frequent touch, otherwise touch every 2 mins
    this.touchCache = new LRUCache({ ttl: options.ttl < 120000 ? options.ttl / 10 : 120000, max: 1000 });
    this.locker = new AsyncLock();
  }

  // A read does not take the per-session lock. The session and its TTL are read in a single Redis transaction,
  // which sees the session either before or after a concurrent write, never a partial one. The lock only orders
  // the writes of one node, and its queue is bounded: a burst of reads of the same session would fail past it.
  get(sid, cb = noop) {
    const key = this.prefix + sid;
    return getSession(key).then((data) => cb(null, data), (error) => cb(error, null));
  }

  set(sid, sess, cb = noop) {
    const key = this.prefix + sid;
    const sessionSetter = async (done) => {
      const data = await setSession(key, sess, this.ttl);
      return done(null, data);
    };
    return this.locker.acquire(key, sessionSetter, (error, result) => {
      return cb(error, result);
    });
  }

  touch(sid, sess, cb = noop) {
    const key = this.prefix + sid;
    const { touchCache } = this;
    const sessionExtender = (done) => {
      const cachedTouch = touchCache.has(`touch-${key}`);
      if (cachedTouch) {
        return done(null, 'OK');
      }
      return extendSession(key, this.ttl).then((ret) => {
        if (ret !== 1) return done(null, 'EXPIRED');
        touchCache.set(`touch-${key}`, 'touched');
        return done(null, 'OK');
      });
    };
    this.locker.acquire(key, sessionExtender, (error, result) => {
      return cb(error, result);
    });
  }

  // Not queued on the session lock: a check of the session must not wait for the reads and writes of this session
  exists(sid, cb = noop) {
    const key = this.prefix + sid;
    return isSessionStored(key).then((stored) => cb(null, stored), cb);
  }

  destroy(sid, cb = noop) {
    const key = this.prefix + sid;
    // Propagate Redis failures to the callback, otherwise callers such as session.regenerate() would wait forever
    return killSession(key).then((data) => cb(null, data), cb);
  }

  all(cb = noop) {
    return getSessions().then((sessions) => {
      return cb(null, sessions);
    });
  }

  clear(cb = noop) {
    return clearSessions().then(() => cb(null, true));
  }

  length(cb = noop) {
    this._getAllKeys((err, keys) => {
      if (err) return cb(err);
      return cb(null, keys.length);
    }).catch((err) => logApp.error('[REDIS] Error on get all keys', { cause: err }));
  }

  expiration(sid, cb = noop) {
    const key = this.prefix + sid;
    getSessionTtl(key).then((ttl) => cb(null, ttl)).catch((err) => logApp.error('[REDIS] Error on get session TTL', { cause: err }));
  }

  _getAllKeys(cb = noop) {
    return getSessionKeys().then((keys) => {
      return cb(null, keys);
    });
  }
}

export default RedisStore;
