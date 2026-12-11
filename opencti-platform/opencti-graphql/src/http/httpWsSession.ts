import { promisify } from 'node:util';
import type { Context } from 'graphql-ws';
import type { Extra } from 'graphql-ws/use/ws';
import conf, { logApp } from '../config/conf';
import { ForbiddenAccess } from '../config/errors';
import { getSessionMiddleware, isSessionStoredByRawId } from '../database/session';
import type { SessionRequest } from '../modules/session/session-presence-types';

// Close codes read by the graphql-ws client: it never reconnects after 4401 (Unauthorized),
// and reconnects with its backoff after 1013 (Try Again Later).
export const WS_CLOSE_UNAUTHORIZED = 4401;
export const WS_CLOSE_TRY_AGAIN_LATER = 1013;

type WsSocket = Extra['socket'];
type WsContext = Context<Record<string, unknown> | undefined, Extra>;

// graphql-ws onConnect step, run once per socket: the session is read here, and every subscription
// of the socket reuses it (the session middleware skips a request already holding a session).
// A refused socket is closed here with a code the client understands: returning false alone makes
// graphql-ws close it with 4403 (Forbidden), which the client retries forever. The 4403 close that
// graphql-ws then sends finds the socket already closing and is ignored.
export const onWsSessionConnect = async (ctx: WsContext): Promise<boolean> => {
  const { socket } = ctx.extra;
  const request = ctx.extra.request as SessionRequest;
  try {
    const sessionMiddleware = await getSessionMiddleware();
    await promisify(sessionMiddleware)(request, {});
  } catch (cause) {
    // The session may still be valid: the client tries again later
    logApp.warn('[WEBSOCKET] Session cannot be read, socket closed for the client to try again', { cause });
    socket.close(WS_CLOSE_TRY_AGAIN_LATER, 'Try Again Later');
    return false;
  }
  if (!request.session?.user || !request.sessionID) {
    socket.close(WS_CLOSE_UNAUTHORIZED, 'Unauthorized');
    return false;
  }
  return true;
};

// The session is read once per socket, so a session ended since (logout, killed by an administrator, expired)
// must be detected without reading it again at each subscription. A session still stored is trusted for this time, in ms.
const DEFAULT_SESSION_CHECK_TTL = 5000;
// An environment variable is always a string, and adding a string to a date would give a deadline never reached
export const parseSessionCheckTtl = (value: unknown): number => {
  const ttl = typeof value === 'string' && value.trim() === '' ? NaN : Number(value);
  return Number.isFinite(ttl) && ttl > 0 ? ttl : DEFAULT_SESSION_CHECK_TTL;
};
const SESSION_CHECK_TTL = parseSessionCheckTtl(conf.get('app:graphql:ws:session_check_ttl'));

interface SessionCheck {
  validUntil: number;
  pending?: Promise<boolean>;
}

const sessionChecks = new WeakMap<WsSocket, SessionCheck>();

// Whether the session of the socket is still stored. Each socket holds at most one check in flight,
// shared by the subscriptions arriving meanwhile, and only a stored session is cached. A failed check
// (store unavailable) is not cached and leaves the socket open: the next subscription checks again.
export const isWsSessionStored = async (socket: WsSocket, sessionId: string): Promise<boolean> => {
  let check = sessionChecks.get(socket);
  if (!check) {
    check = { validUntil: 0 };
    sessionChecks.set(socket, check);
  }
  if (Date.now() < check.validUntil) {
    return true;
  }
  if (check.pending) {
    return check.pending;
  }
  const socketCheck = check;
  const pending = isSessionStoredByRawId(sessionId)
    .then((stored: boolean) => {
      if (stored) {
        socketCheck.validUntil = Date.now() + SESSION_CHECK_TTL;
      }
      return stored;
    })
    .finally(() => {
      socketCheck.pending = undefined;
    });
  socketCheck.pending = pending;
  return pending;
};

// Refuse a subscription when the session of its socket has ended, and close the socket: the client does not
// reconnect, the next HTTP request of the front sends the user back to the login page.
export const assertWsSessionStored = async (socket: WsSocket, sessionId: string | undefined) => {
  if (!sessionId || !(await isWsSessionStored(socket, sessionId))) {
    socket.close(WS_CLOSE_UNAUTHORIZED, 'Unauthorized');
    throw ForbiddenAccess('User must be authenticated');
  }
};
