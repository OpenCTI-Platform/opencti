import https from 'node:https';
import http from 'node:http';
import graphqlUploadExpress from 'graphql-upload/graphqlUploadExpress.mjs';

import nconf from 'nconf';
import express from 'express';
import { expressMiddleware } from '@as-integrations/express5';
import { json } from 'body-parser';
import cors from 'cors';
import { WebSocketServer } from 'ws';
import { useServer } from 'graphql-ws/use/ws';
import { ApolloServerPluginDrainHttpServer } from '@apollo/server/plugin/drainHttpServer';
import passport from 'passport';
import conf, { basePath, booleanConf, loadCert, logApp, PORT } from '../config/conf';
import rateLimit from 'express-rate-limit';
import createApp from './httpPlatform';
import createApolloServer, { createSubscriptionServerOptions } from '../graphql/graphql';
import { getSessionMiddleware, isSessionOverMaxLifetime } from '../database/session';
import { executionContext, SYSTEM_USER } from '../utils/access';
import { ForbiddenAccess } from '../config/errors';
import { getSettings } from '../domain/settings';
import { getEntitiesMapFromCache } from '../database/cache';
import { ENTITY_TYPE_USER } from '../schema/internalObject';
import { computeLoaders } from './httpAuthenticatedContext';
import { createGraphqlContext } from './httpGraphqlContext';
import { isLocalPasswordSession, isPasswordExpired, sessionPasswordValidUntil } from '../modules/user/user-domain';
import {
  applyKeepAliveTimeout,
  buildGraphqlUploadOptions,
  buildRateLimiterOptions,
  clientErrorResponse,
  DEFAULT_MAX_UPLOAD_FILE_SIZE,
  DEFAULT_MAX_UPLOAD_FILES,
  isClientRequestError,
  logMalformedRequest,
  normalizeUploadError,
  requestIdMiddleware,
} from './httpUtils';
import { getMaxPayloadBodySize } from './httpConfig';
import ipWhitelistMiddleware from './ipWhitelistMiddleware';
import { configureTrustedProxies } from './httpTrustProxy';
import { onSessionPresenceClose, onSessionPresenceConnect } from '../modules/session/session-presence-ws';
import { closeSubscriptionSocket, trackSubscriptionSocket } from '../graphql/subscriptionSockets';
import { assertWsSessionStored, onWsSessionConnect, WS_CLOSE_UNAUTHORIZED } from './httpWsSession';
import { resolveSessionUser } from '../modules/user/user-domain';

const MIN_20 = 20 * 60 * 1000;
const REQ_TIMEOUT = conf.get('app:request_timeout');
const CERT_KEY_PATH = conf.get('app:https_cert:key');
const CERT_KEY_CERT = conf.get('app:https_cert:crt');
const CA_CERTS = conf.get('app:https_cert:ca');
const rejectUnauthorized = booleanConf('app:https_cert:reject_unauthorized', true);

const graphqlMethodRestriction = (req, res, next) => {
  if (req.method === 'POST' || req.method === 'OPTIONS') {
    return next();
  }
  res.set('Allow', 'POST, OPTIONS');
  return res.status(405).json({
    name: 'MethodNotAllowedError',
    message: 'Method Not Allowed. Use POST for GraphQL requests.',
  });
};

export const extractWsSessionContext = async (context) => {
  const req = context.extra.request;
  const webSocket = context.extra.socket;
  // Run every time the client sends a subscription request. The session was read once for the socket
  // when it connected (onWsSessionConnect), only its existence is checked here: an ended session closes the socket.
  // The user is read from the cache, so a change of its groups, organizations or capabilities applies to the next subscription.
  const wsSession = req.session;
  if (wsSession?.user) {
    await assertWsSessionStored(webSocket, req.sessionID);
    const sessionContext = executionContext('api');
    const origin = {
      socket: 'subscription',
      ip: webSocket._socket.remoteAddress,
      user_id: wsSession.user?.id,
      group_ids: wsSession.user?.groups?.map((g) => g.internal_id) ?? [],
      organization_ids: wsSession.user?.organizations?.map((o) => o.internal_id) ?? [],
    };
    // A subscription is authenticated by the session as well: its maximum lifetime applies.
    // It is only checked when a subscription is requested: a subscription already open when the session reaches
    // its maximum lifetime stays alive. This is accepted, as the next HTTP request of the front then fails and sends
    // the user back to the login page, which closes the WebSocket. The check compares dates only, so it also works
    // with the copy of the session this connection keeps since it connected.
    // The subscription is only refused here, the session is not ended: the activity listener ignores the actions
    // of a subscription, so a logout published from here would never be recorded. The next HTTP request ends the
    // session and records the logout.
    if (isSessionOverMaxLifetime(wsSession.user)) {
      throw ForbiddenAccess('User must be authenticated');
    }
    const resolvedUser = await resolveSessionUser(sessionContext, wsSession, wsSession.user);
    if (resolvedUser) {
      // The users cache holds the current expiry: a cleared or renewed date wins over the one kept in the session
      const platformUsers = await getEntitiesMapFromCache(sessionContext, SYSTEM_USER, ENTITY_TYPE_USER);
      const cached = platformUsers.get(wsSession.user.id);
      sessionContext.user = { ...resolvedUser, password_valid_until: sessionPasswordValidUntil(wsSession.user, cached), origin };
      // A session that must change its expired password cannot subscribe (see createSubscriptionServerOptions)
      sessionContext.password_change_required = isPasswordExpired(sessionContext.user, { localPassword: isLocalPasswordSession(wsSession) });
      sessionContext.batch = computeLoaders(sessionContext, sessionContext.user);
      return sessionContext;
    }
  }
  throw ForbiddenAccess('User must be authenticated');
};

// graphql-ws onConnect: a socket without a valid session, or whose session is being logged out
// (the presence refuses it), is closed before any subscription. Like onWsSessionConnect, the refusal
// closes with 4401: the 4403 graphql-ws sends for a false return would make the client retry.
export const onWsConnect = async (ctx) => {
  if (!(await onWsSessionConnect(ctx))) {
    return false;
  }
  if ((await onSessionPresenceConnect(ctx)) === false) {
    ctx.extra.socket.close(WS_CLOSE_UNAUTHORIZED, 'Unauthorized');
    return false;
  }
  return true;
};

// Like express does for every http request, give the upgrade request the express request API
// (ip resolved behind the trusted proxies, header()...), and track the subscriptions of the socket.
export const onWsConnection = (requestPrototype) => (socket, request) => {
  Object.setPrototypeOf(request, requestPrototype);
  trackSubscriptionSocket(socket);
};

// graphql-ws calls onClose for every connection, which ends the tracking of the socket
export const onWsClose = (ctx) => {
  closeSubscriptionSocket(ctx.extra.socket);
  return onSessionPresenceClose(ctx);
};

const createHttpServer = async () => {
  logApp.info('[INIT] Configuring HTTP/HTTPS server');
  const app = express();
  // Disable the X-Powered-By header to avoid leaking framework information.
  app.disable('x-powered-by');
  // Request id first, so every response carries it, the rate limited ones included.
  app.use(requestIdMiddleware);
  // Trusted proxies before every middleware and route reading the client IP address, protocol or host
  configureTrustedProxies(app);
  // Rate limiter must be registered before the other middlewares so it applies to all requests including /graphql
  // Even before session so it avoid creating session on rate limited requests.
  app.use(rateLimit(buildRateLimiterOptions()));
  app.use(await getSessionMiddleware());
  app.use(passport.initialize({}));
  const { schema, apolloServer, protection } = createApolloServer();
  let httpServer;
  if (CERT_KEY_PATH && CERT_KEY_CERT) {
    try {
      logApp.info('[INIT] Configuring SSL for HTTPS server.');
      const key = loadCert(CERT_KEY_PATH);
      const cert = loadCert(CERT_KEY_CERT);
      const ca = CA_CERTS.map((path) => loadCert(path));
      const executeContext = executionContext('createHttpServer');
      const settings = await getSettings(executeContext);
      const requestCert = settings.cert_auth?.enabled;
      const passphrase = conf.get('app:https_cert:passphrase');
      const options = { key, cert, passphrase, requestCert, rejectUnauthorized, ca };
      httpServer = https.createServer(options, app);
      logApp.info('[INIT] HTTPS server initialization done.');
    } catch (e) {
      logApp.error('[INIT] HTTPS server cannot start, please verify app.https_cert and other configurations', { cause: e });
    }
  } else {
    httpServer = http.createServer(app);
    logApp.info('[INIT] HTTP server initialization done.');
  }
  httpServer.setTimeout(REQ_TIMEOUT || MIN_20);
  const keepAliveTimeout = applyKeepAliveTimeout(httpServer);
  logApp.info(`[INIT] HTTP server keep-alive timeout set to ${keepAliveTimeout}ms`);
  // subscriptionServer
  const wsServer = new WebSocketServer({
    server: httpServer,
    path: `${basePath}/graphql`,
  });
  wsServer.on('error', (e) => {
    throw e;
  });
  // Registered before the graphql-ws listener
  wsServer.on('connection', onWsConnection(app.request));
  const serverCleanup = useServer({
    ...createSubscriptionServerOptions({ schema, protection, context: extractWsSessionContext }),
    onConnect: onWsConnect,
    onClose: onWsClose,
  }, wsServer);

  apolloServer.addPlugin(ApolloServerPluginDrainHttpServer({ httpServer }));
  apolloServer.addPlugin({
    async serverWillStart() {
      return {
        async drainServer() {
          await serverCleanup.dispose();
        },
        async renderLandingPage() {
          const html = `
            <!DOCTYPE html>
            <html>
            <head>
              <script>
                location.replace('${basePath}/public/graphql');
              </script>
            </head>
            </html>`;
          return { html };
        },
      };
    },
  });
  await apolloServer.start();

  const requestSizeLimit = getMaxPayloadBodySize();
  app.use(express.json({ limit: requestSizeLimit }));
  const uploadFileSizeLimit = nconf.get('app:max_upload_file_size') || DEFAULT_MAX_UPLOAD_FILE_SIZE;
  const uploadMaxFiles = nconf.get('app:max_upload_files') || DEFAULT_MAX_UPLOAD_FILES;
  const graphqlUpload = graphqlUploadExpress(buildGraphqlUploadOptions(requestSizeLimit, uploadFileSizeLimit, uploadMaxFiles));
  // IP whitelist middleware — must be after session middleware to detect session-based auth
  app.use(`${basePath}/graphql`, ipWhitelistMiddleware);
  app.use(`${basePath}/graphql`, graphqlMethodRestriction);
  app.use((req, res, next) => {
    // Skip graphql-upload for chatbot routes (they handle multipart themselves via Busboy)
    if (req.path.startsWith(`${basePath}/chatbot/`)) {
      return next();
    }
    return graphqlUpload(req, res, (uploadError) => {
      // Body not following the graphql multipart request spec, or not parsable as multipart at all:
      // answer the caller, do not 500.
      const error = normalizeUploadError(uploadError);
      if (error && isClientRequestError(error)) {
        logMalformedRequest(req, error, 'Malformed graphql request call');
        const { status, body } = clientErrorResponse(error);
        // graphql-upload patches res.send to wait for the request to close, and busboy can throw
        // before the body is piped, so it has to be drained here or the answer never flushes.
        req.resume();
        return res.status(status).send(body);
      }
      return next(error);
    });
  });
  app.use(
    `${basePath}/graphql`,
    cors({ origin: basePath }),
    json(),
    expressMiddleware(apolloServer, {
      app,
      path: `${basePath}/graphql`,
      context: ({ req, res }) => createGraphqlContext(req, res),
    }),
  );
  const { sseMiddleware } = await createApp(app, schema);
  return { httpServer, sseMiddleware };
};

const listenServer = async () => {
  return new Promise((resolve, reject) => {
    try {
      const serverPromise = createHttpServer();
      serverPromise.then(({ httpServer, sseMiddleware }) => {
        httpServer.on('close', () => {
          sseMiddleware.shutdown();
        });
        const server = httpServer.listen(PORT);
        resolve({ server });
      }).catch((reason) => {
        logApp.error('Http listen server error', { cause: reason });
      });
    } catch (e) {
      logApp.error('Http listen server fail', { cause: e });
      reject(e);
    }
  });
};

const stopServer = async ({ server }) => {
  return new Promise((resolve) => {
    server.close(() => {
      resolve();
    });
    server.emit('close'); // force server close
  });
};

const initHttpServer = () => {
  let server;
  return {
    start: async () => {
      server = await listenServer();
    },
    shutdown: async () => {
      if (server) {
        await stopServer(server);
      }
    },
  };
};
const httpServer = initHttpServer();

export default httpServer;
