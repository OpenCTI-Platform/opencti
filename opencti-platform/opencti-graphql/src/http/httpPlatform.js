import { readFile } from 'node:fs/promises';
import express from 'express';
import passport from 'passport';
import bodyParser from 'body-parser';
import compression, { filter as compressionFilter } from 'compression';
import helmet from 'helmet';
import nconf from 'nconf';
import { marked } from 'marked';
import validator from 'validator';
import ZipEncrypted from 'archiver-zip-encrypted';
import { create as createContentDisposition } from 'content-disposition';
import { printSchema } from 'graphql';
import { basePath, DEV_MODE, ENABLED_UI, logApp, OPENCTI_SESSION, PLATFORM_VERSION, AUTH_PAYLOAD_BODY_SIZE } from '../config/conf';
import { sessionAuthenticateUser, userWithOrigin } from '../modules/user/user-domain';
import { checkIpWhitelistForRequest } from './ipWhitelistMiddleware';
import { getXtmJwks } from '../domain/xtm-auth';
import { getXtmHubJwks } from '../modules/xtm/hub/xtm-hub-key';
import { downloadFile, getFileContent } from '../database/raw-file-storage';
import { FILE_NOT_FOUND_MESSAGE, loadFile } from '../database/file-storage';
import { DEFAULT_INVALID_CONF_VALUE, executionContext, SYSTEM_USER } from '../utils/access';
import { ENTITY_TYPE_SETTINGS } from '../schema/internalObject';
import { getEntityFromCache } from '../database/cache';
import { isEmptyField, isNotEmptyField } from '../database/utils';
import { buildContextDataForFile, publishUserAction } from '../listener/UserActionListener';
import { internalLoadById } from '../database/middleware-loader';
import { delUserContext } from '../database/redis';
import { getPlatformHealthStatus, getPlatformUsageMetrics } from '../telemetry/platformHealthMetrics';
import createSseMiddleware from '../graphql/sseMiddleware';
import initHttpMaps from './httpMaps';
import initTaxiiApi from './httpTaxii';
import initHttpRollingFeeds from './httpRollingFeed';
import { createAuthenticatedContext } from './httpAuthenticatedContext';
import { checkDraftInContext } from './httpServer-draft';
import {
  extractRefererPathFromReq,
  extractSafeRedirectFromReq,
  sanitizeReferer,
  setCookieError,
  decodeOidcState,
  errorBody,
  errorResponse,
  getRequestId,
  isClientRequestError,
  logMalformedRequest,
  isResponseWorthCompressing,
} from './httpUtils';
import {
  getChatbotConfig,
  getChatbotAgents,
  postChatbotSession,
  getChatbotSessions,
  deleteChatbotSession,
  postChatbotMessage,
  postChatbotMessageSteer,
  postChatbotUpload,
  getChatbotFileDownload,
  getChatbotArtifact,
  postChatbotArtifactDownload,
  postAgentMessage,
  postAgentMessageStream,
  getLegacyChatbotProxy,
  postChatbotMessageApprove,
  postChatbotMessageCancel,
  getChatbotPendingApprovals,
  getChatbotConversationEvents,
  getChatbotPrompts,
  getChatbotQuota,
  postChatbotMessageFeedback,
  deleteChatbotMessageFeedback,
} from './httpChatbotProxy';
import { AuthType, PROVIDERS } from '../modules/authenticationProvider/providers-configuration';
import { CERT_PROVIDER } from '../modules/authenticationProvider/provider-cert';
import { HEADERS_PROVIDER } from '../modules/authenticationProvider/provider-headers';
import { AuthenticationProviderError } from '../modules/authenticationProvider/providers-logger';
import { findProviderStrategy, isSamlStrategy } from '../modules/authenticationProvider/providers-strategy';
import { buildDefaultHelmetParameters, buildPublicHelmetParameters } from './httpUtils';
import { AuthenticationFailure, RESOURCE_NOT_FOUND_ERROR, ResourceNotFoundError } from '../config/errors';
import { getMaxPayloadBodySize } from './httpConfig';
import { CATALOG_LOGO_VIEW_PATH, handleCatalogLogoViewRequest } from '../modules/catalog/catalog-http';
import { postXtmOneFlowCallback, XTM_ONE_FLOW_CALLBACK_PATH } from '../modules/playbook/components/xtm-one-flow-callback';

const publicDir = DEV_MODE ? '../opencti-front/dist' : 'public';

// The passport routes serve the redirect-based providers (SSO) only: the form providers are served by the login form
const isServedByPassportRoutes = (provider) => PROVIDERS.some((p) => p.provider === provider && p.type === AuthType.AUTH_SSO);

const publishFileDownload = async (executeContext, auth, file) => {
  const { filename, entity_id } = file.metaData;
  const entity = entity_id ? await internalLoadById(executeContext, auth, entity_id) : undefined;
  const data = buildContextDataForFile(entity, file.id, filename);
  await publishUserAction({
    user: auth,
    event_type: 'file',
    event_access: 'extended',
    event_scope: 'download',
    context_data: data,
  });
};

const publishFileRead = async (executeContext, auth, file) => {
  const { filename, entity_id } = file.metaData;
  const entity = entity_id ? await internalLoadById(executeContext, auth, entity_id) : undefined;
  const data = buildContextDataForFile(entity, file.id, filename);
  await publishUserAction({
    user: auth,
    event_type: 'file',
    event_access: 'extended',
    event_scope: 'read',
    context_data: data,
  });
};

// One 404 body for every missing or restricted file, so the response does not reveal whether the file exists.
const sendFileNotFound = (res) => {
  res.status(404).send({ status: 'error', error: FILE_NOT_FOUND_MESSAGE, request_id: getRequestId(res) });
};

// The file is indexed but its content is missing from the object storage.
const sendMissingStorageFile = (res, fileId) => {
  logApp.warn('[FILE STORAGE] Indexed file is missing from storage', { fileId });
  sendFileNotFound(res);
};

// A missing or restricted file is a 404, any other failure is a 503.
const sendStorageError = (res, e, message) => {
  if (e?.extensions?.code === RESOURCE_NOT_FOUND_ERROR) {
    logApp.warn('[FILE STORAGE] File not found or restricted', { filename: e.extensions.data?.filename, request_id: getRequestId(res) });
    sendFileNotFound(res);
    return;
  }
  setCookieError(res, e.message);
  logApp.error(message, { cause: e, request_id: getRequestId(res) });
  res.status(503).send(errorBody(res, e));
};

// Express already percent-decodes the route params: decoding them again would corrupt file names
// that contain a literal percent sequence (e.g. "%22" in an exported file name).
// But `file_fetch` (sent to connectors) and the sync uris are the stored id as is, so a name holding a
// literal percent sequence reaches us as the HTTP client escaped it (space, accents), with that sequence
// untouched: Express then decodes "%22" into '"'. When no file has the decoded name, fall back to the
// wire segments where only what a client escapes on its own (space and non-ASCII characters) is decoded.
const decodeClientEscapes = (segment) => segment.replace(/%20|(?:%[89A-F][0-9A-F])+/gi, (escaped) => {
  try {
    return decodeURIComponent(escaped);
  } catch {
    return escaped;
  }
});

const rawStoragePath = (req, count) => {
  const segments = (req.path ?? '').split('/').filter((segment) => segment !== '');
  return count > 0 && segments.length >= count ? segments.slice(-count).map(decodeClientEscapes).join('/') : undefined;
};

const loadStorageFile = async (context, req) => {
  const fileParts = req.params.file ?? [];
  const file = fileParts.join('/');
  try {
    return await loadFile(context, context.user, file);
  } catch (e) {
    const rawFile = rawStoragePath(req, fileParts.length);
    if (e?.extensions?.code === RESOURCE_NOT_FOUND_ERROR && rawFile && rawFile !== file) {
      return loadFile(context, context.user, rawFile);
    }
    throw e;
  }
};

// -- File download
export const handleStorageGet = async (req, res) => {
  // Opened before the activity is published: release it if anything fails before it is consumed.
  let stream;
  try {
    const context = await createAuthenticatedContext(req, res, 'storage_get');
    if (!context.user) {
      res.sendStatus(403);
      return;
    }
    // This route doesn't go through the GraphQL `checkDraftInContext` middleware,
    // so validate the draft context explicitly before it is used to resolve the file.
    await checkDraftInContext(context);
    const data = await loadStorageFile(context, req);
    stream = await downloadFile(data.id);
    if (!stream) {
      sendMissingStorageFile(res, data.id);
      return;
    }
    // If file is attach to a specific instance, we need to contr
    await publishFileDownload(context, context.user, data);
    res.attachment(data.id);
    stream.pipe(res);
  } catch (e) {
    stream?.destroy();
    sendStorageError(res, e, 'Error getting storage get file');
  }
};

// -- File view
export const handleStorageView = async (req, res) => {
  // Opened before the activity is published: release it if anything fails before it is consumed.
  let stream;
  try {
    const context = await createAuthenticatedContext(req, res, 'storage_view');
    if (!context.user) {
      res.sendStatus(403);
      return;
    }
    // This route doesn't go through the GraphQL `checkDraftInContext` middleware,
    // so validate the draft context explicitly before it is used to resolve the file.
    await checkDraftInContext(context);
    const data = await loadStorageFile(context, req);
    stream = await downloadFile(data.id);
    if (!stream) {
      sendMissingStorageFile(res, data.id);
      return;
    }
    await publishFileRead(context, context.user, data);
    res.set('Content-disposition', createContentDisposition(data.name, { type: 'inline' }));
    res.set('Content-Security-Policy', 'sandbox');
    res.set('Cache-Control', 'private, no-cache, no-store, must-revalidate');
    res.set('Pragma', 'no-cache');
    if (data.metaData.mimetype === 'text/html') {
      res.set('Content-type', 'text/html; charset=utf-8');
    } else {
      res.set('Content-type', data.metaData.mimetype);
    }
    stream.pipe(res);
  } catch (e) {
    stream?.destroy();
    sendStorageError(res, e, 'Error getting storage view file');
  }
};

// -- Embedded file loader
export const handleStorageViewEmbedded = async (req, res) => {
  // Opened before the activity is published: release it if anything fails before it is consumed.
  let stream;
  try {
    // Express already percent-decodes the params: decoding again would corrupt a name with a literal "%22".
    const [_, id, __, filename] = Object.values(req.params);

    const context = await createAuthenticatedContext(req, res, 'storage_view_embedded');
    if (!context.user) {
      res.sendStatus(403);
      return;
    }
    // This route doesn't go through the GraphQL `checkDraftInContext` middleware,
    // so validate the draft context explicitly before it is used to resolve entities/files.
    await checkDraftInContext(context);
    const element = await internalLoadById(context, context.user, id);
    // Undefined when the parent entity does not exist or is hidden by markings
    if (!element) {
      throw ResourceNotFoundError(FILE_NOT_FOUND_MESSAGE, { filename });
    }

    const file = `embedded/${element.entity_type}/${id}/${filename}`;
    const data = await loadFile(context, context.user, file);
    stream = await downloadFile(data.id);
    if (!stream) {
      sendMissingStorageFile(res, data.id);
      return;
    }
    await publishFileRead(context, context.user, data);
    res.set('Content-disposition', createContentDisposition(data.name, { type: 'inline' }));
    res.set('Content-Security-Policy', 'sandbox');
    res.set('Cache-Control', 'private, no-cache, no-store, must-revalidate');
    res.set('Pragma', 'no-cache');
    if (data.metaData.mimetype === 'text/html') {
      res.set('Content-type', 'text/html; charset=utf-8');
    } else {
      res.set('Content-type', data.metaData.mimetype);
    }
    stream.pipe(res);
  } catch (e) {
    stream?.destroy();
    sendStorageError(res, e, 'Error getting storage view file');
  }
};

// -- Pdf view
export const handleStorageHtml = async (req, res) => {
  try {
    const context = await createAuthenticatedContext(req, res, 'storage_html');
    if (!context.user) {
      res.sendStatus(403);
      return;
    }
    // This route doesn't go through the GraphQL `checkDraftInContext` middleware,
    // so validate the draft context explicitly before it is used to resolve the file.
    await checkDraftInContext(context);
    const data = await loadStorageFile(context, req);
    const { mimetype } = data.metaData;
    if (mimetype === 'text/markdown') {
      const markDownData = await getFileContent(data.id);
      const html = marked(markDownData);
      await publishFileRead(context, context.user, data);
      res.set('Content-Security-Policy', 'sandbox');
      res.set('Cache-Control', 'private, no-cache, no-store, must-revalidate');
      res.send(html);
    } else {
      res.send('Unsupported file type');
    }
  } catch (e) {
    sendStorageError(res, e, 'Error getting html file');
  }
};

// -- Encrypted view
export const handleStorageEncrypted = async (req, res) => {
  // Opened before the activity is published: release it if anything fails before it is consumed.
  let stream;
  try {
    const context = await createAuthenticatedContext(req, res, 'storage_encrypted');
    if (!context.user) {
      res.sendStatus(403);
      return;
    }
    // This route doesn't go through the GraphQL `checkDraftInContext` middleware,
    // so validate the draft context explicitly before it is used to resolve the file.
    await checkDraftInContext(context);
    const data = await loadStorageFile(context, req);
    const { metaData: { filename } } = data;
    stream = await downloadFile(data.id);
    if (!stream) {
      sendMissingStorageFile(res, data.id);
      return;
    }
    await publishFileDownload(context, context.user, data);
    const archive = ZipEncrypted({ zlib: { level: 8 }, encryptionMethod: 'aes256', password: nconf.get('app:artifact_zip_password') });
    archive.append(stream, { name: filename });
    await archive.finalize();
    res.attachment(`${filename}.zip`);
    archive.pipe(res);
  } catch (e) {
    stream?.destroy();
    sendStorageError(res, e, 'Error getting encrypted file');
  }
};

export const shouldIncludeHealthDetails = (configAccessKey, detailsQueryParam) => {
  return configAccessKey !== 'public' && String(detailsQueryParam ?? '').toLowerCase() === 'true';
};

const createApp = async (app, schema) => {
  // Init the http server
  if (DEV_MODE) {
    app.set('json spaces', 2);
  }

  // Configure server security
  const publicSecurityMiddleware = helmet(buildPublicHelmetParameters());
  const defaultSecurityMiddleware = helmet(buildDefaultHelmetParameters());

  app.use((req, res, next) => {
    const urlString = req.url;
    if (urlString && (urlString.startsWith(`${basePath}/public`))) {
      publicSecurityMiddleware(req, res, next);
    } else {
      defaultSecurityMiddleware(req, res, next);
    }
  });

  // -- robots.txt: disallow all crawlers on every path
  app.get(`${basePath}/robots.txt`, (_req, res) => {
    res.type('text/plain');
    res.set('Cache-Control', 'public, max-age=86400');
    res.send('User-agent: *\nDisallow: /\n');
  });

  // complement the <meta name="robots" tag in index.html
  app.use((_req, res, next) => {
    res.set('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet, noimageindex');
    next();
  });

  app.use(compression({
    filter: (req, res) => isResponseWorthCompressing(res) && compressionFilter(req, res),
  }));

  if (ENABLED_UI) {
    // -- Serves frontend assets resources generated by Vite
    app.use(`${basePath}/assets`, express.static(`${publicDir}/assets`));

    initHttpMaps(app);
  }

  const requestSizeLimit = getMaxPayloadBodySize();
  app.use(express.json({ limit: requestSizeLimit }));

  const sseMiddleware = createSseMiddleware();
  sseMiddleware.applyMiddleware({ app });

  // -- Init Taxii rest api
  initTaxiiApi(app);

  // -- Init rolling feeds rest api
  initHttpRollingFeeds(app);

  // -- Init XTM cross-platform auth api (JWKS endpoint, public, no authentication required)
  app.get(`${basePath}/xtm/auth/jwks`, async (_req, res) => {
    try {
      const jwks = await getXtmJwks();
      res.set('Content-Type', 'application/json');
      res.set('Cache-Control', 'public, max-age=3600'); // 1 hour cache
      res.json(jwks);
    } catch (e) {
      logApp.error('[XTM_AUTH] Error serving JWKS', { cause: e });
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  app.get(`${basePath}/xtm/hub/jwks`, async (_req, res) => {
    try {
      const jwks = await getXtmHubJwks();
      res.set('Content-Type', 'application/json');
      res.set('Cache-Control', 'public, max-age=300'); // 5 minutes cache
      res.json(jwks);
    } catch (e) {
      logApp.error('[XTM_HUB] Error serving JWKS', { cause: e });
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  // -- API schema
  app.get(`${basePath}/schema`, async (req, res) => {
    const context = await createAuthenticatedContext(req, res, 'schema_get');
    if (!context.user) {
      res.sendStatus(403);
      return;
    }
    res.set('Cache-Control', 'private, max-age=3600'); // 1 hour cache, client only: the response requires authentication
    res.set('Vary', 'X-OPENCTI-SCHEMA-VARY-CACHE'); // Way for client to invalidate cache
    res.json({ version: PLATFORM_VERSION, schema: printSchema(schema) });
  });

  // -- File download
  app.get(`${basePath}/storage/get/*file`, handleStorageGet);

  // -- File view
  app.get(`${basePath}/storage/view/*file`, handleStorageView);

  // -- Catalog logo view
  app.get(`${basePath}${CATALOG_LOGO_VIEW_PATH}`, handleCatalogLogoViewRequest);

  // -- embedded loader
  const uuidPattern = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
  const embeddedFileGetPath = new RegExp(`${basePath}/(.*)/(${uuidPattern})/(.*)embedded/(.*)$`, 'i');
  app.get(embeddedFileGetPath, handleStorageViewEmbedded);

  // -- Pdf view
  app.get(`${basePath}/storage/html/*file`, handleStorageHtml);

  // -- Encrypted view
  app.get(`${basePath}/storage/encrypted/*file`, handleStorageEncrypted);

  // -- Client HTTPS Cert login custom strategy
  app.get(`${basePath}/auth/cert`, async (req, res) => {
    try {
      await CERT_PROVIDER.reqLoginHandler(req, res);
    } catch (e) {
      setCookieError(res, e.message);
      logApp.error('Error auth by cert', { cause: e, request_id: getRequestId(res) });
      res.status(503).send(errorBody(res, e));
    }
  });

  // -- Client HEADERS Cert login custom strategy
  app.get(`${basePath}/auth/headers`, async (req, res) => {
    try {
      await HEADERS_PROVIDER.reqLoginHandler(req, res);
    } catch (e) {
      setCookieError(res, e.message);
      logApp.error('Error auth by headers', { cause: e, request_id: getRequestId(res) });
      res.status(503).send(errorBody(res, e));
    }
  });

  // Logout
  app.get(`${basePath}/logout`, async (req, res) => {
    try {
      const referer = extractSafeRedirectFromReq(req);
      const provider = req.session.session_provider;
      const { user } = req.session;
      if (user) {
        const withOrigin = userWithOrigin(req, user);
        await publishUserAction({
          user: withOrigin,
          event_type: 'authentication',
          event_access: 'administration',
          event_scope: 'logout',
          context_data: undefined,
        });
        await delUserContext(user);
        res.clearCookie(OPENCTI_SESSION);
        let providerCache = PROVIDERS.find((conf) => conf.provider === provider);
        logApp.debug(`[LOGOUT] checking remote logout for ${provider}`, { providerCache });
        req.session.destroy(() => {
          const strategy = passport._strategy(provider);
          if (strategy && providerCache) {
            if (providerCache.logout_remote === true) {
              if (strategy.logout) {
                logApp.debug('[LOGOUT] requesting remote logout using authentication strategy parameters.');
                req.user = user; // Needed for passport
                strategy.logout(req, (error, request) => {
                  // When logout is implemented for strategy
                  if (error) {
                    setCookieError(res, 'Error generating logout uri');
                    logApp.error('Error generating logout uri', { cause: error, request_id: getRequestId(res) });
                    res.status(503).send(errorBody(res, error));
                  } else {
                    logApp.debug('[LOGOUT] Remote logout ok');
                    res.redirect(request);
                  }
                });
              } else {
                logApp.info('[LOGOUT] No remote logout implementation found in strategy.');
                res.redirect(referer);
              }
            } else {
              logApp.debug('[LOGOUT] OpenCTI logout only, remote logout on IDP not requested.');
              res.redirect(referer);
            }
          } else if (HEADERS_PROVIDER && provider === HEADERS_PROVIDER.provider) {
            res.redirect(HEADERS_PROVIDER.logout_uri ?? referer);
          } else {
            res.redirect(referer);
          }
        });
      } else {
        res.redirect(referer);
      }
    } catch (e) {
      setCookieError(res, e.message);
      logApp.error('Error logout', { cause: e, request_id: getRequestId(res) });
      res.status(503).send(errorBody(res, e));
    }
  });

  // Unknown, disabled or form provider on the login route: a client-side outcome, the provider identifier comes from the URL
  const rejectUnknownProvider = (res, provider) => {
    setCookieError(res, `Unknown authentication provider '${provider}'`);
    logApp.warn('Unknown authentication provider', { provider });
    res.status(404).send({ status: 'error' });
  };

  // -- Passport login
  app.get(`${basePath}/auth/:provider`, (req, res, next) => {
    const { provider } = req.params;
    try {
      const strategy = isServedByPassportRoutes(provider) ? findProviderStrategy(provider) : undefined;
      if (!strategy) {
        rejectUnknownProvider(res, provider);
        return;
      }

      const referer = extractRefererPathFromReq(req);

      const isSaml = isSamlStrategy(strategy);

      if (!isSaml) {
        // For openid / oauth, session is required so we can use it
        req.session.referer = referer;
      }

      // For SAML, no session is required, referer will be send back through RelayState
      return passport.authenticate(
        provider,
        isSaml ? { additionalParams: { RelayState: referer } } : {},
        (err) => {
          if (err) {
            const authLogger = strategy.logger;
            if (authLogger) {
              authLogger.error('Callback processing error', { err }, err);
            }
          }
          setCookieError(res, err?.message);
          next(err);
        },
      )(req, res, next);
    } catch (e) {
      setCookieError(res, e.message);
      logApp.error('Error auth provider', { cause: e, provider, request_id: getRequestId(res) });
      res.status(503).send(errorBody(res, e));
    }
  });

  // -- Passport callback
  // -- Default limit is '100kb' based on https://expressjs.com/en/resources/middleware/body-parser.html
  const urlencodedParser = AUTH_PAYLOAD_BODY_SIZE ? bodyParser.urlencoded({ extended: true, limit: AUTH_PAYLOAD_BODY_SIZE }) : bodyParser.urlencoded({ extended: true });
  app.all(`${basePath}/auth/:provider/callback`, urlencodedParser, async (req, res, next) => {
    const { provider } = req.params;
    const strategy = isServedByPassportRoutes(provider) ? findProviderStrategy(provider) : undefined;

    const callbackLogin = () => new Promise((accept, reject) => {
      passport.authenticate(
        provider,
        {},
        (err, user) => {
          if (err || !user) {
            const authLogger = strategy.logger;
            if (authLogger) {
              authLogger.error('Callback login error', { err }, err);
            } else {
              logApp.error('Error auth provider login', { cause: err, provider });
            }
            reject(err);
          } else {
            accept(user);
          }
        })(req, res, next);
    });

    try {
      // Unknown, disabled or form provider: the browser comes back from the IdP, so it gets the login page with an error
      if (!strategy) {
        logApp.warn('Unknown authentication provider', { provider });
        throw AuthenticationFailure();
      }
      const context = executionContext(`${provider}_strategy`);
      const logged = await callbackLogin();
      // Check the IP whitelist before the session login: a rejected login must never be authenticated,
      // nor reset the local authentication lockout of the user
      const ipBlocked = await checkIpWhitelistForRequest(req, logged.id);
      if (ipBlocked) {
        setCookieError(res, 'Your IP address is not allowed to access this platform');
      } else {
        await sessionAuthenticateUser(context, req, logged, provider);
      }
    } catch (err) {
      if (err instanceof AuthenticationProviderError) {
        setCookieError(res, err.message);
      } else {
        setCookieError(res, 'Invalid authentication, please ask your administrator');
      }
    } finally {
      // Retrieve the application state (referer) relayed through the auth flow:
      // 1. SAML: RelayState is sent as a body parameter
      // 2. OIDC (v6): referer is encoded in the OAuth state query parameter
      // 3. Fallback: session-based referer (backward compatibility)
      const referer = req.body?.RelayState ?? decodeOidcState(req.query?.state)?.referer ?? req.session.referer;
      const sanitizedReferer = sanitizeReferer(referer, req);
      res.redirect(sanitizedReferer);
    }
  });

  // -- Healthcheck
  app.get(`${basePath}/health`, async (req, res) => {
    try {
      res.set('Cache-Control', 'private, no-cache, no-store, must-revalidate');
      const configAccessKey = nconf.get('app:health_access_key');
      if (configAccessKey === DEFAULT_INVALID_CONF_VALUE || isEmptyField(configAccessKey)) {
        res.status(401).send({ status: 'unauthorized' });
      } else {
        const { health_access_key: access_key } = req.query;
        if (configAccessKey === 'public' || configAccessKey === access_key) {
          // State is refreshed by the platform health monitor, never probed per request.
          const { initialized, isHealthy, failures, dependencies } = getPlatformHealthStatus();
          // Naming which dependency is down is disclosure, so it follows the same gate as the usage metrics.
          const withDetails = shouldIncludeHealthDetails(configAccessKey, req.query?.details);
          if (!initialized) {
            res.status(503).send({ status: 'error', error: 'Health monitoring not initialized yet' });
          } else if (!isHealthy) {
            // The failures carry the raw error of each dependency (hosts, ports): only the operator asking
            // for the details with the access key gets them, the health monitor logs them anyway.
            const error = withDetails ? failures.join(', ') : 'Some dependencies are unavailable';
            res.status(503).send({ status: 'error', error, ...(withDetails ? { dependencies } : {}) });
          } else if (withDetails) {
            const { es_used_size, es_status, es_disk_used_percent, s3_used_size, queue_consumers } = getPlatformUsageMetrics();
            res.status(200).send({ status: 'success', dependencies, es_used_size, es_status, es_disk_used_percent, s3_used_size, queue_consumers });
          } else {
            res.status(200).send({ status: 'success' });
          }
        } else {
          res.status(401).send({ status: 'unauthorized' });
        }
      }
    } catch (e) {
      logApp.error('Error in health check', { cause: e, request_id: getRequestId(res) });
      res.status(503).send(errorBody(res, e));
    }
  });

  // -- Chatbot Proxy
  // Config endpoint is always available (frontend uses it to detect mode)
  app.get(`${basePath}/chatbot/config`, getChatbotConfig);
  // XTM One Platform Chat API routes (used when xtm_one_token is set)
  app.get(`${basePath}/chatbot/agents`, getChatbotAgents);
  app.post(`${basePath}/chatbot/sessions`, postChatbotSession);
  app.get(`${basePath}/chatbot/sessions`, getChatbotSessions);
  app.delete(`${basePath}/chatbot/sessions/:conversationId`, deleteChatbotSession);
  app.post(`${basePath}/chatbot/messages`, postChatbotMessage);
  app.post(`${basePath}/chatbot/messages/steer`, postChatbotMessageSteer);
  app.post(`${basePath}/chatbot/messages/cancel`, postChatbotMessageCancel);
  // Human-in-the-loop tool approval: the decision channel back into a turn
  // paused mid-answer, and the recovery read a reloaded page uses to get the
  // prompt (and the `tool_call_id`s a decision must name) back.
  app.post(`${basePath}/chatbot/messages/approve`, postChatbotMessageApprove);
  app.get(`${basePath}/chatbot/conversations/:conversationId/pending-approvals`, getChatbotPendingApprovals);
  app.get(`${basePath}/chatbot/conversations/:conversationId/events`, getChatbotConversationEvents);
  // Composer extras (prompt picker, quota indicator) and persisted thumbs
  // feedback on an answer.
  app.get(`${basePath}/chatbot/prompts`, getChatbotPrompts);
  app.get(`${basePath}/chatbot/quota`, getChatbotQuota);
  app.post(`${basePath}/chatbot/conversations/:conversationId/messages/:messageId/feedback`, postChatbotMessageFeedback);
  app.delete(`${basePath}/chatbot/conversations/:conversationId/messages/:messageId/feedback`, deleteChatbotMessageFeedback);
  app.post(`${basePath}/chatbot/upload`, postChatbotUpload);
  app.get(`${basePath}/chatbot/files/:fileId/download`, getChatbotFileDownload);
  app.get(`${basePath}/chatbot/artifacts/:kind/:artifactId`, getChatbotArtifact);
  app.post(`${basePath}/chatbot/artifacts/:kind/:artifactId/download`, postChatbotArtifactDownload);
  app.post(`${basePath}/chatbot/agent`, postAgentMessage);
  app.post(`${basePath}/chatbot/agent/stream`, postAgentMessageStream);
  // Legacy Flowise proxy (used when xtm_one_token is NOT set)
  app.post(`${basePath}/chatbot`, getLegacyChatbotProxy);

  // XTM One flow playbook step: the end of the flow run, authenticated by the
  // one-time token the step minted (no session, no API token).
  app.post(`${basePath}${XTM_ONE_FLOW_CALLBACK_PATH}`, postXtmOneFlowCallback);

  // Other routes - Render index.html
  app.get('*any', async (_, res) => {
    if (ENABLED_UI) {
      const context = executionContext('app_loading');
      const settings = await getEntityFromCache(context, SYSTEM_USER, ENTITY_TYPE_SETTINGS);
      const data = await readFile(`${publicDir}/index.html`, 'utf8');
      const settingsTitle = settings?.platform_title;
      const description = 'OpenCTI is an open source platform allowing organizations'
        + ' to manage their cyber threat intelligence knowledge and observables.';
      const settingFavicon = settings?.platform_favicon;
      const withOptionValued = data
        .replace(/%BASE_PATH%/g, basePath)
        .replace(/%APP_SCRIPT_SNIPPET%/g, nconf.get('app:script_snippet')?.trim() ?? '')
        .replace(/%APP_TITLE%/g, isNotEmptyField(settingsTitle) ? validator.escape(settingsTitle)
          : 'OpenCTI - Cyber Threat Intelligence Platform')
        .replace(/%APP_DESCRIPTION%/g, validator.escape(description))
        .replace(/%APP_FAVICON%/g, isNotEmptyField(settingFavicon) ? validator.escape(settingFavicon)
          : './assets/static/favicon.png');
      res.set('Cache-Control', 'private, no-cache, no-store, must-revalidate');
      res.set('Expires', '-1');
      res.set('Pragma', 'no-cache');
      res.send(withOptionValued);
    } else {
      res.status(503).send({ status: 'error', error: 'Interface is disabled by configuration' });
    }
  });

  // Any random unexpected request not GET
  app.use((_req, res, _next) => {
    res.status(404).send({ status: 'error', error: 'Path not found' });
  });

  // Error handling
  app.use((err, req, res, _next) => {
    // graphql-upload patches res.send to wait for the request to close; no-op otherwise. Must
    // cover the 500 below too, or an unread multipart body holds that answer back the same way.
    req.resume();
    const requestId = getRequestId(res);
    const { status, body } = errorResponse(err, requestId);
    if (isClientRequestError(err)) {
      logMalformedRequest(req, err);
    } else {
      logApp.error('Http call interceptor fail', { cause: err, referer: req.headers?.referer, request_id: requestId });
    }
    // The stack only helps a developer running the platform locally.
    res.status(status).send(DEV_MODE && status === 500 ? { ...body, error: err.stack } : body);
  });

  return { sseMiddleware };
};

export default createApp;
