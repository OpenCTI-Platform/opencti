import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import nconf from 'nconf';
import express from 'express';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import passport from 'passport';
import * as platformHealthMetrics from '../../../src/telemetry/platformHealthMetrics';
import * as conf from '../../../src/config/conf';
import createApp, {
  handleStorageGet,
  handleStorageView,
  handleStorageViewEmbedded,
  handleStorageHtml,
  handleStorageEncrypted,
  shouldIncludeHealthDetails,
} from '../../../src/http/httpPlatform';
import { sanitizeReferer } from '../../../src/http/httpUtils';
import { ResourceNotFoundError } from '../../../src/config/errors';
import { getBaseUrl, logApp } from '../../../src/config/conf';
import { createAuthenticatedContext } from '../../../src/http/httpAuthenticatedContext';
import { checkDraftInContext } from '../../../src/http/httpServer-draft';
import { checkIpWhitelistForRequest } from '../../../src/http/ipWhitelistMiddleware';
import { downloadFile } from '../../../src/database/raw-file-storage';
import { loadFile } from '../../../src/database/file-storage';
import { internalLoadById } from '../../../src/database/middleware-loader';
import { publishUserAction } from '../../../src/listener/UserActionListener';
import { sessionAuthenticateUser } from '../../../src/modules/user/user-domain';
import { AuthenticationProviderError } from '../../../src/modules/authenticationProvider/providers-logger';
import { AuthType, EnvStrategyType, PROVIDERS, type ProviderConfiguration } from '../../../src/modules/authenticationProvider/providers-configuration';
import { getXtmHubJwks } from '../../../src/modules/xtm/hub/xtm-hub-key';

vi.mock('../../../src/modules/xtm/hub/xtm-hub-key', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, getXtmHubJwks: vi.fn() };
});
vi.mock('../../../src/http/ipWhitelistMiddleware', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, checkIpWhitelistForRequest: vi.fn() };
});
vi.mock('../../../src/modules/user/user-domain', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, sessionAuthenticateUser: vi.fn() };
});
vi.mock('../../../src/http/httpAuthenticatedContext', () => ({
  createAuthenticatedContext: vi.fn(),
}));
vi.mock('../../../src/http/httpServer-draft', () => ({
  checkDraftInContext: vi.fn(),
}));
vi.mock('../../../src/database/raw-file-storage', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, downloadFile: vi.fn() };
});
vi.mock('../../../src/database/file-storage', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, loadFile: vi.fn() };
});
vi.mock('../../../src/database/middleware-loader', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, internalLoadById: vi.fn() };
});
vi.mock('../../../src/listener/UserActionListener', async (importOriginal) => {
  const actual: object = await importOriginal();
  return { ...actual, publishUserAction: vi.fn() };
});
vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual: object = await importOriginal();
  return {
    ...actual,
    logApp: {
      info: vi.fn(),
      warn: vi.fn(),
      error: vi.fn(),
    } };
});

const baseUrl = getBaseUrl();

// One SSO provider and the two form providers, as registered at startup
const AUTH_PROVIDERS: ProviderConfiguration[] = [
  { name: 'oidc', type: AuthType.AUTH_SSO, strategy: EnvStrategyType.STRATEGY_OPENID, provider: 'oidc' },
  { name: 'local', type: AuthType.AUTH_FORM, strategy: EnvStrategyType.STRATEGY_LOCAL, provider: 'local' },
  { name: 'ldap', type: AuthType.AUTH_FORM, strategy: EnvStrategyType.STRATEGY_LDAP, provider: 'ldap' },
];
const registerAuthProviders = () => PROVIDERS.splice(0, PROVIDERS.length, ...AUTH_PROVIDERS);
const clearAuthProviders = () => PROVIDERS.splice(0, PROVIDERS.length);

describe('httpPlatform: storage routes file path', () => {
  // Express already percent-decodes the route params once: decoding them a second time would turn a
  // file whose stored name contains a literal "%22" into a name containing '"', which does not exist.
  const ALLOWED_CONTEXT = { user: { id: 'user-a' } };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(createAuthenticatedContext).mockResolvedValue(ALLOWED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockResolvedValue(undefined as any);
    vi.mocked(loadFile).mockResolvedValue(undefined as any);
  });

  it.each([
    ['handleStorageGet', handleStorageGet],
    ['handleStorageView', handleStorageView],
    ['handleStorageHtml', handleStorageHtml],
    ['handleStorageEncrypted', handleStorageEncrypted],
  ])('%s loads the file with the path params as received from Express', async (_name, handler) => {
    const fileName = 'malware-%22client%22 port-\u00e9cran.json';

    await handler(makeStorageReq({ file: ['import', 'Malware', 'id', fileName] }), makeStorageRes());

    expect(loadFile).toHaveBeenCalledWith(ALLOWED_CONTEXT, ALLOWED_CONTEXT.user, `import/Malware/id/${fileName}`);
  });

  it('handleStorageViewEmbedded loads the file with the filename param as received from Express', async () => {
    vi.mocked(internalLoadById).mockResolvedValue({ entity_type: 'Report' } as any);

    await handleStorageViewEmbedded(makeStorageReq({ 0: 'x', 1: 'entity-id', 2: 'y', 3: 'a%22b.png' }), makeStorageRes());

    expect(loadFile).toHaveBeenCalledWith(ALLOWED_CONTEXT, ALLOWED_CONTEXT.user, 'embedded/Report/entity-id/a%22b.png');
  });
});

describe('httpPlatform: sanitizeReferer function', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.restoreAllMocks();
  });

  describe('When refererToSanitize is undefined', () => {
    it('should return /', () => {
      const result = sanitizeReferer(undefined);
      expect(result).toBe('/');
      expect(logApp.info).not.toHaveBeenCalled();
    });
  });

  describe('When refererToSanitize has same origin as baseUrl', () => {
    it('should return expected referer', () => {
      const refererToSanitize = `${baseUrl}/some/path`;
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe(refererToSanitize);
      expect(logApp.info).not.toHaveBeenCalled();
    });
  });

  describe('When refererToSanitize is a relative url', () => {
    it('should return expected referer', () => {
      const refererToSanitize = '/some-relative/path';
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe('/some-relative/path');
      expect(logApp.info).not.toHaveBeenCalled();
    });

    it('should return expected referer', () => {
      const refererToSanitize = '//my.wrong';
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe('/');
      expect(logApp.info).toHaveBeenCalled();
    });
  });

  describe('When refererToSanitize is correct and has hash and search params', () => {
    it('should return expected referer', () => {
      const refererToSanitize = `${baseUrl}/some/path?param=value#section`;
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe(refererToSanitize);
      expect(logApp.info).not.toHaveBeenCalled();
    });
  });

  describe('When refererToSanitize is not a correct value', () => {
    it('should return /', () => {
      const refererToSanitize = 'http://www.wrong.com';
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe('/');
      expect(logApp.info).toHaveBeenCalled();
    });
  });

  describe('When refererToSanitize is not a domain name', () => {
    it('should return baseUrl', () => {
      const refererToSanitize = 'www.wrong.com';
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe(`${baseUrl}/www.wrong.com`);
      expect(logApp.info).not.toHaveBeenCalled();
    });
  });

  describe('When refererToSanitize is an IP', () => {
    it('should return baseUrl', () => {
      const refererToSanitize = '22.0.0.1';
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe(`${baseUrl}/22.0.0.1`);
      expect(logApp.info).not.toHaveBeenCalled();
    });

    it('should return baseUrl', () => {
      const refererToSanitize = '22.0.0.1/path/one';
      const result = sanitizeReferer(refererToSanitize);
      expect(result).toBe(`${baseUrl}/22.0.0.1/path/one`);
      expect(logApp.info).not.toHaveBeenCalled();
    });
  });

  describe('When base url is not configured', () => {
    const req = { protocol: 'https', hostname: 'cti.example.com', headers: { host: 'cti.example.com' } } as any;

    beforeEach(() => {
      vi.spyOn(conf, 'getBaseUrl').mockImplementation((request?: any) => (request ? 'https://cti.example.com' : ''));
    });

    it('should infer the platform origin from the request', () => {
      expect(sanitizeReferer('/some/path', req)).toBe('/some/path');
    });

    it('should reject a double slash referer', () => {
      expect(sanitizeReferer('//evil.example/phish', req)).toBe('/');
    });

    it('should return / instead of throwing without request', () => {
      expect(sanitizeReferer('/some/path')).toBe('/');
    });
  });

  describe('When base url is set without scheme', () => {
    it('should return / instead of throwing', () => {
      vi.spyOn(conf, 'getBaseUrl').mockReturnValue('cti.example.com');
      expect(sanitizeReferer('/some/path')).toBe('/');
    });
  });

  describe('When base url has an uppercase host and a default port', () => {
    it('should accept a referer on the same origin', () => {
      vi.spyOn(conf, 'getBaseUrl').mockReturnValue('https://CTI.example.com:443');
      expect(sanitizeReferer('https://cti.example.com/some/path')).toBe('https://cti.example.com/some/path');
    });
  });

  describe('When base url has a base path', () => {
    beforeEach(() => {
      vi.spyOn(conf, 'getBaseUrl').mockReturnValue('https://cti.example.com/opencti');
    });

    it('should keep the query string of a referer on the base path root', () => {
      expect(sanitizeReferer('/opencti?tab=1')).toBe('/opencti?tab=1');
    });

    it('should keep the hash of a referer on the base path root', () => {
      expect(sanitizeReferer('/opencti#section')).toBe('/opencti#section');
    });

    it('should reject a referer outside the base path that shares its prefix', () => {
      expect(sanitizeReferer('https://cti.example.com/opencti-evil')).toBe('/');
    });
  });
});

describe('httpPlatform: /logout redirect', () => {
  const setupLogoutHandler = async () => {
    const routes = new Map<string, (req: any, res: any) => Promise<void>>();
    const app: any = {
      set: vi.fn(),
      use: vi.fn(),
      get: vi.fn((path: unknown, handler: any) => {
        if (typeof path === 'string' && typeof handler === 'function') {
          routes.set(path, handler);
        }
      }),
      post: vi.fn(),
      delete: vi.fn(),
      put: vi.fn(),
      patch: vi.fn(),
      all: vi.fn(),
    };
    await createApp(app, {} as any);
    const logoutRoute = Array.from(routes.entries()).find(([path]) => path.endsWith('/logout'));
    return logoutRoute?.[1];
  };

  it('should keep logout redirect on the platform origin when referer path starts with a double slash', async () => {
    const logoutHandler = await setupLogoutHandler();
    const res: any = { redirect: vi.fn(), cookie: vi.fn() };

    await logoutHandler?.({ headers: { referer: 'https://attacker.com//evil.example/phish' }, session: {} }, res);

    expect(res.redirect).toHaveBeenCalledTimes(1);
    const target = res.redirect.mock.calls[0][0];
    expect(new URL(target, baseUrl).origin).toBe(new URL(baseUrl).origin);
  });
});

// ─── storage route draft-context authorization regression ───────────────────
// These routes read `context.draft_context` (set from the `opencti-draft-id`
// header) via `loadFile`, but historically only the GraphQL context enforced
// draft membership via `checkDraftInContext`. Each handler must call it and
// must abort before ever reaching `loadFile`/`downloadFile` when it rejects,
// so a caller cannot use a forged header to read a draft-scoped file they
// don't have access to.

const makeStorageReq = (params: Record<string, unknown> = {}) => ({ params, headers: {} } as any);
const makeStorageRes = () => ({
  sendStatus: vi.fn(),
  status: vi.fn().mockReturnThis(),
  type: vi.fn().mockReturnThis(),
  send: vi.fn(),
  attachment: vi.fn(),
  set: vi.fn(),
  cookie: vi.fn(),
}) as any;

describe('storage routes: draft authorization', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const DENIED_CONTEXT = {
    user: { id: 'user-b' },
    draft_context: 'restricted-draft',
  };
  const DRAFT_ERROR = new Error('Draft restricted-draft cannot be found');

  it('handleStorageGet refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.txt'] });
    const res = makeStorageRes();

    await handleStorageGet(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.attachment).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageView refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.txt'] });
    const res = makeStorageRes();

    await handleStorageView(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageViewEmbedded refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ 0: 'x', 1: 'entity-id', 2: 'y', 3: 'file.txt' });
    const res = makeStorageRes();

    await handleStorageViewEmbedded(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageHtml refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.md'] });
    const res = makeStorageRes();

    await handleStorageHtml(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageEncrypted refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.txt'] });
    const res = makeStorageRes();

    await handleStorageEncrypted(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });
});

describe('storage routes: file not found or restricted', () => {
  const handlers = [
    ['handleStorageGet', handleStorageGet, { file: ['a', 'b.txt'] }],
    ['handleStorageView', handleStorageView, { file: ['a', 'b.txt'] }],
    ['handleStorageViewEmbedded', handleStorageViewEmbedded, { 0: 'x', 1: 'entity-id', 2: 'y', 3: 'b.txt' }],
    ['handleStorageHtml', handleStorageHtml, { file: ['a', 'b.md'] }],
    ['handleStorageEncrypted', handleStorageEncrypted, { file: ['a', 'b.txt'] }],
  ] as const;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(createAuthenticatedContext).mockResolvedValue({ user: { id: 'user-a' } } as any);
    vi.mocked(checkDraftInContext).mockResolvedValue(undefined as any);
    vi.mocked(internalLoadById).mockResolvedValue({ entity_type: 'Report' } as any);
  });

  it.each(handlers)('%s answers 404 with a warn log', async (_name, handler, params) => {
    vi.mocked(loadFile).mockRejectedValue(ResourceNotFoundError('File not found or restricted', { filename: 'a/b.txt' }));
    const res = makeStorageRes();
    await handler(makeStorageReq(params), res);
    expect(res.status).toHaveBeenCalledWith(404);
    expect(res.send).toHaveBeenCalledWith(expect.objectContaining({ error: 'File not found or restricted' }));
    expect(logApp.warn).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ filename: 'a/b.txt' }));
    expect(logApp.error).not.toHaveBeenCalled();
  });

  it('handleStorageViewEmbedded answers 404 with a warn log when the parent entity is missing or restricted', async () => {
    vi.mocked(internalLoadById).mockResolvedValue(undefined as any);
    const res = makeStorageRes();
    await handleStorageViewEmbedded(makeStorageReq({ 0: 'x', 1: 'entity-id', 2: 'y', 3: 'b.txt' }), res);
    expect(res.status).toHaveBeenCalledWith(404);
    expect(res.send).toHaveBeenCalledWith(expect.objectContaining({ error: 'File not found or restricted' }));
    expect(logApp.warn).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ filename: 'b.txt' }));
    expect(logApp.error).not.toHaveBeenCalled();
    expect(loadFile).not.toHaveBeenCalled();
  });

  it.each(handlers)('%s keeps 503 with an error log for any other failure', async (_name, handler, params) => {
    vi.mocked(loadFile).mockRejectedValue(new Error('storage is down'));
    const res = makeStorageRes();
    await handler(makeStorageReq(params), res);
    expect(res.status).toHaveBeenCalledWith(503);
    expect(logApp.error).toHaveBeenCalled();
  });
});

describe('httpPlatform: shouldIncludeHealthDetails function', () => {
  it('should include details when access key is private and query parameter is true', () => {
    expect(shouldIncludeHealthDetails('secret', 'true')).toBe(true);
  });

  it('should include details when query parameter is case-insensitive true', () => {
    expect(shouldIncludeHealthDetails('secret', 'TRUE')).toBe(true);
  });

  it('should not include details when endpoint is public', () => {
    expect(shouldIncludeHealthDetails('public', 'true')).toBe(false);
  });

  it('should not include details for any non-true query value', () => {
    expect(shouldIncludeHealthDetails('secret', '1')).toBe(false);
    expect(shouldIncludeHealthDetails('secret', 'false')).toBe(false);
    expect(shouldIncludeHealthDetails('secret', undefined)).toBe(false);
  });
});

describe('httpPlatform: /health details behavior', () => {
  const allDependenciesUp = { elasticsearch: true, storage: true, rabbitmq: true, redis: true };

  const buildResponse = () => {
    const res: any = {};
    res.set = vi.fn().mockReturnValue(res);
    res.status = vi.fn().mockReturnValue(res);
    res.send = vi.fn().mockReturnValue(res);
    return res;
  };

  const setupHealthHandler = async () => {
    const routes = new Map<string, (req: any, res: any) => Promise<void>>();
    const app: any = {
      set: vi.fn(),
      use: vi.fn(),
      get: vi.fn((path: unknown, handler: any) => {
        if (typeof path === 'string' && typeof handler === 'function') {
          routes.set(path, handler);
        }
      }),
      post: vi.fn(),
      delete: vi.fn(),
      put: vi.fn(),
      patch: vi.fn(),
      all: vi.fn(),
    };
    await createApp(app, {} as any);
    const healthRoute = Array.from(routes.entries()).find(([path]) => path.endsWith('/health'));
    return healthRoute?.[1];
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(nconf, 'get').mockImplementation((key?: string) => {
      if (key === 'app:health_access_key') {
        return 'secret';
      }
      return undefined;
    });
    vi.spyOn(platformHealthMetrics, 'getPlatformHealthStatus').mockReturnValue({ initialized: true, isHealthy: true, failures: [], dependencies: allDependenciesUp });
    vi.spyOn(platformHealthMetrics, 'getPlatformUsageMetrics').mockReturnValue({
      es_used_size: 10,
      es_status: 'green',
      es_disk_used_percent: 40,
      s3_used_size: 20,
      queue_consumers: { EXTERNAL_IMPORT: 3, INTERNAL_ENRICHMENT: 2 },
    });
  });

  it('should return collected detailed metrics when details=true', async () => {
    const healthHandler = await setupHealthHandler();
    const res = buildResponse();

    await healthHandler?.({ query: { health_access_key: 'secret', details: 'true' } }, res);

    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.send).toHaveBeenCalledWith({
      status: 'success',
      dependencies: allDependenciesUp,
      es_used_size: 10,
      es_status: 'green',
      es_disk_used_percent: 40,
      s3_used_size: 20,
      queue_consumers: { EXTERNAL_IMPORT: 3, INTERNAL_ENRICHMENT: 2 },
    });
  });

  it('should return null detailed metrics when collection is unavailable', async () => {
    vi.spyOn(platformHealthMetrics, 'getPlatformUsageMetrics').mockReturnValue({ es_used_size: null, es_status: null, es_disk_used_percent: null, s3_used_size: null, queue_consumers: null });
    const healthHandler = await setupHealthHandler();
    const res = buildResponse();

    await healthHandler?.({ query: { health_access_key: 'secret', details: 'true' } }, res);

    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.send).toHaveBeenCalledWith({
      status: 'success',
      dependencies: allDependenciesUp,
      es_used_size: null,
      es_status: null,
      es_disk_used_percent: null,
      s3_used_size: null,
      queue_consumers: null,
    });
  });

  it('should return 503 without naming the failing dependencies nor probing them', async () => {
    vi.spyOn(platformHealthMetrics, 'getPlatformHealthStatus').mockReturnValue({
      initialized: true,
      isHealthy: false,
      failures: ['redis: Redis seems down'],
      dependencies: { ...allDependenciesUp, redis: false },
    });
    const healthHandler = await setupHealthHandler();
    const res = buildResponse();

    await healthHandler?.({ query: { health_access_key: 'secret' } }, res);

    expect(res.status).toHaveBeenCalledWith(503);
    // The raw error of a dependency can name hosts and ports: only the details request gets it.
    expect(res.send).toHaveBeenCalledWith({ status: 'error', error: 'Some dependencies are unavailable' });
  });

  it('should name the failing dependencies on a 503 when details=true', async () => {
    vi.spyOn(platformHealthMetrics, 'getPlatformHealthStatus').mockReturnValue({
      initialized: true,
      isHealthy: false,
      failures: ['redis: Redis seems down'],
      dependencies: { ...allDependenciesUp, redis: false },
    });
    const healthHandler = await setupHealthHandler();
    const res = buildResponse();

    await healthHandler?.({ query: { health_access_key: 'secret', details: 'true' } }, res);

    expect(res.status).toHaveBeenCalledWith(503);
    expect(res.send).toHaveBeenCalledWith({
      status: 'error',
      error: 'redis: Redis seems down',
      dependencies: { elasticsearch: true, storage: true, rabbitmq: true, redis: false },
    });
  });

  it('should return 503 while the health monitor has not collected any state yet', async () => {
    vi.spyOn(platformHealthMetrics, 'getPlatformHealthStatus').mockReturnValue({
      initialized: false,
      isHealthy: false,
      failures: [],
      dependencies: { elasticsearch: false, storage: false, rabbitmq: false, redis: false },
    });
    const healthHandler = await setupHealthHandler();
    const res = buildResponse();

    await healthHandler?.({ query: { health_access_key: 'secret' } }, res);

    expect(res.status).toHaveBeenCalledWith(503);
    expect(res.send).toHaveBeenCalledWith({ status: 'error', error: 'Health monitoring not initialized yet' });
  });

  it('should ignore details=true when health access is public', async () => {
    vi.spyOn(nconf, 'get').mockImplementation((key?: string) => {
      if (key === 'app:health_access_key') {
        return 'public';
      }
      return undefined;
    });
    const usageMetricsSpy = vi.spyOn(platformHealthMetrics, 'getPlatformUsageMetrics');
    const healthHandler = await setupHealthHandler();
    const res = buildResponse();

    await healthHandler?.({ query: { details: 'true' } }, res);

    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.send).toHaveBeenCalledWith({ status: 'success' });
    expect(usageMetricsSpy).not.toHaveBeenCalled();
  });
});

describe('storage routes: draft authorization', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const DENIED_CONTEXT = {
    user: { id: 'user-b' },
    draft_context: 'restricted-draft',
  };
  const DRAFT_ERROR = new Error('Draft restricted-draft cannot be found');

  it('handleStorageGet refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.txt'] });
    const res = makeStorageRes();

    await handleStorageGet(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.attachment).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageView refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.txt'] });
    const res = makeStorageRes();

    await handleStorageView(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageViewEmbedded refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ 0: 'x', 1: 'entity-id', 2: 'y', 3: 'file.txt' });
    const res = makeStorageRes();

    await handleStorageViewEmbedded(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageHtml refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.md'] });
    const res = makeStorageRes();

    await handleStorageHtml(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });

  it('handleStorageEncrypted refuses to serve the file when the caller cannot access the requested draft', async () => {
    vi.mocked(createAuthenticatedContext).mockResolvedValue(DENIED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockRejectedValue(DRAFT_ERROR);

    const req = makeStorageReq({ file: ['some', 'file.txt'] });
    const res = makeStorageRes();

    await handleStorageEncrypted(req, res);

    expect(checkDraftInContext).toHaveBeenCalledWith(DENIED_CONTEXT);
    expect(res.status).toHaveBeenCalledWith(503);
  });
});

// ─── storage routes: file indexed but missing from object storage ───────────
// `downloadFile` resolves to null when the object is gone from S3. Each handler
// must answer 404 instead of crashing on the null stream, and must not record
// a download/read in the activity log for a file it did not serve.

describe('storage routes: file missing from object storage', () => {
  const ALLOWED_CONTEXT = { user: { id: 'user-a' } };
  const FILE = {
    id: 'import/global/file.txt',
    name: 'file.txt',
    metaData: { mimetype: 'text/plain', filename: 'file.txt' },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(createAuthenticatedContext).mockResolvedValue(ALLOWED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockResolvedValue(undefined as any);
    vi.mocked(loadFile).mockResolvedValue(FILE as any);
    vi.mocked(internalLoadById).mockResolvedValue({ entity_type: 'Report' } as any);
    vi.mocked(downloadFile).mockResolvedValue(null);
  });

  const expectNotFound = (res: any) => {
    expect(res.status).toHaveBeenCalledWith(404);
    expect(res.send).toHaveBeenCalledWith({ status: 'error', error: 'File not found or restricted' });
    expect(res.status).not.toHaveBeenCalledWith(503);
    expect(publishUserAction).not.toHaveBeenCalled();
  };

  it('handleStorageGet answers 404 without publishing a download', async () => {
    const res = makeStorageRes();

    await handleStorageGet(makeStorageReq({ file: ['import', 'global', 'file.txt'] }), res);

    expectNotFound(res);
    expect(res.attachment).not.toHaveBeenCalled();
  });

  it('handleStorageView answers 404 without publishing a read', async () => {
    const res = makeStorageRes();

    await handleStorageView(makeStorageReq({ file: ['import', 'global', 'file.txt'] }), res);

    expectNotFound(res);
    expect(res.set).not.toHaveBeenCalled();
  });

  it('handleStorageViewEmbedded answers 404 without publishing a read', async () => {
    const res = makeStorageRes();

    await handleStorageViewEmbedded(makeStorageReq({ 0: 'x', 1: 'entity-id', 2: 'y', 3: 'file.txt' }), res);

    expectNotFound(res);
    expect(res.set).not.toHaveBeenCalled();
  });

  it('handleStorageEncrypted answers 404 without publishing a download', async () => {
    const res = makeStorageRes();

    await handleStorageEncrypted(makeStorageReq({ file: ['import', 'global', 'file.txt'] }), res);

    expectNotFound(res);
    expect(res.attachment).not.toHaveBeenCalled();
  });
});

// ─── storage routes: stream released when publishing the activity fails ─────
// The object is opened before the download/read activity is published, so a
// failure there must destroy the stream instead of leaving it unconsumed.

describe('storage routes: stream released on failure', () => {
  const ALLOWED_CONTEXT = { user: { id: 'user-a' } };
  const FILE = {
    id: 'import/global/file.txt',
    name: 'file.txt',
    metaData: { mimetype: 'text/plain', filename: 'file.txt' },
  };

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(createAuthenticatedContext).mockResolvedValue(ALLOWED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockResolvedValue(undefined as any);
    vi.mocked(loadFile).mockResolvedValue(FILE as any);
    vi.mocked(internalLoadById).mockResolvedValue({ entity_type: 'Report' } as any);
    vi.mocked(publishUserAction).mockRejectedValue(new Error('activity unavailable'));
  });

  it.each([
    ['handleStorageGet', handleStorageGet, { file: ['import', 'global', 'file.txt'] }],
    ['handleStorageView', handleStorageView, { file: ['import', 'global', 'file.txt'] }],
    ['handleStorageViewEmbedded', handleStorageViewEmbedded, { 0: 'x', 1: 'entity-id', 2: 'y', 3: 'file.txt' }],
    ['handleStorageEncrypted', handleStorageEncrypted, { file: ['import', 'global', 'file.txt'] }],
  ])('%s destroys the opened stream when publishing the activity fails', async (_name, handler, params) => {
    const stream = { pipe: vi.fn(), destroy: vi.fn() };
    vi.mocked(downloadFile).mockResolvedValue(stream as any);
    const res = makeStorageRes();

    await handler(makeStorageReq(params), res);

    expect(stream.destroy).toHaveBeenCalledTimes(1);
    expect(stream.pipe).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(503);
  });
});

describe('httpPlatform: storage routes (through Express)', () => {
  // The stored id contains a literal "%22", a space and an accent.
  const STORED_ID = 'import/Malware/id/malware-%22client%22 port-\u00e9cran.json';
  const ENTITY_ID = '11111111-2222-4333-8444-555555555555';
  const EMBEDDED_ID = `embedded/Report/${ENTITY_ID}/a%22b.png`;
  const CONTENT = '{"type":"bundle"}';
  const ALLOWED_CONTEXT = { user: { id: 'user-a' } };
  let server: http.Server;
  let port: number;

  beforeEach(async () => {
    vi.clearAllMocks();
    vi.mocked(createAuthenticatedContext).mockResolvedValue(ALLOWED_CONTEXT as any);
    vi.mocked(checkDraftInContext).mockResolvedValue(undefined as any);
    vi.mocked(internalLoadById).mockResolvedValue({ entity_type: 'Report' } as any);
    vi.mocked(publishUserAction).mockResolvedValue(undefined as any);
    // Only the exact stored ids exist: like the real loadFile, any other lookup id is a not found error
    vi.mocked(loadFile).mockImplementation(async (_context, _user, id) => {
      if (id === STORED_ID || id === EMBEDDED_ID) {
        return { id, name: 'file', metaData: { mimetype: 'application/json' } } as any;
      }
      throw ResourceNotFoundError('File not found or restricted', { filename: id });
    });
    vi.mocked(downloadFile).mockImplementation(async () => Readable.from([CONTENT]) as any);
    const app = express();
    app.get('/storage/get/*file', handleStorageGet);
    app.get(new RegExp(`/(.*)/(${ENTITY_ID})/(.*)embedded/(.*)$`, 'i'), handleStorageViewEmbedded);
    server = await new Promise<http.Server>((resolve) => {
      const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
    });
    port = (server.address() as AddressInfo).port;
  });

  afterEach(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  const get = (path: string) => new Promise<{ status: number; body: string }>((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path }, (res) => {
      let body = '';
      res.on('data', (chunk) => {
        body += chunk;
      });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
    }).on('error', reject);
  });

  const lookedUpIds = () => vi.mocked(loadFile).mock.calls.map((call) => call[2]);

  it('serves the file from its file_fetch path: the stored id with only the characters the HTTP client escapes', async () => {
    // file_fetch is `/storage/get/<stored id>`, kept readable for the connectors
    const response = await get('/storage/get/import/Malware/id/malware-%22client%22%20port-%C3%A9cran.json');

    // Express decodes "%22" into '"': that name does not exist, so the wire segments are tried next
    expect(lookedUpIds()).toEqual(['import/Malware/id/malware-"client" port-\u00e9cran.json', STORED_ID]);
    expect(response).toEqual({ status: 200, body: CONTENT });
  });

  it('serves the file when the whole id is encoded as one segment (UI download)', async () => {
    const response = await get(`/storage/get/${encodeURIComponent(STORED_ID)}`);

    expect(lookedUpIds()).toEqual([STORED_ID]);
    expect(response).toEqual({ status: 200, body: CONTENT });
  });

  it('answers 404 when neither the decoded nor the wire path matches a file', async () => {
    const response = await get('/storage/get/import/Malware/id/unknown%22.json');

    expect(lookedUpIds()).toEqual(['import/Malware/id/unknown".json', 'import/Malware/id/unknown%22.json']);
    expect(response.status).toBe(404);
  });

  it('serves an embedded file whose name contains a percent sequence without decoding it twice', async () => {
    // Markdown links hold the encoded name: "a%22b.png" is written "a%2522b.png"
    const response = await get(`/Report/${ENTITY_ID}/embedded/a%2522b.png`);

    expect(lookedUpIds()).toEqual([EMBEDDED_ID]);
    expect(response).toEqual({ status: 200, body: CONTENT });
  });
});

describe('httpPlatform: /auth/:provider/callback', () => {
  const PROVIDER = 'oidc';
  const loggedUser = { id: 'user-id', user_email: 'user@example.com' };

  const setupCallbackHandler = async () => {
    const routes = new Map<string, (req: any, res: any, next: any) => Promise<void>>();
    const app: any = {
      set: vi.fn(),
      use: vi.fn(),
      get: vi.fn(),
      post: vi.fn(),
      delete: vi.fn(),
      put: vi.fn(),
      patch: vi.fn(),
      // The callback route is registered with a body parser before its handler
      all: vi.fn((path: unknown, ...handlers: any[]) => {
        if (typeof path === 'string') {
          routes.set(path, handlers[handlers.length - 1]);
        }
      }),
    };
    await createApp(app, {} as any);
    const callbackRoute = Array.from(routes.entries()).find(([path]) => path.endsWith('/auth/:provider/callback'));
    return callbackRoute?.[1];
  };

  // The provider strategy answers the callback with the logged user, or with an error
  const mockProviderCallback = (err: unknown, user: unknown) => {
    vi.spyOn(passport, '_strategy' as any).mockReturnValue({ logger: { error: vi.fn() } });
    vi.spyOn(passport, 'authenticate').mockImplementation(((_provider: string, _options: unknown, callback: any) => () => callback(err, user)) as any);
  };

  const buildRequest = () => ({ params: { provider: PROVIDER }, query: {}, body: {}, session: {}, headers: {}, ip: '10.0.0.1' }) as any;
  const buildResponse = () => ({ redirect: vi.fn(), cookie: vi.fn() }) as any;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(sessionAuthenticateUser).mockResolvedValue(undefined as any);
    registerAuthProviders();
  });

  afterEach(() => {
    clearAuthProviders();
  });

  it('should authenticate the session when the IP is allowed', async () => {
    mockProviderCallback(null, loggedUser);
    vi.mocked(checkIpWhitelistForRequest).mockResolvedValue(false);
    const handler = await setupCallbackHandler();
    const req = buildRequest();
    const res = buildResponse();

    await handler?.(req, res, vi.fn());

    expect(checkIpWhitelistForRequest).toHaveBeenCalledWith(req, loggedUser.id);
    expect(sessionAuthenticateUser).toHaveBeenCalledWith(expect.anything(), req, loggedUser, PROVIDER);
    expect(res.cookie).not.toHaveBeenCalled();
    expect(res.redirect).toHaveBeenCalledTimes(1);
  });

  it('should never authenticate the session when the IP is rejected by the whitelist', async () => {
    mockProviderCallback(null, loggedUser);
    vi.mocked(checkIpWhitelistForRequest).mockResolvedValue(true);
    const handler = await setupCallbackHandler();
    const res = buildResponse();

    await handler?.(buildRequest(), res, vi.fn());

    // The session login also resets the local authentication lockout: it must not run for a rejected login
    expect(sessionAuthenticateUser).not.toHaveBeenCalled();
    expect(res.cookie).toHaveBeenCalledWith('opencti_flash', 'IP_NOT_ALLOWED', expect.anything());
    expect(res.redirect).toHaveBeenCalledTimes(1);
  });

  it('should neither check the IP nor authenticate the session when the provider rejects the login', async () => {
    mockProviderCallback(new Error('Invalid state'), null);
    const handler = await setupCallbackHandler();
    const res = buildResponse();

    await handler?.(buildRequest(), res, vi.fn());

    expect(checkIpWhitelistForRequest).not.toHaveBeenCalled();
    expect(sessionAuthenticateUser).not.toHaveBeenCalled();
    expect(res.cookie).toHaveBeenCalledWith('opencti_flash', 'AUTH_ERROR', expect.anything());
    expect(res.redirect).toHaveBeenCalledTimes(1);
  });

  // The form providers are served by the login form only
  it.each(['local', 'ldap', 'unknown'])('should refuse the %s provider', async (provider) => {
    mockProviderCallback(null, loggedUser);
    vi.mocked(checkIpWhitelistForRequest).mockResolvedValue(false);
    const handler = await setupCallbackHandler();
    const req = { ...buildRequest(), params: { provider } };
    const res = buildResponse();

    await handler?.(req, res, vi.fn());

    expect(passport.authenticate).not.toHaveBeenCalled();
    expect(sessionAuthenticateUser).not.toHaveBeenCalled();
    expect(res.cookie).toHaveBeenCalledWith('opencti_flash', 'AUTH_ERROR', expect.anything());
    expect(res.redirect).toHaveBeenCalledTimes(1);
  });

  it('should send the provider error code when the session login raises a provider error', async () => {
    mockProviderCallback(null, loggedUser);
    vi.mocked(checkIpWhitelistForRequest).mockResolvedValue(false);
    vi.mocked(sessionAuthenticateUser).mockRejectedValue(new AuthenticationProviderError('Enterprise edition is required'));
    const handler = await setupCallbackHandler();
    const res = buildResponse();

    await handler?.(buildRequest(), res, vi.fn());

    expect(res.cookie).toHaveBeenCalledWith('opencti_flash', 'ENTERPRISE_EDITION_REQUIRED', expect.anything());
    expect(res.redirect).toHaveBeenCalledTimes(1);
  });
});

describe('httpPlatform: /auth/:provider', () => {
  const setupLoginHandler = async () => {
    const routes = new Map<string, (req: any, res: any, next: any) => void>();
    const app: any = {
      set: vi.fn(),
      use: vi.fn(),
      get: vi.fn((path: unknown, ...handlers: any[]) => {
        if (typeof path === 'string') {
          routes.set(path, handlers[handlers.length - 1]);
        }
      }),
      post: vi.fn(),
      delete: vi.fn(),
      put: vi.fn(),
      patch: vi.fn(),
      all: vi.fn(),
    };
    await createApp(app, {} as any);
    const loginRoute = Array.from(routes.entries()).find(([path]) => path.endsWith('/auth/:provider'));
    return loginRoute?.[1];
  };

  const buildRequest = (provider: string) => ({ params: { provider }, query: {}, body: {}, session: {}, headers: {} }) as any;
  const buildResponse = () => ({ status: vi.fn().mockReturnThis(), send: vi.fn(), cookie: vi.fn() }) as any;

  beforeEach(() => {
    vi.clearAllMocks();
    registerAuthProviders();
    vi.spyOn(passport, '_strategy' as any).mockReturnValue({});
    vi.spyOn(passport, 'authenticate').mockImplementation((() => vi.fn()) as any);
  });

  afterEach(() => {
    clearAuthProviders();
  });

  it('should start the login of an SSO provider', async () => {
    const handler = await setupLoginHandler();
    const res = buildResponse();

    handler?.(buildRequest('oidc'), res, vi.fn());

    expect(passport.authenticate).toHaveBeenCalledWith('oidc', expect.anything(), expect.any(Function));
    expect(res.status).not.toHaveBeenCalled();
  });

  // The form providers are served by the login form only
  it.each(['local', 'ldap', 'unknown'])('should refuse the %s provider', async (provider) => {
    const handler = await setupLoginHandler();
    const res = buildResponse();

    handler?.(buildRequest(provider), res, vi.fn());

    expect(passport.authenticate).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(404);
  });
});

describe('httpPlatform: /xtm/hub/jwks', () => {
  const setupJwksHandler = async () => {
    const routes = new Map<string, any[]>();
    const app: any = {
      set: vi.fn(),
      use: vi.fn(),
      get: vi.fn((path: unknown, ...handlers: any[]) => {
        if (typeof path === 'string') {
          routes.set(path, handlers);
        }
      }),
      post: vi.fn(),
      delete: vi.fn(),
      put: vi.fn(),
      patch: vi.fn(),
      all: vi.fn(),
    };
    await createApp(app, {} as any);
    return Array.from(routes.entries()).find(([path]) => path.endsWith('/xtm/hub/jwks'))?.[1] ?? [];
  };

  const buildResponse = () => ({ set: vi.fn(), json: vi.fn(), status: vi.fn().mockReturnThis() }) as any;
  const publicJwk = { kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: '0123456789abcdef', x: 'x'.repeat(43) };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('should serve the XTM Hub public key without authentication', async () => {
    vi.mocked(getXtmHubJwks).mockResolvedValue({ keys: [publicJwk] });
    const handlers = await setupJwksHandler();
    const res = buildResponse();

    // A single handler: no authentication middleware stands in front of it.
    expect(handlers).toHaveLength(1);
    await handlers[0]({ headers: {} }, res);

    expect(createAuthenticatedContext).not.toHaveBeenCalled();
    expect(res.set).toHaveBeenCalledWith('Cache-Control', 'public, max-age=300');
    expect(res.json).toHaveBeenCalledWith({ keys: [publicJwk] });
  });

  it('should answer 500 without details when the key cannot be derived', async () => {
    vi.mocked(getXtmHubJwks).mockRejectedValue(new Error('no settings'));
    const handlers = await setupJwksHandler();
    const res = buildResponse();

    await handlers[0]({ headers: {} }, res);

    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ error: 'Internal server error' });
  });
});
