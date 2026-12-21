import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  applyKeepAliveTimeout,
  buildDefaultHelmetParameters,
  buildGraphqlUploadOptions,
  buildPublicHelmetParameters,
  buildRateLimiterOptions,
  clientErrorResponse,
  decodeOidcState,
  encodeOidcState,
  errorBody,
  errorResponse,
  getRequestId,
  isClientRequestError,
  logMalformedRequest,
  normalizeUploadError,
  requestIdMiddleware,
  resolveRequestId,
  safeErrorMessage,
  SERVER_ERROR_MESSAGE,
} from '../../../src/http/httpUtils';
import * as httpConfig from '../../../src/http/httpConfig';
import { getRateProtectionIpSkipList } from '../../../src/http/httpConfig';
import { logApp } from '../../../src/config/conf';
import { DatabaseError, DraftLockedError, ForbiddenAccess, FunctionalError, ResourceNotFoundError } from '../../../src/config/errors';
import type { Request, Response } from 'express';
import type { Server } from 'node:http';

describe('httpUtils: OIDC state encoding/decoding', () => {
  describe('encodeOidcState', () => {
    it('should return a non-empty base64url string', () => {
      const { state } = encodeOidcState('/dashboard');
      expect(state).toBeTruthy();
      expect(typeof state).toBe('string');
      // base64url characters only
      expect(state).toMatch(/^[A-Za-z0-9_-]+$/);
    });

    it('should produce different values each time (random nonce)', () => {
      const a = encodeOidcState('/dashboard');
      const b = encodeOidcState('/dashboard');
      expect(a).not.toBe(b);
    });
  });

  describe('decodeOidcState', () => {
    it('should round-trip a referer path', () => {
      const referer = '/dashboard/entities/malware';
      const { state } = encodeOidcState(referer);
      expect(decodeOidcState(state)?.referer).toBe(referer);
    });

    it('should round-trip a referer with query parameters', () => {
      const referer = '/dashboard?tab=overview&id=123';
      const { state } = encodeOidcState(referer);
      expect(decodeOidcState(state)?.referer).toBe(referer);
    });

    it('should return undefined for undefined input', () => {
      expect(decodeOidcState(undefined)).toBeUndefined();
    });

    it('should return undefined for empty string', () => {
      expect(decodeOidcState('')).toBeUndefined();
    });

    it('should return undefined for a random state (not our encoding)', () => {
      // A random state from another strategy would not decode to valid JSON with { r: ... }
      expect(decodeOidcState('abc123random')).toBeUndefined();
    });

    it('should return undefined when referer is empty string', () => {
      const { state } = encodeOidcState('');
      expect(decodeOidcState(state)?.referer).toBeUndefined();
    });

    it('should return undefined for malformed base64url', () => {
      expect(decodeOidcState('not!valid@base64')).toBeUndefined();
    });
  });
});

describe('buildHelmetParameters coverage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should most secure option works fine', () => {
    vi.spyOn(httpConfig, 'isDevMode').mockReturnValue(false);
    vi.spyOn(httpConfig, 'isScriptSnippetConfigured').mockReturnValue(false);
    vi.spyOn(httpConfig, 'isUnsecureHttpResourceAllowed').mockReturnValue(false);
    vi.spyOn(httpConfig, 'isUpgradeInsecureRequestsEnabled').mockReturnValue(true);
    vi.spyOn(httpConfig, 'getPublicAuthorizedDomainsFromConfiguration').mockReturnValue('');

    const publicHelmetParam = buildPublicHelmetParameters();
    expect(publicHelmetParam).toStrictEqual({
      contentSecurityPolicy: {
        directives: {
          connectSrc: ["'self'", 'wss://*', 'data:', 'https://*'],
          defaultSrc: ["'none'"],
          fontSrc: ["'self'", 'data:'],
          frameAncestors: "'none'",
          frameSrc: ["'self'"],
          imgSrc: ["'self'", 'data:', 'blob:', 'https://*'],
          manifestSrc: ["'self'", 'data:', 'https://*'],
          objectSrc: ["'none'"],
          scriptSrc: ["'self'"],
          scriptSrcAttr: ["'none'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          upgradeInsecureRequests: [],
          workerSrc: ["'self'", 'blob:'],
        },
        useDefaults: true,
      },
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: false,
      referrerPolicy: {
        policy: 'strict-origin-when-cross-origin',
      },
      xFrameOptions: { action: 'deny' },
    });

    const defaultHelmetParam = buildDefaultHelmetParameters();
    expect(defaultHelmetParam).toStrictEqual({
      contentSecurityPolicy: {
        directives: {
          connectSrc: ["'self'", 'wss://*', 'data:', 'https://*'],
          defaultSrc: ["'none'"],
          fontSrc: ["'self'", 'data:'],
          frameAncestors: "'none'",
          imgSrc: ["'self'", 'data:', 'blob:', 'https://*'],
          manifestSrc: ["'self'", 'data:', 'https://*'],
          objectSrc: ["'none'"],
          scriptSrc: ["'self'"],
          scriptSrcAttr: ["'none'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          upgradeInsecureRequests: [],
          workerSrc: ["'self'", 'blob:'],
        },
        useDefaults: true,
      },
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: false,
      referrerPolicy: {
        policy: 'strict-origin-when-cross-origin',
      },
      xFrameOptions: { action: 'deny' },
    });
  });

  it('should less secure options work fine', () => {
    vi.spyOn(httpConfig, 'isDevMode').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isScriptSnippetConfigured').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isUnsecureHttpResourceAllowed').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isUpgradeInsecureRequestsEnabled').mockReturnValue(false);
    vi.spyOn(httpConfig, 'getPublicAuthorizedDomainsFromConfiguration').mockReturnValue('https://myctidomain.com');
    const publicHelmetParam = buildPublicHelmetParameters();
    expect(publicHelmetParam).toStrictEqual({
      contentSecurityPolicy: {
        directives: {
          connectSrc: ["'self'", 'wss://*', 'data:', 'https://*', 'http://*', 'ws://*'],
          defaultSrc: ["'none'"],
          fontSrc: ["'self'", 'data:'],
          frameAncestors: 'https://myctidomain.com',
          frameSrc: ["'self'"],
          imgSrc: ["'self'", 'data:', 'blob:', 'https://*', 'http://*'],
          manifestSrc: ["'self'", 'data:', 'https://*', 'http://*'],
          objectSrc: ["'none'"],
          scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
          scriptSrcAttr: ["'none'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          upgradeInsecureRequests: null,
          workerSrc: ["'self'", 'blob:'],
        },
        useDefaults: true,
      },
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: false,
      referrerPolicy: {
        policy: 'strict-origin-when-cross-origin',
      },
      xFrameOptions: false,
    });

    const defaultHelmetParam = buildDefaultHelmetParameters();
    expect(defaultHelmetParam).toStrictEqual({
      contentSecurityPolicy: {
        directives: {
          connectSrc: ["'self'", 'wss://*', 'data:', 'https://*', 'http://*', 'ws://*'],
          defaultSrc: ["'none'"],
          fontSrc: ["'self'", 'data:'],
          frameAncestors: "'none'",
          imgSrc: ["'self'", 'data:', 'blob:', 'https://*', 'http://*'],
          manifestSrc: ["'self'", 'data:', 'https://*', 'http://*'],
          objectSrc: ["'none'"],
          scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
          scriptSrcAttr: ["'none'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          upgradeInsecureRequests: null,
          workerSrc: ["'self'", 'blob:'],
        },
        useDefaults: true,
      },
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: false,
      crossOriginResourcePolicy: false,
      referrerPolicy: {
        policy: 'strict-origin-when-cross-origin',
      },
      xFrameOptions: { action: 'deny' },
    });
  });
});

describe('buildHelmetParameters with the HTTP switch only', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should drop the HTTP sources without upgrading the platform own requests', () => {
    vi.spyOn(httpConfig, 'isUnsecureHttpResourceAllowed').mockReturnValue(false);
    vi.spyOn(httpConfig, 'isUpgradeInsecureRequestsEnabled').mockReturnValue(false);

    [buildPublicHelmetParameters(), buildDefaultHelmetParameters()].forEach((helmetParam) => {
      const directives = (helmetParam.contentSecurityPolicy as { directives: Record<string, unknown> }).directives;
      expect(directives.connectSrc).not.toContain('http://*');
      expect(directives.connectSrc).not.toContain('ws://*');
      expect(directives.imgSrc).not.toContain('http://*');
      expect(directives.upgradeInsecureRequests).toBeNull();
    });
  });
});

describe('buildHelmetParameters with an XTM Hub on another port', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const connectSrcOf = (helmetParam: ReturnType<typeof buildDefaultHelmetParameters>) => {
    return (helmetParam.contentSecurityPolicy as { directives: Record<string, unknown> }).directives.connectSrc;
  };

  it('should add the origin of an XTM Hub on HTTPS', () => {
    vi.spyOn(httpConfig, 'isUnsecureHttpResourceAllowed').mockReturnValue(false);
    vi.spyOn(httpConfig, 'getXtmHubOriginWithPort').mockReturnValue('https://hub.example.com:8443');
    [buildPublicHelmetParameters(), buildDefaultHelmetParameters()].forEach((helmetParam) => {
      expect(connectSrcOf(helmetParam)).toStrictEqual(["'self'", 'wss://*', 'data:', 'https://*', 'https://hub.example.com:8443']);
    });
  });

  it('should add the origin of an XTM Hub on HTTP when HTTP resources are allowed', () => {
    vi.spyOn(httpConfig, 'isUnsecureHttpResourceAllowed').mockReturnValue(true);
    vi.spyOn(httpConfig, 'getXtmHubOriginWithPort').mockReturnValue('http://localhost:3000');
    [buildPublicHelmetParameters(), buildDefaultHelmetParameters()].forEach((helmetParam) => {
      expect(connectSrcOf(helmetParam)).toStrictEqual(["'self'", 'wss://*', 'data:', 'https://*', 'http://*', 'ws://*', 'http://localhost:3000']);
    });
  });

  it('should not add the origin of an XTM Hub on HTTP when HTTP resources are forbidden', () => {
    vi.spyOn(httpConfig, 'isUnsecureHttpResourceAllowed').mockReturnValue(false);
    vi.spyOn(httpConfig, 'getXtmHubOriginWithPort').mockReturnValue('http://localhost:3000');
    [buildPublicHelmetParameters(), buildDefaultHelmetParameters()].forEach((helmetParam) => {
      expect(connectSrcOf(helmetParam)).toStrictEqual(["'self'", 'wss://*', 'data:', 'https://*']);
    });
  });
});

describe('httpUtils: buildRateLimiter configuration tests', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const mockReq = (ip?: string, userAgent?: string): Partial<Request> => ({
    ip,
    headers: { 'user-agent': userAgent } as any,
  });

  it('buildRateLimiter with default should be good', () => {
    const rateLimiter = buildRateLimiterOptions();
    expect(rateLimiter.windowMs).toBe(1000);
    expect(rateLimiter.limit).toBe(10000);
    expect(getRateProtectionIpSkipList()).toStrictEqual([]);
  });

  it('buildRateLimiter with modified configuration should be good', () => {
    vi.spyOn(httpConfig, 'getRateProtectionMaxRequests').mockReturnValue(5000);
    vi.spyOn(httpConfig, 'getRateProtectionTimeWindowMs').mockReturnValue(5);
    const rateLimiter = buildRateLimiterOptions();
    expect(rateLimiter.windowMs).toBe(5);
    expect(rateLimiter.limit).toBe(5000);
  });

  it('should skip exact IPs in ip_skip_list', () => {
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipList').mockReturnValue(['10.0.0.1', '10.0.0.2']);
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipRanges').mockReturnValue([]);
    vi.spyOn(httpConfig, 'getRateProtectionUserAgentSkipPrefixes').mockReturnValue([]);
    const rateLimiter = buildRateLimiterOptions();
    const skip = rateLimiter.skip as (req: Partial<Request>, res: Partial<Response>) => boolean;
    expect(skip(mockReq('10.0.0.1', 'curl/7.0'), {} as Response)).toBe(true);
    expect(skip(mockReq('10.0.0.3', 'curl/7.0'), {} as Response)).toBe(false);
  });

  it('should skip IPs matching CIDR ranges in ip_skip_ranges', () => {
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipList').mockReturnValue([]);
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipRanges').mockReturnValue(['192.168.1.0/24']);
    vi.spyOn(httpConfig, 'getRateProtectionUserAgentSkipPrefixes').mockReturnValue([]);
    const rateLimiter = buildRateLimiterOptions();
    const skip = rateLimiter.skip as (req: Partial<Request>, res: Partial<Response>) => boolean;
    expect(skip(mockReq('192.168.1.50', 'curl/7.0'), {} as Response)).toBe(true);
    expect(skip(mockReq('192.168.1.255', 'curl/7.0'), {} as Response)).toBe(true);
    expect(skip(mockReq('192.168.2.1', 'curl/7.0'), {} as Response)).toBe(false);
  });

  it('should skip requests with matching user-agent prefix', () => {
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipList').mockReturnValue([]);
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipRanges').mockReturnValue([]);
    vi.spyOn(httpConfig, 'getRateProtectionUserAgentSkipPrefixes').mockReturnValue(['Mozilla', 'MyBot']);
    const rateLimiter = buildRateLimiterOptions();
    const skip = rateLimiter.skip as (req: Partial<Request>, res: Partial<Response>) => boolean;
    expect(skip(mockReq('10.0.0.1', 'Mozilla/5.0 (Windows NT 10.0)'), {} as Response)).toBe(true);
    expect(skip(mockReq('10.0.0.1', 'mozilla/5.0'), {} as Response)).toBe(true); // case-insensitive
    expect(skip(mockReq('10.0.0.1', 'MyBot/1.0'), {} as Response)).toBe(true);
    expect(skip(mockReq('10.0.0.1', 'curl/7.0'), {} as Response)).toBe(false);
  });

  it('should not skip when ip is undefined', () => {
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipList').mockReturnValue(['10.0.0.1']);
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipRanges').mockReturnValue([]);
    vi.spyOn(httpConfig, 'getRateProtectionUserAgentSkipPrefixes').mockReturnValue([]);
    const rateLimiter = buildRateLimiterOptions();
    const skip = rateLimiter.skip as (req: Partial<Request>, res: Partial<Response>) => boolean;
    expect(skip(mockReq(undefined, 'curl/7.0'), {} as Response)).toBe(false);
  });

  it('should skip via user-agent even if ip is undefined', () => {
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipList').mockReturnValue([]);
    vi.spyOn(httpConfig, 'getRateProtectionIpSkipRanges').mockReturnValue([]);
    vi.spyOn(httpConfig, 'getRateProtectionUserAgentSkipPrefixes').mockReturnValue(['Mozilla']);
    const rateLimiter = buildRateLimiterOptions();
    const skip = rateLimiter.skip as (req: Partial<Request>, res: Partial<Response>) => boolean;
    // Even with no IP, user-agent prefix match should still skip
    expect(skip(mockReq(undefined, 'Mozilla/5.0'), {} as Response)).toBe(true);
  });
});

describe('httpUtils: server keep-alive timeout', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const mockServer = () => ({ keepAliveTimeout: 5000, headersTimeout: 60000 }) as Server;

  it('should apply the configured keep-alive timeout on the server', () => {
    vi.spyOn(httpConfig, 'getKeepAliveTimeout').mockReturnValue(120000);
    const server = mockServer();
    expect(applyKeepAliveTimeout(server)).toBe(120000);
    expect(server.keepAliveTimeout).toBe(120000);
  });

  it('should default above the usual 60s load balancer idle timeout', () => {
    // The node default of 5s is the root cause of the intermittent 502 behind a load balancer
    const server = mockServer();
    applyKeepAliveTimeout(server);
    expect(server.keepAliveTimeout).toBe(65000);
  });

  it('should support a disabled keep-alive timeout', () => {
    vi.spyOn(httpConfig, 'getKeepAliveTimeout').mockReturnValue(0);
    const server = mockServer();
    applyKeepAliveTimeout(server);
    expect(server.keepAliveTimeout).toBe(0);
  });

  it('should leave headersTimeout untouched', () => {
    // headersTimeout only bounds the headers of a request already started, it never counts
    // keep-alive idle time, so it has no constraint against keepAliveTimeout.
    vi.spyOn(httpConfig, 'getKeepAliveTimeout').mockReturnValue(120000);
    const server = mockServer();
    applyKeepAliveTimeout(server);
    expect(server.headersTimeout).toBe(60000);
  });
});

describe('httpUtils: buildGraphqlUploadOptions', () => {
  const defaultFileLimits = { maxFileSize: 1024 * 1024 * 1024, maxFiles: 20 };

  it('should align maxFieldSize with the default JSON body limit', () => {
    expect(buildGraphqlUploadOptions('50mb')).toEqual({ maxFieldSize: 50 * 1024 * 1024, ...defaultFileLimits });
  });

  it('should convert a configured size string to bytes', () => {
    expect(buildGraphqlUploadOptions('10mb').maxFieldSize).toBe(10 * 1024 * 1024);
    expect(buildGraphqlUploadOptions('512kb').maxFieldSize).toBe(512 * 1024);
    expect(buildGraphqlUploadOptions('1.5gb').maxFieldSize).toBe(1.5 * 1024 * 1024 * 1024);
  });

  it('should keep a configured size already expressed in bytes', () => {
    expect(buildGraphqlUploadOptions(2097152).maxFieldSize).toBe(2097152);
  });

  it('should not set maxFieldSize for an unparsable size, keeping graphql-upload default', () => {
    expect(buildGraphqlUploadOptions('not-a-size')).toEqual(defaultFileLimits);
    expect(buildGraphqlUploadOptions('')).toEqual(defaultFileLimits);
  });

  it('should always bound the uploaded files, graphql-upload accepting any size and count by default', () => {
    const options = buildGraphqlUploadOptions('50mb');
    expect(Number.isFinite(options.maxFileSize)).toBe(true);
    expect(Number.isFinite(options.maxFiles)).toBe(true);
  });

  it('should apply the configured upload file limits', () => {
    expect(buildGraphqlUploadOptions('50mb', '10mb', 5)).toEqual({ maxFieldSize: 50 * 1024 * 1024, maxFileSize: 10 * 1024 * 1024, maxFiles: 5 });
    expect(buildGraphqlUploadOptions('50mb', 2097152, '3')).toMatchObject({ maxFileSize: 2097152, maxFiles: 3 });
  });

  it('should fall back to the platform default, never to unlimited, for an invalid upload file limit', () => {
    ['not-a-size', '', 0, -1, '0mb'].forEach((size) => {
      expect(buildGraphqlUploadOptions('50mb', size).maxFileSize).toBe(defaultFileLimits.maxFileSize);
    });
    ['not-a-number', '', 0, -1, 2.5, 'Infinity'].forEach((count) => {
      expect(buildGraphqlUploadOptions('50mb', '10mb', count).maxFiles).toBe(defaultFileLimits.maxFiles);
    });
  });
});

// The shapes below are the ones actually produced at runtime, reproduced here because the cases
// they stand for cannot be provoked over http in the integration test: a 413 needs a body above the
// configured limit, a 499 needs the client to vanish mid-upload, and a session caller needs a
// cookie the test client does not hold.
const uploadError = () => Object.assign(new Error('Missing multipart field \u2018operations\u2019 (https://github.com/jaydenseric/graphql-multipart-request-spec).'), {
  name: 'BadRequestError',
  status: 400,
  statusCode: 400,
  expose: true,
});

// The express router sets a status and nothing else - no statusCode, no expose.
const paramDecodeError = () => Object.assign(new URIError("Failed to decode param '.env%c0%ae'"), {
  status: 400,
});

// body-parser hands its own errors to http-errors, which adds status, statusCode and expose, and
// copies the raw request body onto the error.
const bodyParseError = () => Object.assign(new SyntaxError('Unexpected end of JSON input'), {
  name: 'SyntaxError',
  status: 400,
  statusCode: 400,
  expose: true,
  type: 'entity.parse.failed',
  body: '{"query":"mutation { login(password: \\"hunter2\\") }"',
});

const mockRequest = (overrides: Record<string, any> = {}) => ({
  method: 'POST',
  originalUrl: '/graphql',
  url: '/graphql',
  ip: '10.0.0.1',
  headers: {},
  ...overrides,
} as unknown as Request);

describe('httpUtils: isClientRequestError', () => {
  it('should accept an http-errors 4xx, as graphql-upload and body-parser build them', () => {
    expect(isClientRequestError(uploadError())).toBe(true);
    expect(isClientRequestError(bodyParseError())).toBe(true);
  });

  it('should accept a router param decoding error, which carries a status but no expose', () => {
    expect(isClientRequestError(paramDecodeError())).toBe(true);
  });

  it('should accept the 4xx that cannot be provoked over http', () => {
    // graphql-upload field size limit / body-parser entity.too.large
    expect(isClientRequestError({ status: 413, expose: true })).toBe(true);
    // graphql-upload, client gone during the upload stream parse
    expect(isClientRequestError({ status: 499, expose: true })).toBe(true);
  });

  it('should fall back to statusCode when status is absent', () => {
    expect(isClientRequestError({ statusCode: 415 })).toBe(true);
  });

  it('should reject a 5xx, so platform failures keep their error level and their 500', () => {
    expect(isClientRequestError({ status: 500, expose: false })).toBe(false);
    expect(isClientRequestError({ status: 503 })).toBe(false);
  });

  it('should reject an error with no usable status', () => {
    expect(isClientRequestError(new Error('boom'))).toBe(false);
    expect(isClientRequestError({ status: '400' })).toBe(false);
    expect(isClientRequestError(undefined)).toBe(false);
    expect(isClientRequestError(null)).toBe(false);
  });

  it('should reject an opencti domain error, which carries http_status in its extensions only', () => {
    // This is what makes it safe to key on the status alone rather than on expose.
    expect(isClientRequestError(FunctionalError('Business validation'))).toBe(false);
  });
});

describe('httpUtils: normalizeUploadError', () => {
  // graphql-upload hands busboy errors over as they are, with no status.
  const busboyError = (message: string) => new Error(message);

  it('should give a 400 to the raw busboy errors, which carry no status', () => {
    ['Multipart: Boundary not found', 'Malformed part header', 'Unexpected end of form', 'Unexpected end of file']
      .forEach((message) => {
        const normalized = normalizeUploadError(busboyError(message));
        expect(normalized.status).toBe(400);
        expect(isClientRequestError(normalized)).toBe(true);
      });
  });

  it('should keep the status graphql-upload already set', () => {
    expect(normalizeUploadError(uploadError()).status).toBe(400);
    expect(normalizeUploadError({ status: 413, type: 'entity.too.large' }).status).toBe(413);
    expect(normalizeUploadError({ statusCode: 499 }).statusCode).toBe(499);
  });

  it('should leave a programmer error alone, so a parser bug still surfaces as a platform failure', () => {
    const bug = new TypeError('cannot read properties of undefined');
    const normalized = normalizeUploadError(bug);
    expect(normalized.status).toBeUndefined();
    expect(isClientRequestError(normalized)).toBe(false);
  });

  it('should pass through an absent error', () => {
    expect(normalizeUploadError(undefined)).toBeUndefined();
    expect(normalizeUploadError(null)).toBeNull();
  });

  it('should keep the original message and stack for the log', () => {
    const normalized = normalizeUploadError(busboyError('Multipart: Boundary not found'));
    expect(normalized.message).toBe('Multipart: Boundary not found');
    expect(normalized.stack).toBeDefined();
  });
});

describe('httpUtils: clientErrorResponse', () => {
  it('should relay a graphql-upload message that is a pure constant, spec link included', () => {
    const { status, body } = clientErrorResponse(uploadError());
    expect(status).toBe(400);
    expect(body.error).toBe(uploadError().message);
    expect(body.error).toContain('graphql-multipart-request-spec');
  });

  it('should not relay the graphql-upload messages that interpolate caller input', () => {
    // The four below embed a multipart field name, a map key or an object path.
    const interpolated = [
      'The \u2018<script>\u2019 multipart field value exceeds the 1000000 byte size limit.',
      'Invalid type for the \u2018map\u2019 multipart field entry key \u2018<script>\u2019 array (https://github.com/jaydenseric/graphql-multipart-request-spec).',
      'Invalid type for the \u2018map\u2019 multipart field entry key \u2018<script>\u2019 array index \u20180\u2019 value (https://github.com/jaydenseric/graphql-multipart-request-spec).',
      'Invalid object path for the \u2018map\u2019 multipart field entry key \u2018<script>\u2019 array index \u20180\u2019 value \u2018variables.<script>\u2019 (https://github.com/jaydenseric/graphql-multipart-request-spec).',
    ];

    interpolated.forEach((message) => {
      const { body } = clientErrorResponse(Object.assign(new Error(message), { status: 400, expose: true }));
      expect(body.error).toBe('Bad request');
      expect(body.error).not.toContain('<script>');
    });
  });

  it('should relay the max file uploads message, built only from the platform limit', () => {
    const tooManyFiles = Object.assign(new Error('20 max file uploads exceeded.'), { status: 413, expose: true });
    const { status, body } = clientErrorResponse(tooManyFiles);
    expect(status).toBe(413);
    expect(body.error).toBe('20 max file uploads exceeded.');
    const tampered = Object.assign(new Error('<script> 20 max file uploads exceeded.'), { status: 413, expose: true });
    expect(clientErrorResponse(tampered).body.error).toBe('Payload too large');
  });

  it('should fall back to the built message when graphql-upload rewords one', () => {
    // A version bump degrades to the generic answer rather than relaying an unreviewed string.
    const reworded = Object.assign(new Error('Missing multipart field "operations".'), { status: 400, expose: true });
    expect(clientErrorResponse(reworded).body.error).toBe('Bad request');
  });

  it('should not quote back a router error message, which embeds the probed path', () => {
    const { status, body } = clientErrorResponse(paramDecodeError());
    expect(status).toBe(400);
    expect(body.error).toBe('Bad request');
    expect(JSON.stringify(body)).not.toContain('.env');
  });

  it('should not quote back a json parse message, which embeds a snippet of the body', () => {
    const { status, body } = clientErrorResponse(bodyParseError());
    expect(status).toBe(400);
    expect(body.error).toBe('Invalid json in request body');
    expect(JSON.stringify(body)).not.toContain('hunter2');
  });

  it('should name the parser failure when the error type is known', () => {
    expect(clientErrorResponse({ status: 413, type: 'entity.too.large' }).body.error).toBe('Request body too large');
    expect(clientErrorResponse({ status: 415, type: 'charset.unsupported' }).body.error).toBe('Unsupported charset');
    expect(clientErrorResponse({ status: 415, type: 'encoding.unsupported' }).body.error).toBe('Unsupported content encoding');
  });

  it('should fall back to the status, then to a bad request, for an untyped error', () => {
    expect(clientErrorResponse({ status: 413 }).body.error).toBe('Payload too large');
    expect(clientErrorResponse({ status: 499 }).body.error).toBe('Client closed request');
    expect(clientErrorResponse({ status: 418 }).body.error).toBe('Bad request');
  });

  it('should ignore expose entirely', () => {
    const exposed = clientErrorResponse({ status: 400, expose: true, message: 'leak' });
    const notExposed = clientErrorResponse({ status: 400, expose: false, message: 'leak' });
    expect(exposed.body).toEqual(notExposed.body);
    expect(exposed.body.error).toBe('Bad request');
  });

  it('should resolve the status from status, then statusCode, then default to 400', () => {
    expect(clientErrorResponse({ status: 413 }).status).toBe(413);
    expect(clientErrorResponse({ statusCode: 415 }).status).toBe(415);
    expect(clientErrorResponse(new Error('no status')).status).toBe(400);
  });
});

describe('httpUtils: logMalformedRequest', () => {
  let infoSpy: any;

  beforeEach(() => {
    infoSpy = vi.spyOn(logApp, 'info').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const loggedMeta = () => infoSpy.mock.calls[0][1];

  it('should log at info level, never as a platform error', () => {
    const errorSpy = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    logMalformedRequest(mockRequest(), uploadError());
    expect(infoSpy).toHaveBeenCalledTimes(1);
    expect(errorSpy).not.toHaveBeenCalled();
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('should carry the request id returned to the caller', () => {
    logMalformedRequest(mockRequest({ res: { locals: { requestId: 'req-42' } } }), uploadError());
    expect(loggedMeta().request_id).toBe('req-42');
  });

  it('should default to the http message and accept a caller supplied one', () => {
    logMalformedRequest(mockRequest(), uploadError());
    expect(infoSpy.mock.calls[0][0]).toBe('Malformed http request call');
    logMalformedRequest(mockRequest(), uploadError(), 'Malformed graphql request call');
    expect(infoSpy.mock.calls[1][0]).toBe('Malformed graphql request call');
  });

  it('should carry the error identity and the request shape', () => {
    logMalformedRequest(mockRequest({
      method: 'POST',
      originalUrl: '/graphql',
      headers: { 'content-type': 'multipart/form-data', 'content-length': '512', 'user-agent': 'python-requests/2.31.0' },
    }), bodyParseError());

    expect(loggedMeta()).toMatchObject({
      reason: 'Unexpected end of JSON input',
      errorName: 'SyntaxError',
      errorType: 'entity.parse.failed',
      status: 400,
      method: 'POST',
      path: '/graphql',
      userAgent: 'python-requests/2.31.0',
      ip: '10.0.0.1',
      contentType: 'multipart/form-data',
      contentLength: '512',
    });
  });

  it('should report the scheme of a token caller, never the token', () => {
    logMalformedRequest(mockRequest({ headers: { authorization: 'Bearer 2b4f1c9e-super-secret-token' } }), uploadError());

    expect(loggedMeta().authScheme).toBe('Bearer');
    expect(loggedMeta().userId).toBeUndefined();
    expect(JSON.stringify(loggedMeta())).not.toContain('super-secret-token');
  });

  it('should report an unparsable authorization header as unknown, never as its own content', () => {
    // A malformed client can send a raw credential with no separating space.
    logMalformedRequest(mockRequest({ headers: { authorization: 'flgrn_octi_tkn_2b4f1c9e' } }), uploadError());

    expect(loggedMeta().authScheme).toBe('unknown');
    expect(JSON.stringify(loggedMeta())).not.toContain('flgrn_octi_tkn');
  });

  it('should report an unsupported scheme as unknown', () => {
    logMalformedRequest(mockRequest({ headers: { authorization: 'Digest username="admin", response="deadbeef"' } }), uploadError());

    expect(loggedMeta().authScheme).toBe('unknown');
    expect(JSON.stringify(loggedMeta())).not.toContain('deadbeef');
  });

  it('should normalize the scheme case, since it is case insensitive on the wire', () => {
    logMalformedRequest(mockRequest({ headers: { authorization: 'bearer 2b4f1c9e-super-secret-token' } }), uploadError());

    expect(loggedMeta().authScheme).toBe('Bearer');
  });

  it('should report a basic auth caller by its scheme', () => {
    logMalformedRequest(mockRequest({ headers: { authorization: 'Basic dXNlcjpwYXNz' } }), uploadError());

    expect(loggedMeta().authScheme).toBe('Basic');
    expect(JSON.stringify(loggedMeta())).not.toContain('dXNlcjpwYXNz');
  });

  it('should report a session caller as session, with its user id', () => {
    logMalformedRequest(mockRequest({ session: { user: { id: 'user-id-1' } } }), uploadError());

    expect(loggedMeta().authScheme).toBe('session');
    expect(loggedMeta().userId).toBe('user-id-1');
  });

  it('should report an anonymous caller explicitly rather than leaving the field out', () => {
    logMalformedRequest(mockRequest(), uploadError());

    // An absent authScheme would then mean a bug in the helper, not an anonymous caller.
    expect(loggedMeta().authScheme).toBe('unauthenticated');
    expect('authScheme' in loggedMeta()).toBe(true);
  });

  it('should treat an empty authorization header as no credential at all', () => {
    logMalformedRequest(mockRequest({ headers: { authorization: '' } }), uploadError());

    expect(loggedMeta().authScheme).toBe('unauthenticated');
  });

  it('should carry the opencti job headers, which name a connector caller', () => {
    logMalformedRequest(mockRequest({
      headers: { 'opencti-work-id': 'work--123', 'opencti-draft-id': 'draft--456' },
    }), uploadError());

    expect(loggedMeta()).toMatchObject({ workId: 'work--123', draftId: 'draft--456' });
  });

  it('should carry the forwarded address, since req.ip is the proxy behind an untrusted one', () => {
    logMalformedRequest(mockRequest({ ip: '10.0.0.254', headers: { 'x-forwarded-for': '203.0.113.7' } }), uploadError());

    expect(loggedMeta()).toMatchObject({ ip: '10.0.0.254', forwardedFor: '203.0.113.7' });
  });

  it('should log the pathname only, never the query string', () => {
    // The platform accepts credentials in the query string, so originalUrl must not be logged raw.
    logMalformedRequest(mockRequest({
      method: 'GET',
      originalUrl: '/health?health_access_key=super-secret-key&details=true',
      headers: { referer: 'https://opencti.example/auth/oidc/callback?code=auth-code-1&state=xyz' },
    }), paramDecodeError());

    expect(loggedMeta().path).toBe('/health');
    expect(loggedMeta().referer).toBe('https://opencti.example/auth/oidc/callback');
    const serialized = JSON.stringify(loggedMeta());
    expect(serialized).not.toContain('super-secret-key');
    expect(serialized).not.toContain('auth-code-1');
  });

  it('should fall back to req.url when originalUrl is absent, still without the query string', () => {
    logMalformedRequest(mockRequest({ originalUrl: undefined, url: '/graphql?debug=1' }), uploadError());

    expect(loggedMeta().path).toBe('/graphql');
  });

  it('should never log the raw body that body-parser attaches to a parse error', () => {
    logMalformedRequest(mockRequest(), bodyParseError());

    expect(JSON.stringify(loggedMeta())).not.toContain('hunter2');
    expect(loggedMeta().body).toBeUndefined();
  });
});

describe('httpUtils: request id', () => {
  it('should reuse a safe incoming request id', () => {
    expect(resolveRequestId('abc-123_DEF.456')).toBe('abc-123_DEF.456');
  });

  it('should generate a uuid when there is no incoming request id', () => {
    expect(resolveRequestId(undefined)).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it('should not reuse an incoming request id that could inject the logs', () => {
    const injected = 'abc\n{"level":"info"}';
    expect(resolveRequestId(injected)).not.toBe(injected);
    expect(resolveRequestId('a'.repeat(129))).not.toBe('a'.repeat(129));
    expect(resolveRequestId(['abc', 'def'])).not.toBe('abc');
  });

  it('should set the request id on the response and in its header', () => {
    const req = { headers: { 'x-request-id': 'from-the-proxy' } } as unknown as Request;
    const res = { locals: {}, setHeader: vi.fn() } as unknown as Response;
    const next = vi.fn();
    requestIdMiddleware(req, res, next);
    expect(getRequestId(res)).toBe('from-the-proxy');
    expect(res.setHeader).toHaveBeenCalledWith('X-Request-ID', 'from-the-proxy');
    expect(next).toHaveBeenCalled();
  });
});

describe('httpUtils: error messages', () => {
  it('should keep the message of the errors written for the caller', () => {
    expect(safeErrorMessage(FunctionalError('Name is required'))).toBe('Name is required');
    expect(safeErrorMessage(ForbiddenAccess())).toBe('You are not allowed to do this.');
    expect(safeErrorMessage(ResourceNotFoundError('Catalog logo not found'))).toBe('Catalog logo not found');
    expect(safeErrorMessage(DraftLockedError('Could not find draft workspace'))).toBe('Could not find draft workspace');
  });

  it('should hide the message of a platform failure', () => {
    expect(safeErrorMessage(DatabaseError('connect ECONNREFUSED 10.0.0.5:9200'))).toBe(SERVER_ERROR_MESSAGE);
    expect(safeErrorMessage(new Error('ENOENT: no such file or directory, open /opt/opencti/config'))).toBe(SERVER_ERROR_MESSAGE);
    expect(safeErrorMessage(undefined)).toBe(SERVER_ERROR_MESSAGE);
  });

  it('should build an error body with the request id', () => {
    const res = { locals: { requestId: 'req-1' } } as unknown as Response;
    expect(errorBody(res, new Error('internal'))).toEqual({ status: 'error', error: SERVER_ERROR_MESSAGE, request_id: 'req-1' });
  });

  it('should answer a caller mistake with the message of clientErrorResponse', () => {
    const parseError = Object.assign(new Error('Unexpected token } in JSON at position 12'), { status: 400, type: 'entity.parse.failed' });
    expect(errorResponse(parseError, 'req-2')).toEqual({
      status: 400,
      body: { status: 'error', error: 'Invalid json in request body', request_id: 'req-2' },
    });
  });

  it('should answer any other error with a generic 500', () => {
    expect(errorResponse(new Error('connect ECONNREFUSED 10.0.0.5:6379'), 'req-3')).toEqual({
      status: 500,
      body: { status: 'error', error: SERVER_ERROR_MESSAGE, request_id: 'req-3' },
    });
  });
});
