import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  encodeOidcState,
  decodeOidcState,
  buildPublicHelmetParameters,
  buildDefaultHelmetParameters,
  buildRateLimiterOptions,
  buildGraphqlUploadOptions,
} from '../../../src/http/httpUtils';
import * as httpConfig from '../../../src/http/httpConfig';
import { getRateProtectionIpSkipList, getRateProtectionTimeWindowMs } from '../../../src/http/httpConfig';
import type { Request, Response } from 'express';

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

describe('httpUtils: buildGraphqlUploadOptions', () => {
  const defaultFileLimits = { maxFileSize: 1024 * 1024 * 1024, maxFiles: 20 };

  it('should apply the platform default upload file limits', () => {
    expect(buildGraphqlUploadOptions()).toEqual(defaultFileLimits);
  });

  it('should always bound the uploaded files, graphql-upload accepting any size and count by default', () => {
    const options = buildGraphqlUploadOptions();
    expect(Number.isFinite(options.maxFileSize)).toBe(true);
    expect(Number.isFinite(options.maxFiles)).toBe(true);
  });

  it('should apply the configured upload file limits', () => {
    expect(buildGraphqlUploadOptions('10mb', 5)).toEqual({ maxFileSize: 10 * 1024 * 1024, maxFiles: 5 });
    expect(buildGraphqlUploadOptions(2097152, '3')).toEqual({ maxFileSize: 2097152, maxFiles: 3 });
  });

  it('should fall back to the platform default, never to unlimited, for an invalid upload file limit', () => {
    ['not-a-size', '', 0, -1, '0mb'].forEach((size) => {
      expect(buildGraphqlUploadOptions(size).maxFileSize).toBe(defaultFileLimits.maxFileSize);
    });
    ['not-a-number', '', 0, -1, 2.5, 'Infinity'].forEach((count) => {
      expect(buildGraphqlUploadOptions('10mb', count).maxFiles).toBe(defaultFileLimits.maxFiles);
    });
  });
});
