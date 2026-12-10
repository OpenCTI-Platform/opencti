import { afterEach, describe, expect, it, vi } from 'vitest';
import express, { type Request } from 'express';
import { logApp } from '../../../src/config/conf';
import * as httpConfig from '../../../src/http/httpConfig';
import { checkTrustedProxies, compileTrustedProxies, configureTrustedProxies, createUnlistedProxyWarning, UNLISTED_PROXY_LOG_MAX_ENTRIES } from '../../../src/http/httpTrustProxy';

const CLIENT_IP = '203.0.113.7';

type Headers = Record<string, string>;
const forwardedFor = (addresses: string): Headers => ({ 'x-forwarded-for': addresses });

// Request served by an Express application configured like the platform: req.ip is computed by Express itself.
const buildRequest = (listedProxies: string[], trustOnlyListedProxies: boolean, remoteAddress: string, headers: Headers = {}) => {
  const app = express();
  app.set('trust proxy', compileTrustedProxies(listedProxies, trustOnlyListedProxies));
  const req = Object.create(app.request) as Request;
  Object.assign(req, { headers, socket: { remoteAddress } });
  return req;
};

describe('compileTrustedProxies', () => {
  it('should trust link-local and private proxies when not only the listed proxies are trusted', () => {
    expect(buildRequest([], false, '10.0.0.5', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
    expect(buildRequest([], false, '169.254.0.5', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
    expect(buildRequest([], false, 'fd00::5', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
  });

  it('should not trust an unlisted private proxy when only the listed proxies are trusted', () => {
    expect(buildRequest([], true, '10.0.0.5', forwardedFor(CLIENT_IP)).ip).toBe('10.0.0.5');
    expect(buildRequest([], true, '169.254.0.5', forwardedFor(CLIENT_IP)).ip).toBe('169.254.0.5');
    expect(buildRequest([], true, '::ffff:192.168.1.5', forwardedFor(CLIENT_IP)).ip).toBe('::ffff:192.168.1.5');
  });

  it('should trust a listed proxy when only the listed proxies are trusted', () => {
    expect(buildRequest(['10.0.0.5'], true, '10.0.0.5', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
    expect(buildRequest(['10.0.0.0/8'], true, '10.1.2.3', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
    expect(buildRequest(['uniquelocal'], true, '192.168.1.5', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
  });

  it('should always trust loopback', () => {
    expect(buildRequest([], true, '127.0.0.1', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
    expect(buildRequest([], true, '::1', forwardedFor(CLIENT_IP)).ip).toBe(CLIENT_IP);
  });

  it('should never trust a public address that is not listed', () => {
    expect(buildRequest([], false, '198.51.100.9', forwardedFor(CLIENT_IP)).ip).toBe('198.51.100.9');
    expect(buildRequest([], true, '198.51.100.9', forwardedFor(CLIENT_IP)).ip).toBe('198.51.100.9');
  });

  it('should stop at the first untrusted proxy of the chain', () => {
    expect(buildRequest([], true, '127.0.0.1', forwardedFor(`${CLIENT_IP}, 10.0.0.5`)).ip).toBe('10.0.0.5');
    expect(buildRequest(['10.0.0.5'], true, '127.0.0.1', forwardedFor(`${CLIENT_IP}, 10.0.0.5`)).ip).toBe(CLIENT_IP);
  });

  it('should only read the protocol and host from a trusted proxy', () => {
    const headers = { 'x-forwarded-proto': 'https', 'x-forwarded-host': 'cti.example', host: 'opencti' };

    const trusted = buildRequest([], false, '10.0.0.5', headers);
    expect(trusted.protocol).toBe('https');
    expect(trusted.hostname).toBe('cti.example');
    const untrusted = buildRequest([], true, '10.0.0.5', headers);
    expect(untrusted.protocol).toBe('http');
    expect(untrusted.hostname).toBe('opencti');
  });

  it('should name the invalid entries of trust_proxy_addresses', () => {
    expect.assertions(2);
    try {
      compileTrustedProxies(['10.0.0.5', 'proxy.internal', '10.0.0.0/99'], true);
    } catch (error: any) {
      expect(error.message).toContain('trust_proxy_addresses');
      expect(error.extensions.data.invalid_entries).toEqual(['proxy.internal', '10.0.0.0/99']);
    }
  });
});

describe('checkTrustedProxies', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should refuse an invalid trust_proxy_addresses at startup', () => {
    vi.spyOn(httpConfig, 'getTrustProxyAddresses').mockReturnValue(['proxy.internal']);

    expect(() => checkTrustedProxies()).toThrow('Invalid trust_proxy_addresses');
  });

  it('should refuse the trust_proxy_addresses values that are not strings at startup', () => {
    expect.assertions(2);
    vi.spyOn(httpConfig, 'getTrustProxyAddresses').mockReturnValue(['10.0.0.5']);
    vi.spyOn(httpConfig, 'getMalformedTrustProxyAddresses').mockReturnValue([false, null]);
    try {
      checkTrustedProxies();
    } catch (error: any) {
      expect(error.message).toContain('Invalid trust_proxy_addresses');
      expect(error.extensions.data.invalid_entries).toEqual([false, null]);
    }
  });

  it('should accept a valid trust_proxy_addresses at startup', () => {
    vi.spyOn(httpConfig, 'getTrustProxyAddresses').mockReturnValue(['10.0.0.5', 'fd00::/8']);

    expect(() => checkTrustedProxies()).not.toThrow();
  });
});

describe('createUnlistedProxyWarning', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const createWarning = (listedProxies: string[]) => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    const warning = createUnlistedProxyWarning(listedProxies);
    const next = vi.fn();
    const send = (remoteAddress: string, headers?: Headers) => {
      warning(buildRequest(listedProxies, false, remoteAddress, headers), {} as any, next);
    };
    return { warn, next, send };
  };

  it('should warn about an unlisted private proxy setting the client IP address', () => {
    const { warn, next, send } = createWarning([]);

    send('10.0.0.5', forwardedFor(CLIENT_IP));

    expect(warn).toHaveBeenCalledWith(expect.stringContaining('trust_proxy_addresses'), { proxy_address: '10.0.0.5' });
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('should warn about an unlisted private proxy inside the chain', () => {
    const { warn, send } = createWarning([]);

    send('127.0.0.1', forwardedFor(`${CLIENT_IP}, 10.0.0.5`));

    expect(warn).toHaveBeenCalledWith(expect.any(String), { proxy_address: '10.0.0.5' });
  });

  it('should warn about every unlisted private proxy of the chain at once', () => {
    const { warn, send } = createWarning([]);

    send('10.0.0.5', forwardedFor(`${CLIENT_IP}, 10.0.0.6`));

    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn).toHaveBeenCalledWith(expect.any(String), { proxy_address: '10.0.0.5' });
    expect(warn).toHaveBeenCalledWith(expect.any(String), { proxy_address: '10.0.0.6' });
  });

  it('should only warn about the unlisted proxies of the chain', () => {
    const { warn, send } = createWarning(['10.0.0.5']);

    send('10.0.0.5', forwardedFor(`${CLIENT_IP}, 10.0.0.6`));

    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(expect.any(String), { proxy_address: '10.0.0.6' });
  });

  it('should not warn about the client nor the addresses beyond it', () => {
    const { warn, send } = createWarning([]);

    // 198.51.100.9 is not trusted: it is the client, and 10.0.0.7 is an address it wrote itself
    send('10.0.0.5', forwardedFor('10.0.0.7, 198.51.100.9'));

    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(expect.any(String), { proxy_address: '10.0.0.5' });
  });

  it.each(['x-forwarded-proto', 'x-forwarded-host'])('should warn about an unlisted private proxy setting %s only', (header) => {
    const { warn, send } = createWarning([]);

    send('10.0.0.5', { [header]: 'value' });

    expect(warn).toHaveBeenCalledWith(expect.any(String), { proxy_address: '10.0.0.5' });
  });

  it('should warn once per proxy per hour', () => {
    vi.useFakeTimers();
    const { warn, send } = createWarning([]);

    send('10.0.0.5', forwardedFor(CLIENT_IP));
    send('10.0.0.5', forwardedFor('198.51.100.1'));
    send('10.0.0.6', forwardedFor(CLIENT_IP));
    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn).toHaveBeenNthCalledWith(2, expect.any(String), { proxy_address: '10.0.0.6' });

    vi.advanceTimersByTime(3_600_000);
    send('10.0.0.5', forwardedFor(CLIENT_IP));
    expect(warn).toHaveBeenCalledTimes(3);
  });

  it('should log at most the maximum number of proxies per hour', () => {
    vi.useFakeTimers();
    const { warn, send } = createWarning([]);
    const proxyAddress = (index: number) => `10.0.${Math.floor(index / 256)}.${index % 256}`;

    for (let index = 0; index < UNLISTED_PROXY_LOG_MAX_ENTRIES; index += 1) {
      send(proxyAddress(index), forwardedFor(CLIENT_IP));
    }
    expect(warn).toHaveBeenCalledTimes(UNLISTED_PROXY_LOG_MAX_ENTRIES);
    // Within the hour: the logged proxies stay throttled, and the new ones are not logged
    send(proxyAddress(0), forwardedFor(CLIENT_IP));
    send(proxyAddress(UNLISTED_PROXY_LOG_MAX_ENTRIES), forwardedFor(CLIENT_IP));
    send(proxyAddress(UNLISTED_PROXY_LOG_MAX_ENTRIES + 1), forwardedFor(CLIENT_IP));
    expect(warn).toHaveBeenCalledTimes(UNLISTED_PROXY_LOG_MAX_ENTRIES);

    // An hour later, the old records expire and new proxies are logged again
    vi.advanceTimersByTime(3_600_000);
    send(proxyAddress(UNLISTED_PROXY_LOG_MAX_ENTRIES), forwardedFor(CLIENT_IP));
    expect(warn).toHaveBeenCalledTimes(UNLISTED_PROXY_LOG_MAX_ENTRIES + 1);
    expect(warn).toHaveBeenLastCalledWith(expect.any(String), { proxy_address: proxyAddress(UNLISTED_PROXY_LOG_MAX_ENTRIES) });
  });

  it('should not warn about a listed proxy, loopback, a public address or a request without forwarded headers', () => {
    const { warn, next, send } = createWarning(['10.0.0.5']);

    send('10.0.0.5', forwardedFor(CLIENT_IP));
    send('10.0.0.5', { 'x-forwarded-proto': 'https' });
    send('127.0.0.1', forwardedFor(CLIENT_IP));
    send('127.0.0.1', { 'x-forwarded-proto': 'https' });
    send('198.51.100.9', forwardedFor(CLIENT_IP));
    send('198.51.100.9', { 'x-forwarded-proto': 'https' });
    send('10.0.0.6');

    expect(warn).not.toHaveBeenCalled();
    expect(next).toHaveBeenCalledTimes(7);
  });
});

describe('configureTrustedProxies', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  // Runs a request through the application: the route answers without calling next, like the GraphQL endpoint.
  const serve = (trustOnlyListedProxies: boolean, remoteAddress: string, headers: Headers) => {
    vi.spyOn(httpConfig, 'getTrustProxyAddresses').mockReturnValue(['10.0.0.9']);
    vi.spyOn(httpConfig, 'isTrustOnlyListedProxies').mockReturnValue(trustOnlyListedProxies);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    const app = express();
    configureTrustedProxies(app);
    let clientIp: string | undefined;
    app.get('/graphql', (req) => {
      clientIp = req.ip;
    });
    app({ method: 'GET', url: '/graphql', headers, socket: { remoteAddress } } as any, { setHeader: () => {} } as any);
    return { warn, clientIp };
  };

  it('should warn before the routes registered after it while not only the listed proxies are trusted', () => {
    const { warn, clientIp } = serve(false, '10.0.0.5', forwardedFor(CLIENT_IP));

    expect(clientIp).toBe(CLIENT_IP);
    expect(warn).toHaveBeenCalledWith(expect.any(String), { proxy_address: '10.0.0.5' });
  });

  it('should only trust the listed proxies when enabled, without warning', () => {
    const unlisted = serve(true, '10.0.0.5', forwardedFor(CLIENT_IP));
    expect(unlisted.clientIp).toBe('10.0.0.5');
    expect(unlisted.warn).not.toHaveBeenCalled();

    vi.restoreAllMocks();
    const listed = serve(true, '10.0.0.9', forwardedFor(CLIENT_IP));
    expect(listed.clientIp).toBe(CLIENT_IP);
  });
});
