import { afterEach, describe, expect, it, vi } from 'vitest';

// The HTTP options are read once, when the module is loaded:
// reload it with the given environment variables.
const loadHttpConfig = async (env: Record<string, string>) => {
  Object.entries(env).forEach(([key, value]) => vi.stubEnv(key, value));
  vi.resetModules();
  return import('../../../src/http/httpConfig');
};

describe('HTTP secure defaults', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('should keep the current defaults when disabled globally', async () => {
    const httpConfig = await loadHttpConfig({});

    expect(httpConfig.isHttpSecureByDefault()).toBe(false);
    expect(httpConfig.isUnsecureHttpResourceAllowed()).toBe(true);
    expect(httpConfig.isUpgradeInsecureRequestsEnabled()).toBe(false);
    expect(httpConfig.getRateProtectionTimeWindowMs()).toBe(1000);
    expect(httpConfig.getRateProtectionMaxRequests()).toBe(10000);
    expect(httpConfig.getMaxPayloadBodySize()).toBe('50mb');
    expect(httpConfig.getMaxPayloadBodySizeInBytes()).toBe(50 * 1024 * 1024);
    expect(httpConfig.getHttpMaxRedirects()).toBe(21);
    expect(httpConfig.getInvalidHttpMaxRedirects()).toBeUndefined();
    expect(httpConfig.isTrustOnlyListedProxies()).toBe(false);
    expect(httpConfig.getTrustProxyAddresses()).toEqual([]);
    expect(httpConfig.isCrossOriginPublicStreamAllowed()).toBe(true);
  });

  it('should apply the secure defaults when enabled globally', async () => {
    const httpConfig = await loadHttpConfig({ APP__HTTP__SECURE_BY_DEFAULT: 'true' });

    expect(httpConfig.isHttpSecureByDefault()).toBe(true);
    expect(httpConfig.isUnsecureHttpResourceAllowed()).toBe(false);
    // The switch alone keeps a platform served over plain HTTP usable
    expect(httpConfig.isUpgradeInsecureRequestsEnabled()).toBe(false);
    expect(httpConfig.getRateProtectionTimeWindowMs()).toBe(60000);
    expect(httpConfig.getRateProtectionMaxRequests()).toBe(30000);
    expect(httpConfig.getMaxPayloadBodySize()).toBe('10mb');
    expect(httpConfig.getMaxPayloadBodySizeInBytes()).toBe(10 * 1024 * 1024);
    expect(httpConfig.getHttpMaxRedirects()).toBe(5);
    expect(httpConfig.isTrustOnlyListedProxies()).toBe(true);
    expect(httpConfig.isCrossOriginPublicStreamAllowed()).toBe(false);
  });

  it('should let the HTTP options override the global option', async () => {
    const httpConfig = await loadHttpConfig({
      APP__HTTP__SECURE_BY_DEFAULT: 'true',
      APP__ALLOW_UNSECURE_HTTP_RESOURCES: 'true',
      APP__RATE_PROTECTION__TIME_WINDOW: '1',
      APP__RATE_PROTECTION__MAX_REQUESTS: '10000',
      APP__MAX_PAYLOAD_BODY_SIZE: '50mb',
      APP__HTTP__MAX_REDIRECTS: '21',
      APP__HTTP__TRUST_ONLY_LISTED_PROXIES: 'false',
      APP__HTTP__ALLOW_CROSS_ORIGIN_PUBLIC_STREAMS: 'true',
    });

    expect(httpConfig.isTrustOnlyListedProxies()).toBe(false);
    expect(httpConfig.isCrossOriginPublicStreamAllowed()).toBe(true);
    expect(httpConfig.isUnsecureHttpResourceAllowed()).toBe(true);
    expect(httpConfig.getRateProtectionTimeWindowMs()).toBe(1000);
    expect(httpConfig.getRateProtectionMaxRequests()).toBe(10000);
    expect(httpConfig.getMaxPayloadBodySize()).toBe('50mb');
    expect(httpConfig.getHttpMaxRedirects()).toBe(21);
  });

  it('should let the HTTP options apply the secure values when disabled globally', async () => {
    const httpConfig = await loadHttpConfig({
      APP__ALLOW_UNSECURE_HTTP_RESOURCES: 'false',
      APP__HTTP__MAX_REDIRECTS: '0',
      APP__HTTP__TRUST_ONLY_LISTED_PROXIES: 'true',
      APP__HTTP__ALLOW_CROSS_ORIGIN_PUBLIC_STREAMS: 'false',
    });

    expect(httpConfig.isHttpSecureByDefault()).toBe(false);
    expect(httpConfig.isTrustOnlyListedProxies()).toBe(true);
    expect(httpConfig.isCrossOriginPublicStreamAllowed()).toBe(false);
    expect(httpConfig.isUnsecureHttpResourceAllowed()).toBe(false);
    expect(httpConfig.isUpgradeInsecureRequestsEnabled()).toBe(true);
    expect(httpConfig.getHttpMaxRedirects()).toBe(0);
    expect(httpConfig.getInvalidHttpMaxRedirects()).toBeUndefined();
  });

  it.each([
    ['a comma-separated list', '10.0.0.5, 10.1.0.0/16', ['10.0.0.5', '10.1.0.0/16']],
    ['a single address', '10.0.0.5', ['10.0.0.5']],
    ['a JSON array', '["10.0.0.5","fd00::/8"]', ['10.0.0.5', 'fd00::/8']],
  ])('should read the trusted proxies from %s in the environment variable', async (_, addresses, expected) => {
    const httpConfig = await loadHttpConfig({ TRUST_PROXY_ADDRESSES: addresses });

    expect(httpConfig.getTrustProxyAddresses()).toEqual(expected);
    expect(httpConfig.getMalformedTrustProxyAddresses()).toEqual([]);
  });

  it.each([
    ['unset', undefined, []],
    ['an empty JSON array', '[]', []],
    ['an empty string', '', []],
    ['false', 'false', []],
    ['0', '0', []],
    ['a boolean', 'true', [true]],
    ['a number', '12', [12]],
    // Not '[false]': nconf parses environment values twice, which turns a single-entry array into its entry
    ['an array with a boolean', '["10.0.0.5",false]', [false]],
    ['an array with a null entry', '["10.0.0.5",null]', [null]],
  ])('should report the trusted proxies that are not strings, with %s in the environment variable', async (_, addresses, expected) => {
    const httpConfig = await loadHttpConfig(addresses === undefined ? {} : { TRUST_PROXY_ADDRESSES: addresses });

    expect(httpConfig.getMalformedTrustProxyAddresses()).toEqual(expected);
  });

  it('should give the body size in bytes when the option is a number of bytes', async () => {
    const httpConfig = await loadHttpConfig({ APP__MAX_PAYLOAD_BODY_SIZE: '2097152' });

    expect(httpConfig.getMaxPayloadBodySizeInBytes()).toBe(2097152);
  });

  it.each(['many', '0.5', '21garbage', '-1', '9'.repeat(400)])('should fall back to the default number of redirects when the option is %s', async (maxRedirects) => {
    const httpConfig = await loadHttpConfig({ APP__HTTP__SECURE_BY_DEFAULT: 'true', APP__HTTP__MAX_REDIRECTS: maxRedirects });

    expect(httpConfig.getHttpMaxRedirects()).toBe(5);
    expect(httpConfig.getInvalidHttpMaxRedirects()).toBeDefined();
  });

  it('should not report an empty number of redirects as invalid', async () => {
    const httpConfig = await loadHttpConfig({ APP__HTTP__MAX_REDIRECTS: '' });

    expect(httpConfig.getHttpMaxRedirects()).toBe(21);
    expect(httpConfig.getInvalidHttpMaxRedirects()).toBeUndefined();
  });
});
