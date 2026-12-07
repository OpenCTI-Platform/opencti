import { afterEach, describe, expect, it, vi } from 'vitest';
import conf, { logApp } from '../../src/config/conf';
import * as httpConfig from '../../src/http/httpConfig';
import { checkAuthenticationSecurity, checkHttpSecurity } from '../../src/initialization';

// The migrations are loaded through a glob import that only the build resolves
vi.mock('../../src/database/migration', () => ({ applyMigration: vi.fn(), lastAvailableMigrationTime: vi.fn() }));

describe('checkHttpSecurity', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should warn at startup when the HTTP switch is off', () => {
    // Given
    vi.spyOn(httpConfig, 'isHttpSecureByDefault').mockReturnValue(false);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkHttpSecurity();

    // Then
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('app:http:secure_by_default=false'));
  });

  it('should warn at startup when not only the listed proxies are trusted', () => {
    // Given
    vi.spyOn(httpConfig, 'isHttpSecureByDefault').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isTrustOnlyListedProxies').mockReturnValue(false);
    vi.spyOn(httpConfig, 'isCrossOriginPublicStreamAllowed').mockReturnValue(false);
    vi.spyOn(httpConfig, 'getInvalidHttpMaxRedirects').mockReturnValue(undefined);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkHttpSecurity();

    // Then
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('app:http:trust_only_listed_proxies=false'));
  });

  it('should warn at startup when any website can read the public live streams', () => {
    // Given
    vi.spyOn(httpConfig, 'isHttpSecureByDefault').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isTrustOnlyListedProxies').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isCrossOriginPublicStreamAllowed').mockReturnValue(true);
    vi.spyOn(httpConfig, 'getInvalidHttpMaxRedirects').mockReturnValue(undefined);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkHttpSecurity();

    // Then
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('app:http:allow_cross_origin_public_streams=true'));
  });

  it('should not warn when the HTTP switch is on', () => {
    // Given
    vi.spyOn(httpConfig, 'isHttpSecureByDefault').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isTrustOnlyListedProxies').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isCrossOriginPublicStreamAllowed').mockReturnValue(false);
    vi.spyOn(httpConfig, 'getInvalidHttpMaxRedirects').mockReturnValue(undefined);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkHttpSecurity();

    // Then
    expect(warn).not.toHaveBeenCalled();
  });

  it('should log and refuse an invalid trust_proxy_addresses at startup', () => {
    // Given
    vi.spyOn(httpConfig, 'getTrustProxyAddresses').mockReturnValue(['proxy.internal']);
    const error = vi.spyOn(logApp, 'error').mockImplementation(() => {});
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When / Then
    expect(() => checkHttpSecurity()).toThrow('Invalid trust_proxy_addresses');
    expect(error).toHaveBeenCalledWith('[OPENCTI] Trusted proxies configuration is invalid', { cause: expect.any(Error) });
    expect(warn).not.toHaveBeenCalled();
  });

  it('should warn at startup when the number of redirects is invalid', () => {
    // Given
    vi.spyOn(httpConfig, 'isHttpSecureByDefault').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isTrustOnlyListedProxies').mockReturnValue(true);
    vi.spyOn(httpConfig, 'isCrossOriginPublicStreamAllowed').mockReturnValue(false);
    vi.spyOn(httpConfig, 'getInvalidHttpMaxRedirects').mockReturnValue('3x');
    vi.spyOn(httpConfig, 'getHttpMaxRedirects').mockReturnValue(5);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkHttpSecurity();

    // Then
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('app:http:max_redirects'), { value: '3x', default: 5 });
  });
});

describe('checkAuthenticationSecurity', () => {
  afterEach(() => {
    conf.clear('app:authentication:secure_by_default');
    vi.restoreAllMocks();
  });

  it('should warn at startup when the authentication switch is off', () => {
    // Given
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkAuthenticationSecurity();

    // Then
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('app:authentication:secure_by_default=false'));
  });

  it('should not warn when the authentication switch is on', () => {
    // Given
    conf.set('app:authentication:secure_by_default', true);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkAuthenticationSecurity();

    // Then
    expect(warn).not.toHaveBeenCalled();
  });
});
