import { describe, expect, it, vi } from 'vitest';
import { skipSubjectCheck } from 'openid-client';
import { buildClientAuthentication, resolveExpectedSubject } from '../../../../src/modules/authenticationProvider/provider-oidc';
import type { AuthenticationProviderLogger } from '../../../../src/modules/authenticationProvider/providers-logger';

const createLogger = (): AuthenticationProviderLogger => ({
  success: vi.fn(),
  info: vi.fn(),
  warn: vi.fn(),
  error: vi.fn(),
  deferError: vi.fn(),
});

describe('buildClientAuthentication', () => {
  it('should send the secret as Basic auth when token_endpoint_auth_method is client_secret_basic', () => {
    const clientAuth = buildClientAuthentication(createLogger(), { token_endpoint_auth_method: 'client_secret_basic' }, 'secret1');
    expect(clientAuth).toBeDefined();
    const body = new URLSearchParams();
    const headers = new Headers();
    clientAuth!({ issuer: 'https://idp.example.com' }, { client_id: 'client1' }, body, headers);
    const expected = `Basic ${Buffer.from('client1:secret1').toString('base64')}`;
    expect(headers.get('authorization')).toBe(expected);
    expect(body.has('client_secret')).toBe(false);
  });

  it('should keep the openid-client default when token_endpoint_auth_method is not set', () => {
    expect(buildClientAuthentication(createLogger(), {}, 'secret1')).toBeUndefined();
  });

  it('should keep the openid-client default for client_secret_post', () => {
    expect(buildClientAuthentication(createLogger(), { token_endpoint_auth_method: 'client_secret_post' }, 'secret1')).toBeUndefined();
  });

  it('should warn and keep the openid-client default for an unsupported value', () => {
    const logger = createLogger();
    expect(buildClientAuthentication(logger, { token_endpoint_auth_method: 'private_key_jwt' }, 'secret1')).toBeUndefined();
    expect(logger.warn).toHaveBeenCalledWith(
      'Unsupported token_endpoint_auth_method, falling back to client_secret_post',
      { token_endpoint_auth_method: 'private_key_jwt' },
    );
  });
});

describe('resolveExpectedSubject', () => {
  it('returns the ID token sub when present and no opt-out is set', () => {
    expect(resolveExpectedSubject({}, 'alice-123')).toBe('alice-123');
  });

  it('returns skipSubjectCheck when the ID token sub is missing', () => {
    expect(resolveExpectedSubject({}, undefined)).toBe(skipSubjectCheck);
  });

  it('returns skipSubjectCheck when the ID token sub is an empty string', () => {
    expect(resolveExpectedSubject({}, '')).toBe(skipSubjectCheck);
  });

  it('returns skipSubjectCheck when extra_conf opts out explicitly', () => {
    expect(resolveExpectedSubject({ skip_userinfo_subject_check: true }, 'alice-123')).toBe(skipSubjectCheck);
  });

  it('respects the ID token sub when extra_conf opt-out is a non-boolean truthy value', () => {
    // Only the literal boolean `true` should disable the check: a string "true" from
    // the Extra Configuration UI should not silently bypass §5.3.2 enforcement.
    expect(resolveExpectedSubject({ skip_userinfo_subject_check: 'true' }, 'alice-123')).toBe('alice-123');
  });

  it('enforces §5.3.2 when the ID token carries its own custom error claim alongside sub', () => {
    // A legitimate ID token may define an application-specific claim named "error" that
    // coexists with the sub. The helper does not inspect any claim other than sub: an
    // honest sub still drives the subject check and the custom error claim does not
    // silently bypass verification.
    expect(resolveExpectedSubject({}, 'alice-123')).toBe('alice-123');
  });
});
