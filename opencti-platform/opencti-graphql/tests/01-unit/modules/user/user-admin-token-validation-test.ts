import { describe, expect, it } from 'vitest';
import { validateOpenCtiToken } from '../../../../src/modules/user/user-domain';

describe('validateOpenCtiToken', () => {
  const VALID_SUFFIX = 'A'.repeat(64);
  const VALID_TOKEN = `flgrn_octi_tkn_${VALID_SUFFIX}`;

  it('should return false for null, undefined, or empty token', () => {
    expect(validateOpenCtiToken(null)).toBe(false);
    expect(validateOpenCtiToken(undefined)).toBe(false);
    expect(validateOpenCtiToken('')).toBe(false);
  });

  it('should return false for token without the correct prefix', () => {
    const wrongPrefixToken = `wrong_prefix_${VALID_SUFFIX}`;
    expect(validateOpenCtiToken(wrongPrefixToken)).toBe(false);
  });

  it('should return false for token with correct prefix but incorrect length', () => {
    const tooShort = 'flgrn_octi_tkn_' + 'A'.repeat(63);
    const tooLong = 'flgrn_octi_tkn_' + 'A'.repeat(65);
    expect(validateOpenCtiToken(tooShort)).toBe(false);
    expect(validateOpenCtiToken(tooLong)).toBe(false);
  });

  it('should return false for token with correct prefix and length but invalid characters', () => {
    const invalidChars = 'flgrn_octi_tkn_' + 'A'.repeat(63) + '!';
    expect(validateOpenCtiToken(invalidChars)).toBe(false);
  });

  it('should return true for a valid OpenCTI token', () => {
    expect(validateOpenCtiToken(VALID_TOKEN)).toBe(true);
  });

  it('should return true for a valid OpenCTI token with mixed allowed characters', () => {
    const mixedSuffix = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'.padEnd(64, 'X');
    const mixedToken = `flgrn_octi_tkn_${mixedSuffix}`;
    expect(validateOpenCtiToken(mixedToken)).toBe(true);
  });
});
