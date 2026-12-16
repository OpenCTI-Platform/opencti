import { describe, expect, it } from 'vitest';
import {
  AuthRequired,
  DatabaseError,
  ForbiddenAccess,
  FunctionalError,
  isAuthenticationError,
  isBusinessError,
  isFunctionalError,
  UnsupportedError,
  ValidationError,
} from '../../../src/config/errors';

describe('isAuthenticationError', () => {
  it('should recognize the refusal of a client that is not authenticated', () => {
    expect(isAuthenticationError(ForbiddenAccess('User must be authenticated'))).toBe(true);
    expect(isAuthenticationError(AuthRequired())).toBe(true);
  });

  it('should not recognize the other errors', () => {
    expect(isAuthenticationError(DatabaseError('Fail to execute engine pagination'))).toBe(false);
    expect(isAuthenticationError(FunctionalError('This widget cannot be broken down'))).toBe(false);
    expect(isAuthenticationError(new Error('User must be authenticated'))).toBe(false);
    expect(isAuthenticationError(undefined)).toBe(false);
  });
});

describe('isFunctionalError', () => {
  it('should recognize a functional error', () => {
    expect(isFunctionalError(FunctionalError('This widget cannot be broken down', { reason: 'too_large' }))).toBe(true);
  });

  it('should not recognize the other errors', () => {
    expect(isFunctionalError(DatabaseError('Fail to execute engine pagination'))).toBe(false);
    expect(isFunctionalError(ForbiddenAccess('User must be authenticated'))).toBe(false);
    expect(isFunctionalError(new Error('Business validation'))).toBe(false);
    expect(isFunctionalError(undefined)).toBe(false);
  });
});

describe('isBusinessError', () => {
  it('should recognize the errors about what the user asked', () => {
    expect(isBusinessError(FunctionalError('This widget cannot be broken down'))).toBe(true);
    expect(isBusinessError(UnsupportedError('Stix filtering is not compatible with the provided filter key', { key: 'x' }))).toBe(true);
    expect(isBusinessError(ValidationError('Invalid value', 'name'))).toBe(true);
  });

  it('should not recognize the errors of the platform', () => {
    expect(isBusinessError(DatabaseError('Fail to execute engine pagination'))).toBe(false);
    expect(isBusinessError(AuthRequired())).toBe(false);
    expect(isBusinessError(new Error('Business validation'))).toBe(false);
    expect(isBusinessError(undefined)).toBe(false);
  });
});
