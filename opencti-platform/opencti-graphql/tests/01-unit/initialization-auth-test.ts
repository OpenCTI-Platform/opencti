import { afterEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../src/config/conf';
import * as userBasicAuth from '../../src/modules/user/user-basic-auth';
import { checkAuthenticationSecurity } from '../../src/initialization';

// The migrations are loaded through a glob import that only the build resolves
vi.mock('../../src/database/migration', () => ({ applyMigration: vi.fn(), lastAvailableMigrationTime: vi.fn() }));

describe('checkAuthenticationSecurity', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should warn at startup when the authentication switch is off', () => {
    // Given
    vi.spyOn(userBasicAuth, 'isAuthenticationSecureByDefault').mockReturnValue(false);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkAuthenticationSecurity();

    // Then
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('app:authentication:secure_by_default=false'));
  });

  it('should not warn when the authentication switch is on', () => {
    // Given
    vi.spyOn(userBasicAuth, 'isAuthenticationSecureByDefault').mockReturnValue(true);
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkAuthenticationSecurity();

    // Then
    expect(warn).not.toHaveBeenCalled();
  });
});
