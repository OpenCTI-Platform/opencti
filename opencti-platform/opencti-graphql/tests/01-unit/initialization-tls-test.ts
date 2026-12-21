import { afterEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../src/config/conf';
import { checkTlsVerification } from '../../src/initialization';

const state = vi.hoisted(() => ({ tlsRejectUnauthorized: false }));

vi.mock('../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/config/conf')>();
  return {
    ...actual,
    get TLS_REJECT_UNAUTHORIZED() {
      return state.tlsRejectUnauthorized;
    },
  };
});

// The migrations are loaded through a glob import that only the build resolves
vi.mock('../../src/database/migration', () => ({ applyMigration: vi.fn(), lastAvailableMigrationTime: vi.fn() }));

describe('checkTlsVerification', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should warn at startup when the TLS switch is off', () => {
    // Given
    state.tlsRejectUnauthorized = false;
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkTlsVerification();

    // Then
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('tls:reject_unauthorized=false'));
  });

  it('should not warn when the TLS switch is on', () => {
    // Given
    state.tlsRejectUnauthorized = true;
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkTlsVerification();

    // Then
    expect(warn).not.toHaveBeenCalled();
  });
});
