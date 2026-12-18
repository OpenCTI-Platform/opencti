import { afterEach, describe, expect, it, vi } from 'vitest';
import { logApp } from '../../src/config/conf';
import { checkGraphqlSecurity } from '../../src/initialization';

const state = vi.hoisted(() => ({ graphqlSecureByDefault: false }));

vi.mock('../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/config/conf')>();
  return {
    ...actual,
    get GRAPHQL_SECURE_BY_DEFAULT() {
      return state.graphqlSecureByDefault;
    },
  };
});

// The migrations are loaded through a glob import that only the build resolves
vi.mock('../../src/database/migration', () => ({ applyMigration: vi.fn(), lastAvailableMigrationTime: vi.fn() }));

describe('checkGraphqlSecurity', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should warn at startup when the GraphQL switch is off', () => {
    // Given
    state.graphqlSecureByDefault = false;
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkGraphqlSecurity();

    // Then
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('app:graphql:secure_by_default=false'));
  });

  it('should not warn when the GraphQL switch is on', () => {
    // Given
    state.graphqlSecureByDefault = true;
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});

    // When
    checkGraphqlSecurity();

    // Then
    expect(warn).not.toHaveBeenCalled();
  });
});
