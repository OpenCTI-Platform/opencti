import { beforeEach, describe, expect, it, vi } from 'vitest';

const env = vi.hoisted(() => ({ forced: false, enterprise: true }));
vi.mock('../../../../src/modules/authenticationProvider/authenticationProvider-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/authenticationProvider/authenticationProvider-domain')>()),
  findAllAuthenticationProvider: vi.fn(),
}));
vi.mock('../../../../src/modules/authenticationProvider/providers-configuration', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/authenticationProvider/providers-configuration')>()),
  isAuthenticationForcedFromEnv: () => env.forced,
}));
vi.mock('../../../../src/enterprise-edition/ee', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/enterprise-edition/ee')>()),
  isEnterpriseEdition: async () => env.enterprise,
}));
vi.mock('../../../../src/domain/settings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/domain/settings')>()),
  getSettings: vi.fn(),
  getSettingsFromDatabase: vi.fn(),
}));
vi.mock('../../../../src/domain/setting-auth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/domain/setting-auth')>()),
  updateLocalAuth: vi.fn(),
  updateCertAuth: vi.fn(),
  updateHeaderAuth: vi.fn(),
}));
vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  fullEntitiesList: vi.fn(),
}));

import { fullEntitiesList } from '../../../../src/database/middleware-loader';
import { updateCertAuth, updateHeaderAuth, updateLocalAuth } from '../../../../src/domain/setting-auth';
import { getSettings, getSettingsFromDatabase } from '../../../../src/domain/settings';
import { findAllAuthenticationProvider } from '../../../../src/modules/authenticationProvider/authenticationProvider-domain';
import { exportAuthenticationSettings } from '../../../../src/modules/authenticationProvider/authenticationSettings-export';
import { importAuthenticationSettings } from '../../../../src/modules/authenticationProvider/authenticationSettings-import';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const method = (overrides: Record<string, unknown> = {}) => ({
  enabled: false,
  description: 'Method',
  user_info_mapping: { email_expr: 'email', name_expr: 'name' },
  groups_mapping: { default_groups: [], groups_expr: [], groups_mapping: [], auto_create_groups: false, prevent_default_groups: false, extend_platform_groups: false },
  organizations_mapping: { default_organizations: [], organizations_expr: [], organizations_mapping: [], auto_create_organizations: false },
  ...overrides,
});
const platform = (overrides: Record<string, unknown> = {}) => {
  const settings = { id: 'settings-id', local_auth: { enabled: true }, cert_auth: method(), headers_auth: method({ headers_audit: ['x-user'] }), ...overrides };
  vi.mocked(getSettingsFromDatabase).mockResolvedValue(settings as never);
};
const bundleOf = async (overrides: Record<string, unknown> = {}) => {
  platform(overrides);
  const bundle = JSON.parse(JSON.stringify(await exportAuthenticationSettings(context)));
  platform();
  return bundle;
};
const run = (bundle: unknown, options: Record<string, unknown> = {}) => (
  importAuthenticationSettings(context, user, bundle, { mode: ConfigImportMode.Overwrite, ...options } as never)
);
const nothingWritten = () => [updateLocalAuth, updateCertAuth, updateHeaderAuth].forEach((update) => expect(update).not.toHaveBeenCalled());

beforeEach(() => {
  vi.resetAllMocks();
  Object.assign(env, { forced: false, enterprise: true });
  vi.mocked(getSettings).mockResolvedValue({ id: 'settings-id' } as never);
  vi.mocked(fullEntitiesList).mockResolvedValue([]);
  vi.mocked(findAllAuthenticationProvider).mockResolvedValue([]);
});

describe('importAuthenticationSettings', () => {
  it('finds a platform that has the exported settings up to date', async () => {
    expect(await run(await bundleOf())).toMatchObject({ status: 'skipped', code: 'unchanged' });
    nothingWritten();
  });

  it('never turns the local authentication off', async () => {
    const result = await run(await bundleOf({ local_auth: { enabled: false } }));
    expect(result).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(result.reason).toContain('The local authentication stays enabled');
    nothingWritten();
  });

  it('turns the local authentication on, and says so to the import of the providers', async () => {
    const bundle = await bundleOf();
    platform({ local_auth: { enabled: false } });
    expect(await run(bundle)).toMatchObject({ status: 'overwritten', enablesLocalAuth: true });
    expect(updateLocalAuth).toHaveBeenCalledWith(expect.anything(), user, 'settings-id', { enabled: true });
  });

  it('writes the lockout policy that differs only', async () => {
    const result = await run(await bundleOf({ local_auth: { enabled: true }, local_auth_lockout_max_attempts: 9 }));
    expect(result).toMatchObject({ status: 'overwritten', enablesLocalAuth: false });
    expect(updateLocalAuth).toHaveBeenCalledWith(expect.anything(), user, 'settings-id', { enabled: true, local_auth_lockout_max_attempts: 9 });
    expect(updateCertAuth).not.toHaveBeenCalled();
  });

  it('writes the client certificate and headers authentications disabled', async () => {
    const result = await run(await bundleOf({ cert_auth: method({ enabled: true, description: 'New' }), headers_auth: method({ enabled: true, headers_audit: ['x-other'] }) }));
    expect(result).toMatchObject({ disablesCert: true, disablesHeaders: true });
    expect(result.reason?.split('\n')).toEqual([
      'The client certificate authentication is imported disabled: enable it after a login test',
      'The headers authentication is imported disabled: enable it after a login test',
    ]);
    expect(vi.mocked(updateCertAuth).mock.calls[0][3]).toMatchObject({ enabled: false, description: 'New' });
    expect(vi.mocked(updateHeaderAuth).mock.calls[0][3]).toMatchObject({ enabled: false, headers_audit: ['x-other'] });
  });

  it('refuses to disable the last login method', async () => {
    const bundle = await bundleOf({ local_auth: { enabled: false }, headers_auth: method({ headers_audit: ['x-other'] }) });
    platform({ local_auth: { enabled: false }, headers_auth: method({ enabled: true, headers_audit: ['x-user'] }) });
    expect(await run(bundle)).toMatchObject({ status: 'failed', code: 'lockout' });
    nothingWritten();
    vi.mocked(findAllAuthenticationProvider).mockResolvedValue([{ internal_id: 'id', enabled: true }] as never);
    expect(await run(bundle)).toMatchObject({ status: 'overwritten' });
  });

  it('leaves out the Enterprise Edition methods on a platform without it', async () => {
    env.enterprise = false;
    const result = await run(await bundleOf({ cert_auth: method({ description: 'New' }) }));
    expect(result.reason).toContain('The client certificate and headers authentications require the Enterprise Edition');
    nothingWritten();
  });

  it('does not write in a dry run, nor with another mode, nor when the environment manages the authentication', async () => {
    const bundle = await bundleOf({ cert_auth: method({ description: 'New' }) });
    expect(await run(bundle, { dryRun: true })).toMatchObject({ status: 'overwritten' });
    expect(await run(bundle, { mode: ConfigImportMode.Add })).toMatchObject({ code: 'not_overwrite' });
    env.forced = true;
    expect(await run(bundle)).toMatchObject({ status: 'skipped', code: 'env_managed' });
    nothingWritten();
  });

  it('refuses values out of bounds and unknown keys', async () => {
    expect(await run({ local_auth: { local_auth_lockout_max_attempts: 0 } })).toMatchObject({ code: 'invalid' });
    expect(await run({ password_policy_min_length: 1 })).toMatchObject({ code: 'invalid' });
    expect(await run({})).toMatchObject({ code: 'nothing_to_import' });
  });
});
