import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../../src/modules/authenticationProvider/authenticationProvider-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/authenticationProvider/authenticationProvider-import')>()),
  importAuthenticationProvider: vi.fn(),
}));
vi.mock('../../../../../src/modules/authenticationProvider/authenticationSettings-import', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../src/modules/authenticationProvider/authenticationSettings-import')>()),
  importAuthenticationSettings: vi.fn(),
}));

import { importAuthenticationProvider } from '../../../../../src/modules/authenticationProvider/authenticationProvider-import';
import { importAuthenticationSettings } from '../../../../../src/modules/authenticationProvider/authenticationSettings-import';
import { CONFIG_PRESET_FAMILIES } from '../../../../../src/modules/configPreset/configPreset-registry';
import { plannedNamesOf } from '../../../../../src/modules/configPreset/registry/common-configPreset-registry';
import type { ConfigPresetBundleItem, ConfigPresetComputedItem, ConfigPresetImportPlan } from '../../../../../src/modules/configPreset/import/configPreset-import-types';
import type { AuthContext, AuthUser } from '../../../../../src/types/user';
import { ConfigImportMode } from '../../../../../src/modules/configImport/configImport-types';
import { CONFIG_PRESET_V2_FEATURE_FLAG } from '../../../../../src/config/conf';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const settingsFamily = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'authenticationSettings')!;
const providersFamily = CONFIG_PRESET_FAMILIES.find(({ id }) => id === 'authenticationProviders')!;
const configuration = { name: 'Acme SSO', type: 'OIDC', configuration: {} };
const providerItem = (id = 'acme-sso', config: Record<string, unknown> = configuration): ConfigPresetBundleItem => ({
  type: 'securityAccess.authenticationProviders',
  id,
  path: `security_access/authentications/${id}.json`,
  configuration: config,
});
const settingsItem = (id = 'authenticationSettings'): ConfigPresetBundleItem => ({
  type: 'securityAccess.authenticationSettings',
  id,
  path: `security_access/${id}.json`,
  configuration: { local_auth: { enabled: true } },
});
const computed = {} as ConfigPresetComputedItem;
const secretCredential = { key: 'client_secret', description: 'Client secret', required: true, stored: false, secret: true, type: 'string' };
const groupTargets = new Map([['group--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb']]);
let plan: ConfigPresetImportPlan;

beforeEach(() => {
  vi.resetAllMocks();
  plan = {
    created: new Set(),
    targets: new Map([['groups/group--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'group--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb']]),
    credentials: new Map([['authenticationProviders/acme-sso', { client_secret: 'given-value' }]]),
    groupNames: new Map(),
  };
});

describe('Authentication providers import (registry)', () => {
  it('is importable, behind the feature flag', () => {
    expect(providersFamily.importer).toBeDefined();
    expect(providersFamily.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
  });

  it('computes with a dry run of the module, with the planned identifiers, the targets and the credentials of the item', async () => {
    vi.mocked(importAuthenticationProvider).mockResolvedValue({ status: 'failed', code: 'credentials_required', reason: 'Configuration to provide: client_secret', exists: true, credentials: [secretCredential] });
    const result = await providersFamily.importer!.compute(context, user, providerItem(), plan, ConfigImportMode.Overwrite);
    expect(importAuthenticationProvider).toHaveBeenCalledWith(context, user, configuration, {
      mode: ConfigImportMode.Overwrite,
      dryRun: true,
      reservedIdentifiers: plannedNamesOf(plan, 'authenticationProviders'),
      disabledProviderIds: plannedNamesOf(plan, 'authenticationProviders/disabled'),
      isLocalAuthPlanned: false,
      withoutCert: false,
      withoutHeaders: false,
      groupTargets,
      groupNames: plan.groupNames,
      credentials: { client_secret: 'given-value' },
    });
    expect(result).toMatchObject({ label: 'Acme SSO', translatable: false, status: 'failed', exists: true, conflict: true, credentials: [secretCredential] });
  });

  it('shares the reserved identifiers and the disabled providers between the items of the plan', async () => {
    vi.mocked(importAuthenticationProvider).mockResolvedValue({ status: 'created', exists: false });
    await providersFamily.importer!.compute(context, user, providerItem(), plan, ConfigImportMode.Overwrite);
    await providersFamily.importer!.compute(context, user, providerItem('legacy', { name: 'Legacy SAML', identifier_override: 'legacy' }), plan, ConfigImportMode.Overwrite);
    const [first, second] = vi.mocked(importAuthenticationProvider).mock.calls.map((call) => call[3]);
    expect(second.reservedIdentifiers).toBe(first.reservedIdentifiers);
    expect(second.disabledProviderIds).toBe(first.disabledProviderIds);
    expect(second.disabledProviderIds).not.toBe(second.reservedIdentifiers);
    expect(second.credentials).toBeUndefined();
  });

  it('fails a provider whose id does not match its identifier', async () => {
    expect(await providersFamily.importer!.compute(context, user, providerItem('other'), plan, ConfigImportMode.Overwrite))
      .toMatchObject({ status: 'failed', label: 'Acme SSO', reason: 'The id of the authentication provider does not match its identifier' });
    expect(importAuthenticationProvider).not.toHaveBeenCalled();
  });

  it('applies without a dry run, with the credentials and the targets of the plan, and throws on a failure', async () => {
    vi.mocked(importAuthenticationProvider).mockResolvedValueOnce({ status: 'created', exists: false });
    expect(await providersFamily.importer!.apply(context, user, providerItem(), { ...computed, status: 'created' }, ConfigImportMode.Copy, plan)).toBeUndefined();
    expect(importAuthenticationProvider).toHaveBeenCalledWith(context, user, configuration, { mode: ConfigImportMode.Copy, groupTargets, credentials: { client_secret: 'given-value' } });
    expect(vi.mocked(importAuthenticationProvider).mock.calls[0][3]).not.toHaveProperty('dryRun');
    vi.mocked(importAuthenticationProvider).mockResolvedValueOnce({ status: 'failed', code: 'invalid', reason: 'name: Invalid input', exists: false });
    await expect(providersFamily.importer!.apply(context, user, providerItem(), { ...computed, status: 'created' }, ConfigImportMode.Overwrite, plan))
      .rejects.toThrow('name: Invalid input');
  });
});

describe('Authentication settings import (registry)', () => {
  const isLocalAuthPlanned = async () => {
    vi.mocked(importAuthenticationProvider).mockResolvedValue({ status: 'created', exists: false });
    await providersFamily.importer!.compute(context, user, providerItem(), plan, ConfigImportMode.Overwrite);
    return vi.mocked(importAuthenticationProvider).mock.lastCall![3].isLocalAuthPlanned;
  };

  it('is importable, behind the feature flag', () => {
    expect(settingsFamily.importer).toBeDefined();
    expect(settingsFamily.featureFlag).toBe(CONFIG_PRESET_V2_FEATURE_FLAG);
  });

  it('computes with a dry run of the module, with the group targets of the plan', async () => {
    vi.mocked(importAuthenticationSettings).mockResolvedValue({ status: 'overwritten', exists: true });
    const result = await settingsFamily.importer!.compute(context, user, settingsItem(), plan, ConfigImportMode.Overwrite);
    const options = { mode: ConfigImportMode.Overwrite, dryRun: true, groupTargets, groupNames: plan.groupNames };
    expect(importAuthenticationSettings).toHaveBeenCalledWith(context, user, settingsItem().configuration, options);
    expect(result).toMatchObject({ label: 'Authentication settings', translatable: true, status: 'overwritten', exists: true, conflict: true });
  });

  it('tells the providers that the local authentication is planned only once a settings compute enables it', async () => {
    expect(await isLocalAuthPlanned()).toBe(false);
    vi.mocked(importAuthenticationSettings).mockResolvedValueOnce({ status: 'overwritten', exists: true });
    await settingsFamily.importer!.compute(context, user, settingsItem(), plan, ConfigImportMode.Overwrite);
    expect(await isLocalAuthPlanned()).toBe(false);
    vi.mocked(importAuthenticationSettings).mockResolvedValueOnce({ status: 'overwritten', exists: true, enablesLocalAuth: true });
    await settingsFamily.importer!.compute(context, user, settingsItem(), plan, ConfigImportMode.Overwrite);
    expect(await isLocalAuthPlanned()).toBe(true);
  });

  it('tells the providers which methods the settings compute disables', async () => {
    vi.mocked(importAuthenticationSettings).mockResolvedValueOnce({ status: 'overwritten', exists: true, disablesHeaders: true });
    await settingsFamily.importer!.compute(context, user, settingsItem(), plan, ConfigImportMode.Overwrite);
    vi.mocked(importAuthenticationProvider).mockResolvedValue({ status: 'created', exists: false });
    await providersFamily.importer!.compute(context, user, providerItem(), plan, ConfigImportMode.Overwrite);
    expect(vi.mocked(importAuthenticationProvider).mock.lastCall![3]).toMatchObject({ withoutCert: false, withoutHeaders: true });
  });

  it('fails an item with an unexpected id', async () => {
    expect(await settingsFamily.importer!.compute(context, user, settingsItem('other'), plan, ConfigImportMode.Overwrite))
      .toMatchObject({ status: 'failed', reason: 'Unexpected item id' });
    expect(importAuthenticationSettings).not.toHaveBeenCalled();
  });

  it('applies without a dry run, and throws on a failure', async () => {
    vi.mocked(importAuthenticationSettings).mockResolvedValueOnce({ status: 'overwritten', exists: true });
    expect(await settingsFamily.importer!.apply(context, user, settingsItem(), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan)).toBeUndefined();
    expect(importAuthenticationSettings).toHaveBeenCalledWith(context, user, settingsItem().configuration, { mode: ConfigImportMode.Overwrite, groupTargets });
    vi.mocked(importAuthenticationSettings).mockResolvedValueOnce({ status: 'failed', code: 'lockout', reason: 'Refused', exists: true });
    await expect(settingsFamily.importer!.apply(context, user, settingsItem(), { ...computed, status: 'overwritten' }, ConfigImportMode.Overwrite, plan))
      .rejects.toThrow('Refused');
  });
});
