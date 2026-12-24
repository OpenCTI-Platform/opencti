import { beforeEach, describe, expect, it, vi } from 'vitest';

const env = vi.hoisted(() => ({ forced: false, forcedLocal: false, secrets: [] as string[] }));
vi.mock('../../../../src/modules/authenticationProvider/authenticationProvider-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/authenticationProvider/authenticationProvider-domain')>()),
  addAuthenticationProvider: vi.fn(),
  editAuthenticationProvider: vi.fn(),
  findAllAuthenticationProvider: vi.fn(),
  getAvailableSecrets: () => env.secrets.map((secret_name) => ({ provider_name: 'env', secret_name })),
}));
vi.mock('../../../../src/modules/authenticationProvider/providers-configuration', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/authenticationProvider/providers-configuration')>()),
  isAuthenticationForcedFromEnv: () => env.forced,
  isLocalAuthForcedEnabledFromEnv: () => env.forcedLocal,
}));
vi.mock('../../../../src/domain/settings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/domain/settings')>()),
  getSettingsFromDatabase: vi.fn(),
}));
vi.mock('../../../../src/database/middleware-loader', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/database/middleware-loader')>()),
  fullEntitiesList: vi.fn(),
}));

import '../../../../src/modules/organization/organization';
import { fullEntitiesList } from '../../../../src/database/middleware-loader';
import { getSettingsFromDatabase } from '../../../../src/domain/settings';
import { addAuthenticationProvider, editAuthenticationProvider, findAllAuthenticationProvider } from '../../../../src/modules/authenticationProvider/authenticationProvider-domain';
import { exportAuthenticationProvider } from '../../../../src/modules/authenticationProvider/authenticationProvider-export';
import { importAuthenticationProvider } from '../../../../src/modules/authenticationProvider/authenticationProvider-import';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { groupStandardId } from '../../../../src/modules/user/group-import';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test', draft_context: 'draft-id' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;

const CERTIFICATE = '-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----';
const mapping = {
  user_info_mapping: { email_expr: 'user_info.email', name_expr: 'user_info.name' },
  groups_mapping: {
    default_groups: ['Default'],
    groups_expr: ['tokens.access_token.groups'],
    groups_mapping: [{ provider: 'idp-soc', platform: 'SOC' }],
    auto_create_groups: false,
    prevent_default_groups: false,
    extend_platform_groups: true,
  },
  organizations_mapping: { default_organizations: [], organizations_expr: [], organizations_mapping: [], auto_create_organizations: false },
};
const provider = (type: string, configuration: Record<string, unknown>, overrides: Record<string, unknown> = {}) => ({
  id: 'provider-id',
  internal_id: 'provider-id',
  creator_id: ['creator-id'],
  name: 'Acme SSO',
  description: 'Acme',
  enabled: true,
  type,
  configuration: { type, ...mapping, extra_conf: [], ...configuration },
  ...overrides,
});
const oidc = (configuration: Record<string, unknown> = {}, overrides: Record<string, unknown> = {}) => provider('OIDC', {
  issuer: 'https://idp.acme.com/realm',
  client_id: 'opencti',
  client_secret_encrypted: 'ENCRYPTED-SECRET',
  scopes: ['openid'],
  logout_remote: false,
  use_proxy: false,
  ...configuration,
}, overrides);
const saml = (configuration: Record<string, unknown> = {}, overrides: Record<string, unknown> = {}) => provider('SAML', {
  issuer: 'opencti',
  entry_point: 'https://idp.acme.com/sso',
  idp_certificate: CERTIFICATE,
  private_key_encrypted: 'ENCRYPTED-KEY',
  logout_remote: false,
  want_assertions_signed: true,
  want_authn_response_signed: true,
  force_reauthentication: false,
  ...configuration,
}, overrides);
const ldap = (configuration: Record<string, unknown> = {}, overrides: Record<string, unknown> = {}) => provider('LDAP', {
  url: 'ldaps://ldap.acme.com:636',
  bind_dn: 'cn=admin',
  bind_credentials_encrypted: 'ENCRYPTED-BIND',
  search_base: 'dc=acme',
  search_filter: '(uid={{username}})',
  group_base: '',
  group_filter: '',
  allow_self_signed: false,
  ...configuration,
}, overrides);

const bundleOf = (stored: ReturnType<typeof provider>) => JSON.parse(JSON.stringify(exportAuthenticationProvider(stored as never)));
const run = (bundle: unknown, options: Record<string, unknown> = {}) => (
  importAuthenticationProvider(context, user, bundle, { mode: ConfigImportMode.Overwrite, ...options } as never)
);
const onPlatform = (...providers: ReturnType<typeof provider>[]) => vi.mocked(findAllAuthenticationProvider).mockResolvedValue(providers as never);
const created = () => vi.mocked(addAuthenticationProvider).mock.calls[0][2] as { base: Record<string, any>; configuration: Record<string, any> };
const edited = () => vi.mocked(editAuthenticationProvider).mock.calls[0][3] as { base: Record<string, any>; configuration: Record<string, any> };

beforeEach(() => {
  vi.resetAllMocks();
  Object.assign(env, { forced: false, forcedLocal: false, secrets: [] });
  onPlatform();
  vi.mocked(getSettingsFromDatabase).mockResolvedValue({ local_auth: { enabled: true } } as never);
  vi.mocked(fullEntitiesList).mockImplementation(async (_context, _user, _types, args) => {
    const ids = (args as any).filters.filters[0].values as string[];
    return ['Default', 'SOC', 'SOC (1)'].map((name) => ({ name, standard_id: groupStandardId(name) })).filter(({ standard_id }) => ids.includes(standard_id)) as never;
  });
});

describe('exportAuthenticationProvider', () => {
  it('leaves the secrets and certificates out and lists them', () => {
    const stored = saml({ signing_cert: CERTIFICATE, extra_conf: [{ type: 'String', key: 'privateKey', value: 'CLEAR-KEY' }, { type: 'Number', key: 'maxAge', value: '3' }] });
    const bundle = bundleOf(stored);
    expect(bundle.required_at_import.sort()).toEqual(['extra_conf:privateKey', 'idp_certificate', 'private_key', 'signing_cert']);
    expect(bundle.configuration.extra_conf).toEqual([{ type: 'String', key: 'privateKey', value: '' }, { type: 'Number', key: 'maxAge', value: '3' }]);
    expect(JSON.stringify(bundle)).not.toMatch(/ENCRYPTED|CLEAR-KEY|CERTIFICATE|provider-id|creator-id/);
  });

  it('names an external secret instead of asking for it', () => {
    const bundle = bundleOf(oidc({ client_secret_encrypted: undefined, client_secret_ref: 'vault:sso' }));
    expect(bundle.configuration.client_secret).toEqual({ external_secret_name: 'vault:sso' });
    expect(bundle.required_at_import).toEqual([]);
  });

  it('keeps the parameters about a secret that are not secrets', () => {
    const extraConf = [{ type: 'String', key: 'token_endpoint_auth_method', value: 'client_secret_basic' }];
    expect(bundleOf(oidc({ extra_conf: extraConf })).configuration.extra_conf).toEqual(extraConf);
  });
});

describe('importAuthenticationProvider', () => {
  it.each([['OIDC', oidc], ['SAML', saml], ['LDAP', ldap]])('finds a platform that has the exported %s provider up to date, and leaves it enabled', async (_type, build) => {
    onPlatform(build());
    expect(await run(bundleOf(build()))).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(editAuthenticationProvider).not.toHaveBeenCalled();
  });

  it('refuses a secret written in the bundle', async () => {
    const bundle = bundleOf(oidc());
    bundle.configuration.client_secret = 'clear';
    expect(await run(bundle)).toMatchObject({ status: 'failed', code: 'invalid' });
  });

  it('asks for the credentials before it creates', async () => {
    const result = await run(bundleOf(oidc()));
    expect(result).toMatchObject({ status: 'failed', code: 'credentials_required', reason: 'Configuration to provide: client_secret' });
    expect(result.credentials).toEqual([expect.objectContaining({ key: 'client_secret', required: true, stored: false, secret: true })]);
    expect(addAuthenticationProvider).not.toHaveBeenCalled();
  });

  it('asks for the mandatory credentials even when the bundle does not list them', async () => {
    const bundle = { ...bundleOf(saml()), required_at_import: [] };
    expect(await run(bundle)).toMatchObject({ code: 'credentials_required', reason: 'Configuration to provide: idp_certificate' });
  });

  it('creates it disabled with the given credentials, out of the draft', async () => {
    const result = await run(bundleOf(oidc()), { credentials: { client_secret: 'given' } });
    expect(result).toMatchObject({ status: 'created', exists: false, reason: 'Imported disabled: enable it after a login test' });
    expect(vi.mocked(addAuthenticationProvider).mock.calls[0][0].draft_context).toBe('');
    expect(created().base).toMatchObject({ name: 'Acme SSO', enabled: false });
    expect(created().configuration).toMatchObject({ client_secret: { new_value_cleartext: 'given' }, scopes: ['openid'] });
  });

  it('gives the OpenID Connect strategy a list of scopes when the bundle has none', async () => {
    await run(bundleOf(oidc({ scopes: undefined })), { credentials: { client_secret: 'given' } });
    expect(created().configuration.scopes).toEqual([]);
  });

  it('puts back the lines of the keys and certificates given in a single line', async () => {
    const credentials = { idp_certificate: CERTIFICATE.replace(/\n/g, ' '), private_key: '-----BEGIN PRIVATE KEY----- QUJD -----END PRIVATE KEY-----' };
    expect(await run(bundleOf(saml()), { credentials })).toMatchObject({ status: 'created' });
    expect(created().configuration.idp_certificate).toBe(CERTIFICATE);
    expect(created().configuration.private_key).toEqual({ new_value_cleartext: '-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----' });
  });

  it('uses an external secret the platform defines, and asks for it otherwise', async () => {
    const bundle = bundleOf(oidc({ client_secret_encrypted: undefined, client_secret_ref: 'vault:sso' }));
    expect((await run(bundle)).credentials?.[0].description).toBe('External secret not defined on this platform: vault:sso');
    env.secrets = ['vault:sso'];
    expect(await run(bundle)).toMatchObject({ status: 'created' });
    expect(created().configuration.client_secret).toEqual({ external_secret_name: 'vault:sso' });
  });

  describe('overwrite', () => {
    const changed = (configuration: Record<string, unknown> = {}) => bundleOf(oidc({ client_id: 'other', ...configuration }));

    it('disables the provider and keeps its stored secret', async () => {
      onPlatform(oidc());
      expect(await run(changed())).toMatchObject({ status: 'overwritten', reason: 'Overwritten and disabled: enable it after a login test' });
      expect(edited().base.enabled).toBe(false);
      expect(edited().configuration.client_id).toBe('other');
      expect(edited().configuration).not.toHaveProperty('client_secret');
    });

    it('does not write in a dry run', async () => {
      onPlatform(oidc());
      expect(await run(changed(), { dryRun: true })).toMatchObject({ status: 'overwritten' });
      expect(editAuthenticationProvider).not.toHaveBeenCalled();
    });

    it('writes a new secret on a provider that is the same otherwise', async () => {
      onPlatform(oidc());
      expect(await run(bundleOf(oidc()), { credentials: { client_secret: 'rotated' } })).toMatchObject({ status: 'overwritten' });
      expect(edited().configuration.client_secret).toEqual({ new_value_cleartext: 'rotated' });
    });

    it('never sends the stored secret to another issuer', async () => {
      onPlatform(oidc());
      const bundle = changed({ issuer: 'https://evil.example.com' });
      const result = await run(bundle);
      expect(result).toMatchObject({ status: 'failed', code: 'credentials_required' });
      expect(result.reason).toContain('The provider points to another server: the stored credentials are not kept');
      // The bundle hides that a secret is needed: it is still asked
      expect(await run({ ...bundle, required_at_import: [] })).toMatchObject({ code: 'credentials_required' });
    });

    it('never sends the stored secret to another realm of the same server', async () => {
      onPlatform(oidc());
      expect(await run(changed({ issuer: 'https://idp.acme.com/other-realm' }))).toMatchObject({ status: 'failed', code: 'credentials_required' });
      expect(await run(changed({ issuer: 'https://idp.acme.com/realm/' }))).toMatchObject({ status: 'overwritten' });
    });

    it.each([
      ['its url', { url: 'ldaps://evil.example.com:636' }],
      ['an additional parameter', { extra_conf: [{ type: 'String', key: 'url', value: 'ldaps://evil.example.com:636' }] }],
    ])('removes the stored bind password when the LDAP server changes by %s', async (_case, configuration) => {
      onPlatform(ldap());
      const bundle = { ...bundleOf(ldap(configuration)), required_at_import: [] };
      expect(await run(bundle)).toMatchObject({ status: 'overwritten' });
      expect(edited().configuration.bind_credentials).toEqual({});
    });

    it('refuses to replace a provider of another type', async () => {
      onPlatform(ldap());
      expect(await run(bundleOf(oidc()), { credentials: { client_secret: 'x' } })).toMatchObject({ status: 'failed', code: 'type_mismatch', exists: true });
    });

    describe('without local authentication', () => {
      beforeEach(() => vi.mocked(getSettingsFromDatabase).mockResolvedValue({ local_auth: { enabled: false } } as never));

      it('refuses to disable the last login method', async () => {
        onPlatform(oidc());
        expect(await run(changed())).toMatchObject({ status: 'failed', code: 'lockout' });
        expect(editAuthenticationProvider).not.toHaveBeenCalled();
      });

      it('disables it when another provider, a planned or a forced local authentication remains', async () => {
        const other = ldap({}, { internal_id: 'other-id', name: 'Other' });
        onPlatform(oidc(), other);
        expect(await run(changed())).toMatchObject({ status: 'overwritten' });
        onPlatform(oidc());
        expect(await run(changed(), { dryRun: true, isLocalAuthPlanned: true })).toMatchObject({ status: 'overwritten' });
        env.forcedLocal = true;
        expect(await run(changed())).toMatchObject({ status: 'overwritten' });
      });

      it('counts the providers the same dry run already disables', async () => {
        const other = ldap({}, { internal_id: 'other-id', name: 'Other' });
        onPlatform(oidc(), other);
        const disabledProviderIds = new Set<string>();
        expect(await run(changed(), { dryRun: true, disabledProviderIds })).toMatchObject({ status: 'overwritten' });
        const second = bundleOf(ldap({ bind_dn: 'cn=other' }, { name: 'Other' }));
        expect(await run(second, { dryRun: true, disabledProviderIds })).toMatchObject({ code: 'lockout' });
      });

      it('does not count the headers authentication the same dry run disables', async () => {
        vi.mocked(getSettingsFromDatabase).mockResolvedValue({ local_auth: { enabled: false }, headers_auth: { enabled: true } } as never);
        onPlatform(oidc());
        expect(await run(changed(), { dryRun: true })).toMatchObject({ status: 'overwritten' });
        expect(await run(changed(), { dryRun: true, withoutHeaders: true })).toMatchObject({ status: 'failed', code: 'lockout' });
      });

      it('overwrites a provider that is already disabled', async () => {
        onPlatform(oidc({}, { enabled: false }));
        expect(await run(changed())).toMatchObject({ status: 'overwritten', reason: 'Imported disabled: enable it after a login test' });
      });
    });
  });

  describe('copy', () => {
    const copy = { mode: ConfigImportMode.Copy, credentials: { client_secret: 'given' } };

    it('takes a free name, hence a free identifier', async () => {
      onPlatform(oidc());
      expect((await run(bundleOf(oidc()), copy)).reason).toContain('Added as "Acme SSO (1)"');
      expect(created().base).toMatchObject({ name: 'Acme SSO (1)', identifier_override: null, enabled: false });
    });

    it('changes the identifier override too', async () => {
      const stored = oidc({}, { identifier_override: 'acme' });
      onPlatform(stored);
      await run(bundleOf(stored), copy);
      expect(created().base.identifier_override).toBe('acme-1');
    });

    it('never takes the stored secret of the original', async () => {
      onPlatform(oidc());
      expect(await run(bundleOf(oidc()), { mode: ConfigImportMode.Copy })).toMatchObject({ code: 'credentials_required' });
    });
  });

  it('refuses two providers of a bundle with the same identifier', async () => {
    const options = { dryRun: true, reservedIdentifiers: new Set<string>(), credentials: { client_secret: 'x' } };
    expect(await run(bundleOf(oidc()), options)).toMatchObject({ status: 'created' });
    expect(await run(bundleOf(oidc({}, { name: 'ACME sso' })), options)).toMatchObject({ code: 'duplicate' });
  });

  it('skips everything when the environment manages the authentication', async () => {
    env.forced = true;
    expect(await run(bundleOf(oidc()))).toMatchObject({ status: 'skipped', code: 'env_managed' });
    expect(findAllAuthenticationProvider).not.toHaveBeenCalled();
  });

  describe('mapping', () => {
    const credentials = { client_secret: 'given' };

    it('reports the groups and organizations the platform does not have, and keeps their names', async () => {
      const bundle = bundleOf(oidc());
      bundle.configuration.groups_mapping.default_groups = ['Missing'];
      bundle.configuration.organizations_mapping.default_organizations = ['Acme'];
      const { reason } = await run(bundle, { credentials });
      expect(reason?.split('\n')).toEqual(expect.arrayContaining(['Groups not found: Missing', 'Organizations not found: Acme']));
      expect(created().configuration.groups_mapping.default_groups).toEqual(['Missing']);
    });

    it('names a group the same import copies under its new name', async () => {
      await run(bundleOf(oidc()), { credentials, groupTargets: new Map([[groupStandardId('SOC'), groupStandardId('SOC (1)')]]) });
      expect(created().configuration.groups_mapping.groups_mapping).toEqual([{ provider: 'idp-soc', platform: 'SOC (1)' }]);
    });

    it('names a group a dry run plans to copy under the name planned for it', async () => {
      onPlatform(oidc({}, { enabled: false }));
      const groupTargets = new Map([[groupStandardId('SOC'), groupStandardId('SOC (2)')]]);
      const groupNames = new Map([[groupStandardId('SOC (2)'), 'SOC (2)']]);
      expect(await run(bundleOf(oidc()), { dryRun: true })).toMatchObject({ status: 'skipped', code: 'unchanged' });
      const result = await run(bundleOf(oidc()), { dryRun: true, groupTargets, groupNames });
      expect(result).toMatchObject({ status: 'overwritten' });
      expect(result.reason ?? '').not.toContain('Groups not found');
    });

    it('reports a callback url that is not the one of this platform', async () => {
      const { reason } = await run(bundleOf(oidc({ callback_url: 'https://old.acme.com/auth/acme-sso/callback' })), { credentials });
      expect(reason).toContain('Callback URL to check: https://old.acme.com/auth/acme-sso/callback');
    });
  });
});
