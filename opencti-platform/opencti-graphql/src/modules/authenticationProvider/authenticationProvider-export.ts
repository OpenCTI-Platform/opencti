import { sanitizeExportedCredentials } from './authenticationProvider-credentials';
import { AUTHENTICATION_CONFIGURATION_KEYS } from './authenticationProvider-import-schema';
import type { BasicStoreEntityAuthenticationProvider } from './authenticationProvider-types';

const USER_INFO_KEYS = ['email_expr', 'name_expr', 'firstname_expr', 'lastname_expr'];
const GROUPS_KEYS = ['default_groups', 'groups_expr', 'group_splitter', 'groups_mapping', 'auto_create_groups', 'prevent_default_groups', 'extend_platform_groups'];
const ORGANIZATIONS_KEYS = ['default_organizations', 'organizations_expr', 'organizations_splitter', 'organizations_mapping', 'auto_create_organizations'];

const pick = (source: Record<string, any> | null | undefined, keys: string[]) => Object.fromEntries(keys.map((key) => [key, source?.[key] ?? null]));
const pickEntries = (entries: { provider: string; platform: string }[] | null) => (entries ?? []).map(({ provider, platform }) => ({ provider, platform }));

export const exportAuthenticationMapping = (configuration: Record<string, any>) => {
  const groups = pick(configuration.groups_mapping, GROUPS_KEYS);
  const organizations = pick(configuration.organizations_mapping, ORGANIZATIONS_KEYS);
  return {
    user_info_mapping: pick(configuration.user_info_mapping, USER_INFO_KEYS),
    groups_mapping: { ...groups, groups_mapping: pickEntries(groups.groups_mapping) },
    organizations_mapping: { ...organizations, organizations_mapping: pickEntries(organizations.organizations_mapping) },
  };
};

// A provider in the import format, without its secrets and certificates: required_at_import names what the import asks for
export const exportAuthenticationProvider = (provider: BasicStoreEntityAuthenticationProvider): Record<string, unknown> => {
  const configuration = provider.configuration as Record<string, any>;
  const { secretReferences, extraConf, requiredAtImport } = sanitizeExportedCredentials(provider as BasicStoreEntityAuthenticationProvider<any>);
  const derivedKeys = [...Object.keys(exportAuthenticationMapping({})), 'extra_conf', 'client_secret', 'private_key', 'decryption_pvk', 'bind_credentials'];
  return {
    name: provider.name,
    description: provider.description ?? null,
    type: provider.type,
    enabled: provider.enabled ?? false,
    button_label_override: provider.button_label_override ?? null,
    identifier_override: provider.identifier_override ?? null,
    configuration: {
      ...pick(configuration, AUTHENTICATION_CONFIGURATION_KEYS[provider.type].filter((key) => !derivedKeys.includes(key))),
      ...secretReferences,
      ...exportAuthenticationMapping(configuration),
      extra_conf: extraConf,
    },
    required_at_import: requiredAtImport,
  };
};
